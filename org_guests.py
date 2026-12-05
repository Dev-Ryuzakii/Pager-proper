"""Cross-organization guest membership.

A user belongs to one home organization (``users.organization_id``). Another
organization can invite them in as a guest. The guest then works in either
organization, one at a time: clients send ``X-Dilarion-Org: <id>`` and
``apply_org_context`` records which organization the request acts in
(``user._org_ctx``, per request, never persisted).

Rules, all enforced here so the rest of the backend asks one place:
  * Two-way scope. The host organization gives each guest a directory scope
    (everyone / departments / named users / nobody). A guest only sees and
    reaches people inside it, and only those people see and reach the guest.
    The host's organization account and staff with ``manage_staff`` always see
    every guest.
  * Guests never hold organization admin powers in the host organization:
    their home privileges are switched off in guest context and the host can
    only give them the Guest role or a custom role, minus the admin set.
  * The home organization sees where its staff are guests and can forbid it
    (``organizations.allow_external_guest_memberships``). While forbidden,
    existing guest memberships of its staff stop working.
  * Nothing about the guest's home organization is shown to the host beyond
    the home organization's name.
"""

import hashlib
import os
from contextlib import contextmanager
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable, Dict, Iterable, List, Optional, Set

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import JSON, Column, DateTime, ForeignKey, Integer, String, UniqueConstraint, or_
from sqlalchemy.orm import Session, object_session
from sqlalchemy.sql import func

from database_models import Base, Group, GroupMember, Organization, User
from mutuals import mutuals_preview

ORG_HEADER = "X-Dilarion-Org"
INVITE_LINK_PREFIX = "dilarion://guest-invite/"
# Clickable form for chat and email; the clients open it in-app. Same host as meeting links.
# The Dilarion web app this server's links open. Production's web app is
# web-dilarion.eibstratoc.com; the test server sets DILARION_WEB_APP_URL to its
# own web app in .env. GUEST_INVITE_WEB_BASE still overrides the whole prefix.
WEB_APP_URL = (os.environ.get("DILARION_WEB_APP_URL") or "https://web-dilarion.eibstratoc.com").strip().rstrip("/")
INVITE_WEB_BASE = (os.environ.get("GUEST_INVITE_WEB_BASE") or f"{WEB_APP_URL}/guest-invite").rstrip("/")

# ─── Tables ───────────────────────────────────────────────────────────────────


class OrgGuestMembership(Base):
    __tablename__ = "org_guest_memberships"
    __table_args__ = (UniqueConstraint("user_id", "organization_id", name="uq_org_guest_user_org"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    status = Column(String(16), nullable=False, default="active")  # active / revoked / left
    # org_roles.id in this organization. No FK: org_roles imports this module, and a
    # deleted custom role simply falls back to the built-in Guest role (org_roles.user_role).
    role_id = Column(Integer, nullable=True)
    grants = Column(JSON, nullable=False, default=dict)
    invited_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    invite_id = Column(Integer, ForeignKey("org_guest_invites.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime, default=func.now(), nullable=False)
    updated_at = Column(DateTime, default=func.now(), onupdate=func.now())
    expires_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    revoked_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)


class OrgGuestInvite(Base):
    __tablename__ = "org_guest_invites"

    id = Column(Integer, primary_key=True, index=True)
    organization_id = Column(Integer, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(64), unique=True, index=True, nullable=False)
    # The link's token, so the host's admins can copy the link again later.
    # Invites made before this column existed only have the hash (link_available false).
    token = Column(String(64), nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    label = Column(String(120), nullable=True)
    max_uses = Column(Integer, nullable=True)  # null = unlimited
    use_count = Column(Integer, nullable=False, default=0)
    expires_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    target_email = Column(String(255), nullable=True)
    target_phone = Column(String(20), nullable=True)
    role_id = Column(Integer, nullable=True)  # org_roles.id, see OrgGuestMembership.role_id
    grants = Column(JSON, nullable=False, default=dict)
    membership_days = Column(Integer, nullable=True)  # guest access length after accepting; null = no end
    created_at = Column(DateTime, default=func.now(), nullable=False)


# ─── Grants ───────────────────────────────────────────────────────────────────

DIRECTORY_MODES = ("everyone", "departments", "users", "none")
DRIVE_MODES = ("none", "shared", "member")
WHITEBOARD_MODES = ("none", "view", "edit")

DEFAULT_GRANTS: Dict[str, Any] = {
    "directory": {"mode": "everyone", "departments": [], "user_ids": []},
    "dm": True,
    "calls": True,
    "start_meetings": False,
    "groups": {"group_ids": [], "join_public_channels": False, "create": False},
    "drive": "shared",
    "broadcast_receive": True,
    "whiteboard": "view",
    "ai": False,
}


def normalize_grants(raw: Optional[dict]) -> dict:
    """Fill defaults and coerce types. Unknown keys are dropped. Does not check
    that ids belong to the organization; ``validate_grants`` does that."""
    raw = raw or {}
    d = raw.get("directory") or {}
    mode = d.get("mode") if d.get("mode") in DIRECTORY_MODES else DEFAULT_GRANTS["directory"]["mode"]
    g = raw.get("groups") or {}
    out = {
        "directory": {
            "mode": mode,
            "departments": sorted({str(x).strip() for x in (d.get("departments") or []) if str(x).strip()}),
            "user_ids": sorted({int(x) for x in (d.get("user_ids") or [])}),
        },
        "groups": {
            "group_ids": sorted({int(x) for x in (g.get("group_ids") or [])}),
            "join_public_channels": bool(g.get("join_public_channels", False)),
            "create": bool(g.get("create", False)),
        },
        "drive": raw.get("drive") if raw.get("drive") in DRIVE_MODES else DEFAULT_GRANTS["drive"],
        "whiteboard": raw.get("whiteboard") if raw.get("whiteboard") in WHITEBOARD_MODES else DEFAULT_GRANTS["whiteboard"],
    }
    for key in ("dm", "calls", "start_meetings", "broadcast_receive", "ai"):
        out[key] = bool(raw.get(key, DEFAULT_GRANTS[key]))
    return out


def validate_grants(db: Session, org_id: int, raw: Optional[dict]) -> dict:
    grants = normalize_grants(raw)
    uids = grants["directory"]["user_ids"]
    if uids:
        ok = {u for (u,) in db.query(User.id).filter(User.id.in_(uids), User.organization_id == org_id).all()}
        ok |= set(active_guest_ids(db, org_id)) & set(uids)
        bad = [u for u in uids if u not in ok]
        if bad:
            raise HTTPException(status_code=400, detail="Some people in the directory scope are not in this organization")
    gids = grants["groups"]["group_ids"]
    if gids:
        ok = {g for (g,) in db.query(Group.id).filter(Group.id.in_(gids), Group.organization_id == org_id).all()}
        if set(gids) - ok:
            raise HTTPException(status_code=400, detail="Some groups are not in this organization")
    return grants


# ─── Request context ─────────────────────────────────────────────────────────


@dataclass
class OrgContext:
    org_id: Optional[int]
    is_guest: bool = False
    membership_id: Optional[int] = None
    role_id: Optional[int] = None
    grants: dict = field(default_factory=dict)


def _now() -> datetime:
    return datetime.utcnow()


def _org_allows_outbound(db: Session, org_id: Optional[int]) -> bool:
    if not org_id:
        return True
    row = db.query(Organization.allow_external_guest_memberships).filter(Organization.id == org_id).first()
    return row is None or row[0] is None or bool(row[0])


def membership_usable(db: Session, m: Optional[OrgGuestMembership], user=None) -> bool:
    """Active, not expired, host organization active, and the guest's home
    organization still allows outside guest memberships."""
    if m is None or m.status != "active":
        return False
    if m.expires_at is not None and m.expires_at <= _now():
        return False
    host_ok = db.query(Organization.is_active).filter(Organization.id == m.organization_id).first()
    if not host_ok or not host_ok[0]:
        return False
    if user is None:
        user = db.query(User).filter(User.id == m.user_id).first()
    if user is None:
        return False
    return _org_allows_outbound(db, getattr(user, "organization_id", None))


def usable_membership(db: Session, user_id: int, org_id: int, user=None) -> Optional[OrgGuestMembership]:
    m = db.query(OrgGuestMembership).filter(
        OrgGuestMembership.user_id == int(user_id), OrgGuestMembership.organization_id == int(org_id),
    ).first()
    return m if membership_usable(db, m, user) else None


def apply_org_context(db: Session, user, requested: Optional[str]) -> OrgContext:
    """Decide which organization this request acts in. A missing header, an
    empty one, or the home organization's id mean home. Anything else needs a
    usable guest membership; otherwise 403 (never a silent fallback, so a client
    that thinks it is in org B can't end up writing to org A)."""
    home = getattr(user, "organization_id", None)
    ctx = OrgContext(org_id=int(home) if home else None)
    raw = (requested or "").strip()
    if raw and getattr(user, "is_admin", False):
        # Platform admins keep their platform-wide view unless they switch into
        # an organization they joined as a guest.
        try:
            wanted = int(raw)
        except ValueError:
            wanted = None
        m = usable_membership(db, int(user.id), wanted, user) if wanted and wanted != home else None
        if m is not None:
            ctx = OrgContext(org_id=wanted, is_guest=True, membership_id=int(m.id),
                             role_id=m.role_id, grants=normalize_grants(m.grants))
    elif raw:
        try:
            wanted = int(raw)
        except ValueError:
            raise HTTPException(status_code=400, detail=f"{ORG_HEADER} must be an organization id")
        if wanted != home:
            m = usable_membership(db, int(user.id), wanted, user)
            if m is None:
                raise HTTPException(status_code=403, detail="You are not a member of that organization")
            ctx = OrgContext(org_id=wanted, is_guest=True, membership_id=int(m.id),
                             role_id=m.role_id, grants=normalize_grants(m.grants))
    user._org_ctx = ctx
    return ctx


def org_ctx(user) -> Optional[OrgContext]:
    return getattr(user, "_org_ctx", None)


def active_org_id(user) -> Optional[int]:
    """The organization the request acts in (home unless a guest context is set)."""
    ctx = org_ctx(user)
    if ctx is not None:
        return ctx.org_id
    own = getattr(user, "organization_id", None)
    return int(own) if own else None


def is_guest_context(user) -> bool:
    ctx = org_ctx(user)
    return bool(ctx and ctx.is_guest)


def guest_grants(user) -> Optional[dict]:
    ctx = org_ctx(user)
    return ctx.grants if ctx and ctx.is_guest else None


def guest_allows(user, key: str) -> bool:
    """True for everyone outside guest context; for a guest, the boolean grant."""
    grants = guest_grants(user)
    return True if grants is None else bool(grants.get(key))


def require_guest_grant(user, key: str, what: str):
    if not guest_allows(user, key):
        raise HTTPException(status_code=403, detail=f"Guests in this organization cannot {what}")


# ─── Who is in which organization ────────────────────────────────────────────


def active_guest_memberships(db: Session, org_id: int) -> List[OrgGuestMembership]:
    rows = db.query(OrgGuestMembership).filter(
        OrgGuestMembership.organization_id == int(org_id), OrgGuestMembership.status == "active",
    ).all()
    return [m for m in rows if membership_usable(db, m)]


def active_guest_ids(db: Session, org_id: int) -> List[int]:
    return [int(m.user_id) for m in active_guest_memberships(db, org_id)]


def is_host_guest_admin(user) -> bool:
    """Org account or manage_staff holder, acting in their home organization."""
    from org_privileges import has_org_privilege, is_org_account  # local: org_privileges imports us lazily
    if is_guest_context(user):
        return False
    return is_org_account(user) or has_org_privilege(user, "manage_staff") or bool(getattr(user, "is_admin", False))


def in_scope(grants: dict, person, org_id: int) -> bool:
    """Is ``person`` inside a guest's directory scope in ``org_id``? Departments
    only match the organization's own members (a guest's department belongs to
    their home organization)."""
    d = (grants or {}).get("directory") or {}
    mode = d.get("mode", "everyone")
    if mode == "everyone":
        return True
    pid = int(getattr(person, "id", 0) or 0)
    if pid in set(d.get("user_ids") or []):
        return True
    if mode == "departments":
        if getattr(person, "organization_id", None) != org_id:
            return False
        dept = (getattr(person, "department", None) or "").strip().lower()
        return bool(dept) and dept in {x.lower() for x in d.get("departments") or []}
    return False


def _membership_kind(db: Session, person, org_id: int):
    """("home", None), ("guest", membership) or (None, None)."""
    if getattr(person, "organization_id", None) == org_id:
        return "home", None
    m = usable_membership(db, int(person.id), org_id, person)
    return ("guest", m) if m else (None, None)


def can_reach(actor, target, kind: str = "see", db: Optional[Session] = None) -> bool:
    """May ``actor`` (in their active organization) see / message / call ``target``?

    kind: "see" (directory, profile), "dm" (messages, media), "call"."""
    if bool(getattr(actor, "is_admin", False)):
        return True
    if actor is None or target is None:
        return False
    org_id = active_org_id(actor)
    if org_id is None:
        return False
    if int(getattr(actor, "id", -1)) == int(getattr(target, "id", -2)):
        return True
    db = db or object_session(actor) or object_session(target)
    actor_guest = is_guest_context(actor)
    # Fast path: plain same-organization members, nobody is a guest.
    if not actor_guest and getattr(target, "organization_id", None) == org_id:
        return True
    if db is None:
        return False
    t_kind, t_membership = _membership_kind(db, target, org_id)
    if t_kind is None:
        return False
    if actor_guest:
        g = guest_grants(actor)
        if not in_scope(g, target, org_id):
            return False
        if kind == "dm" and not g.get("dm"):
            return False
        if kind == "call" and not g.get("calls"):
            return False
    if t_kind == "guest":
        tg = normalize_grants(t_membership.grants)
        if not is_host_guest_admin(actor) and not in_scope(tg, actor, org_id):
            return False
        if kind == "dm" and not tg.get("dm"):
            return False
        if kind == "call" and not tg.get("calls"):
            return False
    return True


def reachable_in_any_org(db: Session, actor, target, kind: str = "see") -> bool:
    """For paths without a per-request organization (the WebSocket): may the
    actor reach the target in their home organization or any host organization
    they are a guest in?"""
    if can_reach_in_org(db, actor, target, kind, getattr(actor, "organization_id", None)):
        return True
    for m in db.query(OrgGuestMembership).filter(OrgGuestMembership.user_id == int(actor.id),
                                                 OrgGuestMembership.status == "active").all():
        if can_reach_in_org(db, actor, target, kind, int(m.organization_id)):
            return True
    return False


@contextmanager
def acting_in(db: Session, actor, org_id: Optional[int]):
    """Temporarily act in ``org_id`` (home or a usable guest membership).
    Yields False, with the context unchanged, when the actor can't act there."""
    saved = getattr(actor, "_org_ctx", None)
    ok = True
    try:
        if not org_id:
            ok = False
        elif org_id == getattr(actor, "organization_id", None):
            actor._org_ctx = OrgContext(org_id=int(org_id))
        else:
            m = usable_membership(db, int(actor.id), int(org_id), actor)
            if m is None:
                ok = False
            else:
                actor._org_ctx = OrgContext(org_id=int(org_id), is_guest=True, membership_id=int(m.id),
                                            role_id=m.role_id, grants=normalize_grants(m.grants))
        yield ok
    finally:
        actor._org_ctx = saved


def user_org_ids(db: Session, user) -> List[int]:
    """Home organization first, then every usable guest membership."""
    out = [int(user.organization_id)] if getattr(user, "organization_id", None) else []
    for m in db.query(OrgGuestMembership).filter(OrgGuestMembership.user_id == int(user.id),
                                                 OrgGuestMembership.status == "active").all():
        if membership_usable(db, m, user) and int(m.organization_id) not in out:
            out.append(int(m.organization_id))
    return out


def can_reach_in_org(db: Session, actor, target, kind: str, org_id: Optional[int]) -> bool:
    """can_reach as if the actor's request acted in ``org_id``."""
    if not org_id:
        return bool(getattr(actor, "is_admin", False))
    with acting_in(db, actor, org_id) as ok:
        return ok and can_reach(actor, target, kind, db)


def audience_ids(db: Session, user) -> Set[int]:
    """Everyone who can see ``user`` in some organization they share, for live
    profile / status updates. Never people in organizations they don't share."""
    ids: Set[int] = set()
    for org_id in user_org_ids(db, user):
        with acting_in(db, user, org_id) as ok:
            if ok:
                ids |= {int(u) for (u,) in visible_people_query(
                    db, user, db.query(User.id).filter(User.is_active == True)).all()}  # noqa: E712
                ids |= {int(u) for (u,) in db.query(User.id).filter(  # host admins see every guest
                    User.organization_id == org_id, User.user_type == "organization").all()}
    ids.discard(int(user.id))
    return ids


def unread_by_org(db: Session, user) -> Dict[int, int]:
    """Unread direct messages per organization the user is in, counting a
    message under every organization where its sender is reachable. Group and
    channel unread counts come from their own endpoints."""
    from database_models import Message
    rows = db.query(Message.sender_id, func.count(Message.id)).filter(
        Message.recipient_id == int(user.id), Message.group_id.is_(None), Message.read == False,  # noqa: E712
        Message.sender_id != int(user.id),
    ).group_by(Message.sender_id).all()
    senders = {int(s): int(n) for s, n in rows}
    people = {u.id: u for u in db.query(User).filter(User.id.in_(list(senders) or [-1])).all()}
    out: Dict[int, int] = {}
    for org_id in user_org_ids(db, user):
        total = 0
        with acting_in(db, user, org_id) as ok:
            if ok:
                for sid, n in senders.items():
                    p = people.get(sid)
                    if p is not None and can_reach(user, p, "see", db):
                        total += n
        out[org_id] = total
    return out


# ── Organization tags on WebSocket events ──
# The socket has no per-request organization, so a user who is a guest
# somewhere gets events from every organization they are in. Events that come
# from a person, a group or a message carry "organization_ids": the
# organizations of the recipient the event belongs to. Clients show the event
# when the active organization is in the list and count it as unread for the
# others. Users in one organization get no tag (everything is theirs).

_SENDER_KEYS = ("sender_username", "sender", "caller_username", "invited_by", "from_username")
_TAG_TTL = 30.0
_guest_users_cache: Dict[str, Any] = {"at": 0.0, "ids": set()}
_pair_cache: Dict[tuple, tuple] = {}
_group_org_cache: Dict[int, Optional[int]] = {}


def clear_event_tag_cache() -> None:
    _guest_users_cache["at"] = 0.0
    _guest_users_cache["ids"] = set()
    _pair_cache.clear()
    _group_org_cache.clear()


def _users_with_guest_memberships(db: Session) -> Set[int]:
    import time
    now = time.monotonic()
    if now - _guest_users_cache["at"] > _TAG_TTL:
        rows = db.query(OrgGuestMembership.user_id).filter(OrgGuestMembership.status == "active").all()
        _guest_users_cache["ids"] = {int(r[0]) for r in rows}
        _guest_users_cache["at"] = now
    return _guest_users_cache["ids"]


def shared_org_ids(db: Session, recipient, other) -> List[int]:
    """The recipient's organizations where ``other`` is someone they can see."""
    return [o for o in user_org_ids(db, recipient) if can_reach_in_org(db, recipient, other, "see", o)]


def _group_org(db: Session, group_id: int) -> Optional[int]:
    if group_id not in _group_org_cache:
        row = db.query(Group.organization_id).filter(Group.id == group_id).first()
        _group_org_cache[group_id] = int(row[0]) if row and row[0] else None
    return _group_org_cache[group_id]


def event_org_ids(db: Session, recipient_id: int, event: dict) -> Optional[List[int]]:
    """Organizations of the recipient this event belongs to, or None when it
    needs no tag (one-organization recipient, or an event about the account
    itself rather than a person, group or message)."""
    import time
    if not isinstance(event, dict) or "organization_ids" in event:
        return None
    if int(recipient_id) not in _users_with_guest_memberships(db):
        return None
    if event.get("organization_id"):
        return [int(event["organization_id"])]
    d = event.get("data") if isinstance(event.get("data"), dict) else {}
    if d.get("organization_id") and event.get("type") == "org_broadcast":
        return [int(d["organization_id"])]
    group_id = d.get("group_id")
    other_id = None
    other_name = None
    if not group_id and d.get("message_id") and event.get("type") != "new_message":
        from database_models import Message
        m = db.query(Message.group_id, Message.sender_id, Message.recipient_id).filter(
            Message.id == int(d["message_id"])).first()
        if m is not None:
            if m[0]:
                group_id = m[0]
            else:
                other_id = int(m[2]) if int(m[1] or 0) == int(recipient_id) else int(m[1] or 0)
    if group_id:
        org = _group_org(db, int(group_id))
        return [org] if org else None
    if other_id is None:
        for k in _SENDER_KEYS:
            v = d.get(k) if k in d else event.get(k)
            if isinstance(v, str) and v:
                other_name = v
                break
        if other_name is None:
            return None
    key = (int(recipient_id), other_id if other_id is not None else other_name)
    hit = _pair_cache.get(key)
    if hit and time.monotonic() - hit[0] < _TAG_TTL:
        return list(hit[1])
    recipient = db.query(User).filter(User.id == int(recipient_id)).first()
    q = db.query(User)
    other = q.filter(User.id == other_id).first() if other_id is not None else q.filter(User.username == other_name).first()
    if recipient is None or other is None:
        return None
    orgs = shared_org_ids(db, recipient, other)
    if int(other.id) == int(recipient.id):
        orgs = user_org_ids(db, recipient)
    _pair_cache[key] = (time.monotonic(), tuple(orgs))
    return orgs


def tag_event(recipient_id: int, event: dict, session_factory=None) -> dict:
    """``event`` with organization_ids added when the recipient needs it.
    Never raises: a failed lookup sends the event untagged."""
    try:
        if session_factory is None:
            from database_models import SessionLocal as session_factory  # noqa: N811
        db = session_factory()
        try:
            orgs = event_org_ids(db, recipient_id, event)
        finally:
            db.close()
        if orgs is not None:
            return {**event, "organization_ids": orgs}
    except Exception:
        pass
    return event


def visible_people_query(db: Session, actor, base=None, include_guests: bool = True):
    """Users the actor may see in their active organization (both directions of
    the guest scope applied). ``base`` is an optional pre-filtered User query."""
    q = base if base is not None else db.query(User)
    org_id = active_org_id(actor)
    if bool(getattr(actor, "is_admin", False)) and org_id is None:
        return q
    if org_id is None:
        return q.filter(User.id == -1)
    memberships = active_guest_memberships(db, org_id) if include_guests else []
    guest_ids = [int(m.user_id) for m in memberships]
    q = q.filter(or_(User.organization_id == org_id, User.id.in_(guest_ids or [-1])))
    if is_guest_context(actor):
        g = guest_grants(actor)
        d = g["directory"]
        if d["mode"] == "none":
            q = q.filter(User.id.in_(d["user_ids"] + [int(actor.id)]))
        elif d["mode"] == "users":
            q = q.filter(User.id.in_(d["user_ids"] + [int(actor.id)]))
        elif d["mode"] == "departments":
            depts = [x.lower() for x in d["departments"]]
            q = q.filter(or_(
                User.id.in_(d["user_ids"] + [int(actor.id)]),
                (User.organization_id == org_id) & func.lower(User.department).in_(depts or ["\x00"]),
            ))
    if not is_host_guest_admin(actor):
        hidden = [int(m.user_id) for m in memberships
                  if int(m.user_id) != int(actor.id) and not in_scope(normalize_grants(m.grants), actor, org_id)]
        if hidden:
            q = q.filter(~User.id.in_(hidden))
    return q


def org_member_ids(db: Session, org_id: int, include_guests: bool = True) -> Set[int]:
    ids = {int(u) for (u,) in db.query(User.id).filter(User.organization_id == org_id).all()}
    if include_guests:
        ids |= set(active_guest_ids(db, org_id))
    return ids


def broadcast_recipient_ids(db: Session, org_id: int) -> Set[int]:
    """Guests whose grant turns broadcast_receive off are left out."""
    return {int(m.user_id) for m in active_guest_memberships(db, org_id)
            if normalize_grants(m.grants).get("broadcast_receive")}


# ─── Permissions for guests ──────────────────────────────────────────────────

# Never held by a guest, whatever role the host picks.
GUEST_FORBIDDEN = {
    "manage_roles", "assign_tasks", "broadcast", "call_control", "manage_staff", "manage_groups",
    "approve_deletions", "invite_external", "delete_any_messages", "manage_group_settings",
    "set_reminders_for_others", "ai_agents_for_others", "contact_search",
}


def guest_permissions(role_perms: Iterable[str], grants: dict) -> Set[str]:
    perms = set(role_perms) - GUEST_FORBIDDEN
    if not grants.get("dm"):
        perms.discard("chat_private")
    if not grants.get("calls"):
        perms -= {"start_instant_meetings", "screen_share"}
    if not grants.get("start_meetings"):
        perms -= {"start_instant_meetings", "schedule_meetings", "record_meetings"}
    if not grants["groups"].get("create"):
        perms -= {"create_groups", "create_channels", "create_private_channels"}
    if not grants.get("ai"):
        perms -= {"use_ai", "run_ai_agents"}
    wb = grants.get("whiteboard")
    if wb == "none":
        perms -= {"view_org_whiteboard", "edit_org_whiteboard", "create_group_whiteboards"}
    elif wb == "view":
        perms -= {"edit_org_whiteboard", "create_group_whiteboards"}
    return perms


# ─── Tokens ──────────────────────────────────────────────────────────────────


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def parse_invite_token(raw: str) -> str:
    t = (raw or "").strip()
    for prefix in (INVITE_LINK_PREFIX, "dilarion:guest-invite:"):
        if t.startswith(prefix):
            t = t[len(prefix):]
    if "/guest-invite/" in t:
        t = t.rsplit("/guest-invite/", 1)[1]
    return t.strip().strip("/")


def invite_usable(inv: Optional[OrgGuestInvite]) -> Optional[str]:
    """None when it can be accepted, else the reason."""
    if inv is None:
        return "This invite link is invalid"
    if inv.revoked_at is not None:
        return "This invite link was revoked"
    if inv.expires_at is not None and inv.expires_at <= _now():
        return "This invite link has expired"
    if inv.max_uses is not None and (inv.use_count or 0) >= inv.max_uses:
        return "This invite link has been used up"
    return None


# ─── Request bodies ──────────────────────────────────────────────────────────


class InviteCreate(BaseModel):
    label: Optional[str] = Field(None, max_length=120)
    max_uses: Optional[int] = Field(1, ge=1, le=10000, description="1 = single-use; null = unlimited")
    expires_in_hours: Optional[int] = Field(168, ge=1, le=24 * 365)
    target_email: Optional[str] = Field(None, max_length=255)
    target_phone: Optional[str] = Field(None, max_length=20)
    role_id: Optional[int] = None
    grants: Optional[dict] = None
    membership_days: Optional[int] = Field(None, ge=1, le=3650)


class InviteUpdate(BaseModel):
    """Only the fields sent change. expires_in_hours counts from now; null
    means the invite never expires. max_uses null means unlimited."""
    label: Optional[str] = Field(None, max_length=120)
    max_uses: Optional[int] = Field(None, ge=1, le=10000)
    expires_in_hours: Optional[int] = Field(None, ge=1, le=24 * 365)
    target_email: Optional[str] = Field(None, max_length=255)
    target_phone: Optional[str] = Field(None, max_length=20)
    role_id: Optional[int] = None
    grants: Optional[dict] = None
    membership_days: Optional[int] = Field(None, ge=1, le=3650)


class GuestUpdate(BaseModel):
    role_id: Optional[int] = None
    grants: Optional[dict] = None
    expires_at: Optional[datetime] = None
    clear_expiry: bool = False


class GuestPolicy(BaseModel):
    allow_external_guest_memberships: bool


# ─── Routes ──────────────────────────────────────────────────────────────────


def install_org_guest_routes(app: FastAPI, get_current_user, get_database_session,
                             audit: Callable[[Session, int, str, str], None],
                             notify: Optional[Callable] = None,
                             disconnect: Optional[Callable] = None,
                             get_admin_user=None):
    """notify(user_ids, payload) and disconnect(user_id) are optional async callbacks.
    get_admin_user, when given, adds the platform admin routes (/admin/guest-*)."""
    from org_roles import BUILTIN_ROLES, OrgRole, ensure_builtin_roles

    async def _notify(user_ids, payload):
        if notify:
            await notify(list(user_ids), payload)

    def _require_admin(db: Session, user) -> int:
        if not is_host_guest_admin(user):
            raise HTTPException(status_code=403, detail="Organization admin access required")
        org_id = active_org_id(user)
        if not org_id:
            raise HTTPException(status_code=403, detail="Your account is not attached to an organization")
        return int(org_id)

    def _host_invite(db: Session, org_id: int, invite_id: int) -> OrgGuestInvite:
        inv = db.query(OrgGuestInvite).filter(OrgGuestInvite.id == invite_id, OrgGuestInvite.organization_id == org_id).first()
        if not inv:
            raise HTTPException(status_code=404, detail="Invite not found")
        return inv

    def _guest_role(db: Session, org_id: int, role_id: Optional[int]) -> OrgRole:
        roles = ensure_builtin_roles(db, org_id)
        if role_id is None:
            return roles["guest"]
        role = db.query(OrgRole).filter(OrgRole.id == role_id, OrgRole.organization_id == org_id).first()
        if not role:
            raise HTTPException(status_code=404, detail="Role not found")
        if role.key in ("owner", "admin"):
            raise HTTPException(status_code=400, detail="Guests can only have the Guest role or a custom role")
        return role

    def _org_name(db: Session, org_id: Optional[int]) -> Optional[str]:
        if not org_id:
            return None
        o = db.query(Organization.name).filter(Organization.id == org_id).first()
        return o[0] if o else None

    def _invite_dict(inv: OrgGuestInvite, db: Session) -> dict:
        role = db.query(OrgRole).filter(OrgRole.id == inv.role_id).first() if inv.role_id else None
        return {
            "id": inv.id, "label": inv.label, "max_uses": inv.max_uses, "use_count": inv.use_count or 0,
            "expires_at": inv.expires_at.isoformat() if inv.expires_at else None,
            "revoked": inv.revoked_at is not None, "usable": invite_usable(inv) is None,
            "target_email": inv.target_email, "target_phone": inv.target_phone,
            "role": {"id": role.id, "name": role.name} if role else None,
            "grants": normalize_grants(inv.grants), "membership_days": inv.membership_days,
            "created_at": inv.created_at.isoformat() if inv.created_at else None,
            # Only the host's admins see these (every route using this checks _require_admin).
            "link_available": bool(inv.token),
            "link": f"{INVITE_LINK_PREFIX}{inv.token}" if inv.token else None,
            "web_link": f"{INVITE_WEB_BASE}/{inv.token}" if inv.token else None,
        }

    def _guest_dict(m: OrgGuestMembership, db: Session) -> dict:
        u = db.query(User).filter(User.id == m.user_id).first()
        role = db.query(OrgRole).filter(OrgRole.id == m.role_id).first() if m.role_id else None
        return {
            "id": m.id, "user_id": m.user_id,
            "username": u.username if u else None, "full_name": u.full_name if u else None,
            "profile_picture": f"/users/{u.id}/profile-picture" if u and u.profile_picture_path else None,
            "home_organization": _org_name(db, u.organization_id) if u else None,
            "status": m.status if m.status != "active" or membership_usable(db, m, u) else "inactive",
            "role": {"id": role.id, "name": role.name} if role else None,
            "grants": normalize_grants(m.grants),
            "expires_at": m.expires_at.isoformat() if m.expires_at else None,
            "created_at": m.created_at.isoformat() if m.created_at else None,
        }

    def _drop_host_access(db: Session, m: OrgGuestMembership):
        """Remove the guest from the host's groups/channels and Drive shares."""
        gids = [g for (g,) in db.query(Group.id).filter(Group.organization_id == m.organization_id).all()]
        if gids:
            db.query(GroupMember).filter(GroupMember.user_id == m.user_id,
                                         GroupMember.group_id.in_(gids)).delete(synchronize_session=False)
        try:
            from drive.models import DriveItem, DriveItemPermission
            item_ids = db.query(DriveItem.id).filter(DriveItem.organization_id == m.organization_id)
            db.query(DriveItemPermission).filter(DriveItemPermission.user_id == m.user_id,
                                                 DriveItemPermission.item_id.in_(item_ids)).delete(synchronize_session=False)
        except ImportError:  # pragma: no cover - drive is optional in some deployments
            pass

    def _add_to_groups(db: Session, m: OrgGuestMembership, group_ids: Iterable[int]):
        have = {g for (g,) in db.query(GroupMember.group_id).filter(GroupMember.user_id == m.user_id).all()}
        valid = {g for (g,) in db.query(Group.id).filter(Group.id.in_(list(group_ids) or [-1]),
                                                         Group.organization_id == m.organization_id).all()}
        for gid in sorted(valid - have):
            db.add(GroupMember(group_id=gid, user_id=m.user_id, role="member"))
        return sorted(valid - have)

    # ── Host organization admins ──

    @app.get("/organization/guest-invites")
    async def list_invites(current_user=Depends(get_current_user), db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        rows = db.query(OrgGuestInvite).filter(OrgGuestInvite.organization_id == org_id).order_by(OrgGuestInvite.id.desc()).all()
        return {"invites": [_invite_dict(r, db) for r in rows]}

    @app.post("/organization/guest-invites", status_code=201)
    async def create_invite(body: InviteCreate, current_user=Depends(get_current_user),
                            db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        role = _guest_role(db, org_id, body.role_id)
        grants = validate_grants(db, org_id, body.grants)
        token = secrets.token_urlsafe(24)
        inv = OrgGuestInvite(
            organization_id=org_id, token_hash=_hash(token), token=token, created_by_id=int(current_user.id),
            label=(body.label or "").strip() or None, max_uses=body.max_uses,
            expires_at=_now() + timedelta(hours=body.expires_in_hours) if body.expires_in_hours else None,
            target_email=(body.target_email or "").strip().lower() or None,
            target_phone=(body.target_phone or "").strip() or None,
            role_id=role.id, grants=grants, membership_days=body.membership_days,
        )
        db.add(inv)
        db.flush()
        audit(db, int(current_user.id), "org_guest_invite_created", f"Guest invite {inv.id} for organization {org_id}")
        db.commit()
        out = _invite_dict(inv, db)
        out["token"] = token
        return out

    @app.get("/organization/guest-invites/{invite_id}")
    async def get_invite(invite_id: int, current_user=Depends(get_current_user),
                         db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        return _invite_dict(_host_invite(db, org_id, invite_id), db)

    @app.patch("/organization/guest-invites/{invite_id}")
    async def update_invite(invite_id: int, body: InviteUpdate, current_user=Depends(get_current_user),
                            db: Session = Depends(get_database_session)):
        """Change an invite's settings. The link stays the same; people who
        already accepted keep their own membership settings (edit those under
        Guests)."""
        org_id = _require_admin(db, current_user)
        inv = _host_invite(db, org_id, invite_id)
        if inv.revoked_at is not None:
            raise HTTPException(status_code=409, detail="This invite was revoked. Create a new one instead.")
        sent = body.model_fields_set
        if "label" in sent:
            inv.label = (body.label or "").strip() or None
        if "max_uses" in sent:
            if body.max_uses is not None and body.max_uses < (inv.use_count or 0):
                raise HTTPException(status_code=400, detail=f"This invite was already used {inv.use_count} time(s); allow at least that many.")
            inv.max_uses = body.max_uses
        if "expires_in_hours" in sent:
            inv.expires_at = _now() + timedelta(hours=body.expires_in_hours) if body.expires_in_hours else None
        if "target_email" in sent:
            inv.target_email = (body.target_email or "").strip().lower() or None
        if "target_phone" in sent:
            inv.target_phone = (body.target_phone or "").strip() or None
        if "role_id" in sent:
            inv.role_id = _guest_role(db, org_id, body.role_id).id
        if "grants" in sent:
            inv.grants = validate_grants(db, org_id, body.grants)
        if "membership_days" in sent:
            inv.membership_days = body.membership_days
        audit(db, int(current_user.id), "org_guest_invite_updated",
              f"Guest invite {inv.id}: changed {', '.join(sorted(sent)) or 'nothing'}")
        db.commit()
        return _invite_dict(inv, db)

    @app.delete("/organization/guest-invites/{invite_id}", status_code=204)
    async def revoke_invite(invite_id: int, current_user=Depends(get_current_user),
                            db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        inv = db.query(OrgGuestInvite).filter(OrgGuestInvite.id == invite_id, OrgGuestInvite.organization_id == org_id).first()
        if not inv:
            raise HTTPException(status_code=404, detail="Invite not found")
        if inv.revoked_at is None:
            inv.revoked_at = _now()
            audit(db, int(current_user.id), "org_guest_invite_revoked", f"Guest invite {inv.id}")
            db.commit()

    @app.get("/organization/guests")
    async def list_guests(current_user=Depends(get_current_user), db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        rows = db.query(OrgGuestMembership).filter(OrgGuestMembership.organization_id == org_id).order_by(
            OrgGuestMembership.id.desc()).all()
        return {"guests": [_guest_dict(m, db) for m in rows]}

    @app.get("/organization/guest-options")
    async def guest_options(current_user=Depends(get_current_user), db: Session = Depends(get_database_session)):
        """What the permission editor can pick from: departments, people, groups, roles."""
        org_id = _require_admin(db, current_user)
        ensure_builtin_roles(db, org_id)
        db.commit()
        people = db.query(User).filter(User.organization_id == org_id, User.is_active == True,  # noqa: E712
                                       User.organization_role != "viewer").order_by(User.full_name).all()
        depts = sorted({(u.department or "").strip() for u in people if (u.department or "").strip()})
        groups = db.query(Group).filter(Group.organization_id == org_id, Group.is_archived == False).order_by(Group.name).all()  # noqa: E712
        roles = db.query(OrgRole).filter(OrgRole.organization_id == org_id,
                                         ~OrgRole.key.in_(["owner", "admin"])).order_by(OrgRole.id).all()
        return {
            "departments": depts,
            "people": [{"id": u.id, "username": u.username, "full_name": u.full_name, "department": u.department}
                       for u in people],
            "groups": [{"id": g.id, "name": g.name, "kind": g.kind} for g in groups],
            "roles": [{"id": r.id, "key": r.key, "name": r.name} for r in roles],
            "defaults": DEFAULT_GRANTS,
        }

    @app.patch("/organization/guests/{membership_id}")
    async def update_guest(membership_id: int, body: GuestUpdate, current_user=Depends(get_current_user),
                           db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        m = db.query(OrgGuestMembership).filter(OrgGuestMembership.id == membership_id,
                                                OrgGuestMembership.organization_id == org_id).first()
        if not m:
            raise HTTPException(status_code=404, detail="Guest not found")
        if m.status != "active":
            raise HTTPException(status_code=400, detail="This guest's access has ended; send a new invite")
        if body.role_id is not None:
            m.role_id = _guest_role(db, org_id, body.role_id).id
        added: List[int] = []
        if body.grants is not None:
            old = normalize_grants(m.grants)
            new = validate_grants(db, org_id, body.grants)
            removed_groups = set(old["groups"]["group_ids"]) - set(new["groups"]["group_ids"])
            if removed_groups:
                db.query(GroupMember).filter(GroupMember.user_id == m.user_id,
                                             GroupMember.group_id.in_(removed_groups)).delete(synchronize_session=False)
            if new["drive"] == "none":
                try:
                    from drive.models import DriveItem, DriveItemPermission
                    item_ids = db.query(DriveItem.id).filter(DriveItem.organization_id == org_id)
                    db.query(DriveItemPermission).filter(DriveItemPermission.user_id == m.user_id,
                                                         DriveItemPermission.item_id.in_(item_ids)).delete(synchronize_session=False)
                except ImportError:  # pragma: no cover
                    pass
            m.grants = new
            added = _add_to_groups(db, m, new["groups"]["group_ids"])
        if body.clear_expiry:
            m.expires_at = None
        elif body.expires_at is not None:
            m.expires_at = body.expires_at.replace(tzinfo=None)
        audit(db, int(current_user.id), "org_guest_updated", f"Guest membership {m.id} updated")
        db.commit()
        await _notify([m.user_id], {"type": "org_membership_updated",
                                    "data": {"organization_id": org_id, "groups_added": added}})
        return _guest_dict(m, db)

    @app.delete("/organization/guests/{membership_id}", status_code=204)
    async def revoke_guest(membership_id: int, current_user=Depends(get_current_user),
                           db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        m = db.query(OrgGuestMembership).filter(OrgGuestMembership.id == membership_id,
                                                OrgGuestMembership.organization_id == org_id).first()
        if not m:
            raise HTTPException(status_code=404, detail="Guest not found")
        if m.status == "active":
            m.status = "revoked"
            m.revoked_at = _now()
            m.revoked_by_id = int(current_user.id)
            _drop_host_access(db, m)
            audit(db, int(current_user.id), "org_guest_revoked", f"Guest membership {m.id} revoked")
            db.commit()
            await _notify([m.user_id], {"type": "org_membership_revoked", "data": {"organization_id": org_id}})

    # ── Home organization ──

    @app.get("/organization/outbound-guests")
    async def outbound_guests(current_user=Depends(get_current_user), db: Session = Depends(get_database_session)):
        """Where this organization's staff are guests elsewhere."""
        org_id = _require_admin(db, current_user)
        org = db.query(Organization).filter(Organization.id == org_id).first()
        rows = (db.query(OrgGuestMembership, User).join(User, User.id == OrgGuestMembership.user_id)
                .filter(User.organization_id == org_id, OrgGuestMembership.status == "active").all())
        return {
            "allow_external_guest_memberships": _org_allows_outbound(db, org_id),
            "memberships": [{
                "user_id": u.id, "username": u.username, "full_name": u.full_name,
                "organization": _org_name(db, m.organization_id),
                "since": m.created_at.isoformat() if m.created_at else None,
                "expires_at": m.expires_at.isoformat() if m.expires_at else None,
            } for m, u in rows],
            "organization": org.name if org else None,
        }

    @app.put("/organization/guest-policy")
    async def set_guest_policy(body: GuestPolicy, current_user=Depends(get_current_user),
                               db: Session = Depends(get_database_session)):
        org_id = _require_admin(db, current_user)
        org = db.query(Organization).filter(Organization.id == org_id).first()
        org.allow_external_guest_memberships = bool(body.allow_external_guest_memberships)
        audit(db, int(current_user.id), "org_guest_policy_set",
              f"allow_external_guest_memberships={org.allow_external_guest_memberships}")
        db.commit()
        if not org.allow_external_guest_memberships:
            staff = [u for (u,) in db.query(User.id).filter(User.organization_id == org_id).all()]
            affected = [int(m.user_id) for m in db.query(OrgGuestMembership).filter(
                OrgGuestMembership.user_id.in_(staff or [-1]), OrgGuestMembership.status == "active").all()]
            if affected:
                await _notify(sorted(set(affected)), {"type": "org_membership_suspended", "data": {}})
        return {"allow_external_guest_memberships": org.allow_external_guest_memberships}

    # ── The invited user ──

    def _load_invite(db: Session, raw: str) -> OrgGuestInvite:
        token = parse_invite_token(raw)
        inv = db.query(OrgGuestInvite).filter(OrgGuestInvite.token_hash == _hash(token)).first() if token else None
        reason = invite_usable(inv)
        if reason:
            raise HTTPException(status_code=404 if inv is None else 410, detail=reason)
        return inv

    def _accept_block(db: Session, user, inv: OrgGuestInvite) -> Optional[str]:
        is_platform_admin = bool(getattr(user, "is_admin", False))
        # Organization accounts and org admins may join another organization as
        # guests like any staff member. In the host organization they act in
        # a guest context, where their home admin privileges don't apply
        # (org_privileges._guest_context).
        if getattr(user, "organization_id", None) == inv.organization_id:
            return "You are already a member of this organization"
        # Platform admins (admin, super admin) may join as guests too, with or
        # without a home organization; everyone else needs one.
        if not getattr(user, "organization_id", None) and not is_platform_admin:
            return "You need a home organization before joining another one"
        if not _org_allows_outbound(db, user.organization_id):
            return "Your organization does not allow joining other organizations"
        if inv.target_email and (getattr(user, "email", None) or "").strip().lower() != inv.target_email:
            return "This invite was sent to someone else"
        if inv.target_phone and (getattr(user, "phone_number", None) or "").strip() != inv.target_phone:
            return "This invite was sent to someone else"
        return None

    def _member_ids(db: Session, org_id: int) -> List[int]:
        """The organization's active people (not the organization account itself)."""
        return [int(i) for (i,) in db.query(User.id).filter(
            User.organization_id == org_id, User.is_active == True,  # noqa: E712
            or_(User.user_type.is_(None), User.user_type != "organization")).all()]

    @app.get("/guest-invites/{token:path}/public")
    async def public_invite_preview(token: str, db: Session = Depends(get_database_session)):
        """What the web link page shows before sign-in: the organization's name
        and size. Anyone holding the link may see this, like a group link."""
        inv = _load_invite(db, token)
        return {
            "organization": {"name": _org_name(db, inv.organization_id)},
            "member_count": len(_member_ids(db, inv.organization_id)),
        }

    @app.get("/guest-invites/{token:path}/preview")
    async def preview_invite(token: str, current_user=Depends(get_current_user),
                             db: Session = Depends(get_database_session)):
        inv = _load_invite(db, token)
        g = normalize_grants(inv.grants)
        existing = db.query(OrgGuestMembership).filter(OrgGuestMembership.user_id == int(current_user.id),
                                                       OrgGuestMembership.organization_id == inv.organization_id).first()
        groups = db.query(Group.name).filter(Group.id.in_(g["groups"]["group_ids"] or [-1])).all()
        member_ids = _member_ids(db, inv.organization_id)
        return {
            "organization": {"id": inv.organization_id, "name": _org_name(db, inv.organization_id)},
            "label": inv.label,
            "already_member": bool(existing and membership_usable(db, existing, current_user)),
            "blocked_reason": _accept_block(db, current_user, inv),
            # Like a WhatsApp group link: the size, and the people you know there.
            "member_count": len(member_ids),
            **mutuals_preview(db, int(current_user.id), member_ids),
            "summary": {
                "directory": g["directory"]["mode"], "dm": g["dm"], "calls": g["calls"],
                "groups": [n for (n,) in groups], "drive": g["drive"],
                "membership_days": inv.membership_days,
            },
        }

    @app.post("/guest-invites/{token:path}/accept")
    async def accept_invite(token: str, current_user=Depends(get_current_user),
                            db: Session = Depends(get_database_session)):
        inv = _load_invite(db, token)
        block = _accept_block(db, current_user, inv)
        if block:
            raise HTTPException(status_code=403, detail=block)
        m = db.query(OrgGuestMembership).filter(OrgGuestMembership.user_id == int(current_user.id),
                                                OrgGuestMembership.organization_id == inv.organization_id).first()
        if m and membership_usable(db, m, current_user):
            raise HTTPException(status_code=409, detail="You are already a guest in this organization")
        expires = _now() + timedelta(days=inv.membership_days) if inv.membership_days else None
        if m is None:
            m = OrgGuestMembership(user_id=int(current_user.id), organization_id=inv.organization_id)
            db.add(m)
        m.status = "active"
        m.role_id = inv.role_id
        m.grants = normalize_grants(inv.grants)
        m.invited_by_id = inv.created_by_id
        m.invite_id = inv.id
        m.expires_at = expires
        m.revoked_at = None
        m.revoked_by_id = None
        inv.use_count = (inv.use_count or 0) + 1
        db.flush()
        _add_to_groups(db, m, m.grants["groups"]["group_ids"])
        audit(db, int(current_user.id), "org_guest_joined",
              f"{current_user.username} joined organization {inv.organization_id} as a guest (invite {inv.id})")
        db.commit()
        admins = [int(u.id) for u in db.query(User).filter(User.organization_id == inv.organization_id,
                                                           User.user_type == "organization").all()]
        await _notify(admins, {"type": "org_guest_joined",
                               "data": {"organization_id": inv.organization_id, "user_id": int(current_user.id)}})
        return {"organization": {"id": inv.organization_id, "name": _org_name(db, inv.organization_id)},
                "membership_id": m.id, "role": "guest"}

    @app.post("/guest-invites/{token:path}/decline", status_code=204)
    async def decline_invite(token: str, current_user=Depends(get_current_user),
                             db: Session = Depends(get_database_session)):
        inv = _load_invite(db, token)
        # A personal single-use invite is spent by declining it; a shared link is left alone.
        if inv.max_uses == 1 and (inv.target_email or inv.target_phone) and _accept_block(db, current_user, inv) is None:
            inv.revoked_at = _now()
            audit(db, int(current_user.id), "org_guest_invite_declined", f"Guest invite {inv.id}")
            db.commit()

    @app.get("/me/organizations")
    async def my_organizations(current_user=Depends(get_current_user), db: Session = Depends(get_database_session)):
        """Home organization plus every usable guest membership, for the org switcher."""
        home_id = getattr(current_user, "organization_id", None)
        out = []
        if home_id:
            out.append({"id": int(home_id), "name": _org_name(db, home_id), "role": "home"})
        for m in db.query(OrgGuestMembership).filter(OrgGuestMembership.user_id == int(current_user.id),
                                                     OrgGuestMembership.status == "active").all():
            if membership_usable(db, m, current_user):
                out.append({"id": m.organization_id, "name": _org_name(db, m.organization_id), "role": "guest",
                            "membership_id": m.id, "grants": normalize_grants(m.grants),
                            "expires_at": m.expires_at.isoformat() if m.expires_at else None})
        return {"organizations": out, "active_organization_id": active_org_id(current_user)}

    @app.get("/me/organizations/unread")
    async def my_unread_by_org(current_user=Depends(get_current_user), db: Session = Depends(get_database_session)):
        """Unread direct messages per organization, for the org switcher badge."""
        return {"unread": {str(k): v for k, v in unread_by_org(db, current_user).items()}}

    @app.post("/me/organizations/{org_id}/leave", status_code=204)
    async def leave_organization(org_id: int, current_user=Depends(get_current_user),
                                 db: Session = Depends(get_database_session)):
        m = db.query(OrgGuestMembership).filter(OrgGuestMembership.user_id == int(current_user.id),
                                                OrgGuestMembership.organization_id == org_id,
                                                OrgGuestMembership.status == "active").first()
        if not m:
            raise HTTPException(status_code=404, detail="You are not a guest in that organization")
        m.status = "left"
        m.revoked_at = _now()
        _drop_host_access(db, m)
        audit(db, int(current_user.id), "org_guest_left", f"Left organization {org_id}")
        db.commit()

    @app.get("/users/{ident}/organizations")
    async def user_organizations(ident: str, current_user=Depends(get_current_user),
                                 db: Session = Depends(get_database_session)):
        """"Member of" badges on a profile: the target's home organization and,
        among the target's guest memberships, only those in organizations the
        viewer is in too (so nobody learns about unrelated organizations)."""
        q = db.query(User).filter(User.is_active == True)  # noqa: E712
        target = (q.filter(User.id == int(ident)) if ident.isdigit() else q.filter(User.username == ident.strip().lower())).first()
        if not target or not can_reach(current_user, target, "see", db):
            raise HTTPException(status_code=404, detail="User not found")
        org_id = active_org_id(current_user)
        viewer_orgs = {getattr(current_user, "organization_id", None)} | {
            m.organization_id for m in db.query(OrgGuestMembership).filter(
                OrgGuestMembership.user_id == int(current_user.id), OrgGuestMembership.status == "active").all()}
        out = []
        if target.organization_id:
            out.append({"id": target.organization_id, "name": _org_name(db, target.organization_id), "role": "home"})
        for m in db.query(OrgGuestMembership).filter(OrgGuestMembership.user_id == target.id,
                                                     OrgGuestMembership.status == "active").all():
            if m.organization_id in viewer_orgs and membership_usable(db, m, target):
                out.append({"id": m.organization_id, "name": _org_name(db, m.organization_id), "role": "guest"})
        return {"user_id": target.id, "organizations": out,
                "is_guest_here": bool(org_id and target.organization_id != org_id)}

    if get_admin_user is None:
        return

    # ── Platform admins (pager-admin) ──

    def _require_admin_writer(user):
        if getattr(user, "admin_role", None) == "operator":
            raise HTTPException(status_code=403, detail="Operators can view guest memberships but not change them")

    def _admin_membership_dict(m: OrgGuestMembership, db: Session) -> dict:
        d = _guest_dict(m, db)
        d["organization"] = {"id": m.organization_id, "name": _org_name(db, m.organization_id)}
        d["revoked_at"] = m.revoked_at.isoformat() if m.revoked_at else None
        return d

    @app.get("/admin/guest-memberships")
    async def admin_list_guest_memberships(organization_id: Optional[int] = None, status: Optional[str] = None,
                                           current_user=Depends(get_admin_user),
                                           db: Session = Depends(get_database_session)):
        """Every cross-organization guest membership. organization_id matches either
        the host organization or the guest's home organization."""
        q = db.query(OrgGuestMembership)
        if organization_id is not None:
            home_ids = [u for (u,) in db.query(User.id).filter(User.organization_id == organization_id).all()]
            q = q.filter(or_(OrgGuestMembership.organization_id == organization_id,
                             OrgGuestMembership.user_id.in_(home_ids or [-1])))
        if status:
            q = q.filter(OrgGuestMembership.status == status)
        rows = q.order_by(OrgGuestMembership.id.desc()).limit(1000).all()
        return {"memberships": [_admin_membership_dict(m, db) for m in rows], "count": len(rows)}

    @app.delete("/admin/guest-memberships/{membership_id}", status_code=204)
    async def admin_revoke_guest_membership(membership_id: int, current_user=Depends(get_admin_user),
                                            db: Session = Depends(get_database_session)):
        _require_admin_writer(current_user)
        m = db.query(OrgGuestMembership).filter(OrgGuestMembership.id == membership_id).first()
        if not m:
            raise HTTPException(status_code=404, detail="Guest membership not found")
        if m.status == "active":
            m.status = "revoked"
            m.revoked_at = _now()
            m.revoked_by_id = int(current_user.id)
            _drop_host_access(db, m)
            audit(db, int(current_user.id), "admin_org_guest_revoked", f"Guest membership {m.id} revoked by platform admin")
            db.commit()
            await _notify([m.user_id], {"type": "org_membership_revoked", "data": {"organization_id": m.organization_id}})

    @app.get("/admin/guest-invites")
    async def admin_list_guest_invites(organization_id: Optional[int] = None, current_user=Depends(get_admin_user),
                                       db: Session = Depends(get_database_session)):
        q = db.query(OrgGuestInvite)
        if organization_id is not None:
            q = q.filter(OrgGuestInvite.organization_id == organization_id)
        rows = q.order_by(OrgGuestInvite.id.desc()).limit(1000).all()
        out = []
        for inv in rows:
            d = _invite_dict(inv, db)
            d["organization"] = {"id": inv.organization_id, "name": _org_name(db, inv.organization_id)}
            out.append(d)
        return {"invites": out, "count": len(out)}

    @app.delete("/admin/guest-invites/{invite_id}", status_code=204)
    async def admin_revoke_guest_invite(invite_id: int, current_user=Depends(get_admin_user),
                                        db: Session = Depends(get_database_session)):
        _require_admin_writer(current_user)
        inv = db.query(OrgGuestInvite).filter(OrgGuestInvite.id == invite_id).first()
        if not inv:
            raise HTTPException(status_code=404, detail="Invite not found")
        if inv.revoked_at is None:
            inv.revoked_at = _now()
            audit(db, int(current_user.id), "admin_org_guest_invite_revoked", f"Guest invite {inv.id}")
            db.commit()

    @app.put("/admin/organizations/{organization_id}/guest-policy")
    async def admin_set_guest_policy(organization_id: int, body: GuestPolicy, current_user=Depends(get_admin_user),
                                     db: Session = Depends(get_database_session)):
        _require_admin_writer(current_user)
        org = db.query(Organization).filter(Organization.id == organization_id).first()
        if not org:
            raise HTTPException(status_code=404, detail="Organization not found")
        org.allow_external_guest_memberships = bool(body.allow_external_guest_memberships)
        audit(db, int(current_user.id), "admin_org_guest_policy_set",
              f"organization {org.id} allow_external_guest_memberships={org.allow_external_guest_memberships}")
        db.commit()
        return {"organization_id": org.id, "allow_external_guest_memberships": org.allow_external_guest_memberships}


def guest_counts(db: Session) -> Dict[int, Dict[str, int]]:
    """Per organization: active guests it hosts, and its staff who are guests elsewhere."""
    out: Dict[int, Dict[str, int]] = {}
    rows = db.query(OrgGuestMembership, User.organization_id).join(User, User.id == OrgGuestMembership.user_id).filter(
        OrgGuestMembership.status == "active").all()
    for m, home in rows:
        if not membership_usable(db, m):
            continue
        out.setdefault(int(m.organization_id), {"guests": 0, "outbound": 0})["guests"] += 1
        if home:
            out.setdefault(int(home), {"guests": 0, "outbound": 0})["outbound"] += 1
    return out
