"""Cross-organization guest membership: invites, active-org context and scope
enforcement, end to end through the real app on in-memory SQLite.

Login is replaced by a token that is the username (Authorization: Bearer
<username>). Everything else (org header, routes, permission checks) is the
production code path.
"""

from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

import fastapi_mobile_backend_postgresql as backend
import org_guests
from database_models import Base, Group, GroupMember, Organization, OrgAnnouncement, User
from org_guests import OrgGuestInvite, OrgGuestMembership

ACME, GLOBEX, INITECH = 1, 2, 3


@pytest.fixture
def env(monkeypatch):
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    def get_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    async def fake_token_user(db, token):
        user = db.query(User).filter(User.username == token, User.is_active == True).first()  # noqa: E712
        if not user:
            from fastapi import HTTPException
            raise HTTPException(status_code=401, detail="no user")
        return user

    sent = []

    async def fake_send(user_id, payload):
        sent.append((int(user_id), payload))
        return False

    async def no_push(*a, **k):
        return None

    monkeypatch.setattr(backend, "_user_for_session_token", fake_token_user)
    monkeypatch.setattr(backend.ws_manager, "send_to_user", fake_send)
    monkeypatch.setattr(backend, "push_to_user", no_push)
    backend.app.dependency_overrides[backend.get_database_session] = get_db

    db = Session()
    db.add_all([
        Organization(id=ACME, name="Acme", slug="acme", contact_name="A", contact_email="a@acme.test"),
        Organization(id=GLOBEX, name="Globex", slug="globex", contact_name="G", contact_email="g@globex.test"),
        Organization(id=INITECH, name="Initech", slug="initech", contact_name="I", contact_email="i@initech.test"),
    ])
    people = [
        # username, org, dept, user_type, privileges
        ("acme_org", ACME, None, "organization", None),
        ("alice", ACME, "Eng", "mobile", ["broadcast", "manage_staff", "call_control"]),
        ("andy", ACME, "Eng", "mobile", None),
        ("globex_org", GLOBEX, None, "organization", None),
        ("bob", GLOBEX, "Sales", "mobile", None),
        ("bea", GLOBEX, "Ops", "mobile", None),
        ("bmgr", GLOBEX, "Ops", "mobile", ["manage_staff"]),
        ("carl", INITECH, "Eng", "mobile", None),
        ("root", None, None, "mobile", None),
        ("op", None, None, "mobile", None),
    ]
    for i, (name, org, dept, utype, privs) in enumerate(people):
        db.add(User(username=name, phone_number=f"+1555000{i:03d}", email=f"{name}@example.test",
                    full_name=name.title(), department=dept, organization_id=org, user_type=utype,
                    organization_role="viewer" if utype == "organization" else "member",
                    org_privileges=privs, is_active=True))
    db.flush()
    u = {x.username: x for x in db.query(User).all()}
    u["root"].is_admin, u["root"].admin_role = True, "superadmin"
    u["op"].is_admin, u["op"].admin_role = True, "operator"
    projects = Group(name="Projects", created_by=u["bob"].id, organization_id=GLOBEX, kind="group")
    secret = Group(name="Board", created_by=u["bea"].id, organization_id=GLOBEX, kind="group")
    acme_group = Group(name="Acme Eng", created_by=u["andy"].id, organization_id=ACME, kind="group")
    db.add_all([projects, secret, acme_group])
    db.flush()
    db.add_all([GroupMember(group_id=projects.id, user_id=u["bob"].id, role="admin"),
                GroupMember(group_id=secret.id, user_id=u["bea"].id, role="admin"),
                GroupMember(group_id=acme_group.id, user_id=u["andy"].id, role="admin"),
                GroupMember(group_id=acme_group.id, user_id=u["alice"].id, role="member")])
    db.commit()
    ids = {k: v.id for k, v in u.items()}
    groups = {"projects": projects.id, "board": secret.id, "acme": acme_group.id}
    db.close()

    client = TestClient(backend.app)

    def call(method, path, who, org=None, **kw):
        headers = {"Authorization": f"Bearer {who}"}
        if org is not None:
            headers[org_guests.ORG_HEADER] = str(org)
        return client.request(method, path, headers=headers, **kw)

    yield type("Env", (), {"call": staticmethod(call), "Session": Session, "ids": ids, "groups": groups, "sent": sent})
    backend.app.dependency_overrides.pop(backend.get_database_session, None)


def _invite(env, who="globex_org", **body):
    body.setdefault("grants", {
        "directory": {"mode": "departments", "departments": ["Sales"]},
        "groups": {"group_ids": [env.groups["projects"]]},
        "drive": "none",
    })
    r = env.call("POST", "/organization/guest-invites", who, json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _join(env, who="alice", **body):
    inv = _invite(env, **body)
    r = env.call("POST", f"/guest-invites/{inv['token']}/accept", who)
    assert r.status_code == 200, r.text
    return inv, r.json()


def _usernames(resp):
    assert resp.status_code == 200, resp.text
    return {u["username"] for u in resp.json()}


# ─── Invites ─────────────────────────────────────────────────────────────────

def test_only_host_admins_create_invites(env):
    assert env.call("POST", "/organization/guest-invites", "bob", json={}).status_code == 403
    assert env.call("POST", "/organization/guest-invites", "bmgr", json={}).status_code == 201
    inv = _invite(env)
    assert inv["link"].startswith("dilarion://guest-invite/") and inv["token"]
    assert inv["web_link"].endswith("/guest-invite/" + inv["token"])
    with env.Session() as db:
        row = db.query(OrgGuestInvite).filter(OrgGuestInvite.id == inv["id"]).first()
        assert row.token_hash != inv["token"]  # only the hash is stored
    listed = env.call("GET", "/organization/guest-invites", "globex_org").json()["invites"]
    # Admins can copy the link again from the list; nobody else can list.
    assert listed[0]["web_link"] == inv["web_link"] and listed[0]["link_available"] is True
    assert env.call("GET", "/organization/guest-invites", "bob").status_code == 403


def test_review_and_edit_invite(env):
    inv = _invite(env, label="Consultant", max_uses=1)
    got = env.call("GET", f"/organization/guest-invites/{inv['id']}", "globex_org")
    assert got.status_code == 200 and got.json()["web_link"] == inv["web_link"]
    assert env.call("GET", f"/organization/guest-invites/{inv['id']}", "bob").status_code == 403
    assert env.call("GET", f"/organization/guest-invites/{inv['id']}", "acme_org").status_code == 404

    r = env.call("PATCH", f"/organization/guest-invites/{inv['id']}", "globex_org", json={
        "label": "Consultants", "max_uses": 5, "expires_in_hours": None,
        "target_email": "Alice@Example.test",
        "grants": {"directory": {"mode": "everyone"}, "groups": {"group_ids": []}, "drive": "none"},
        "membership_days": 30,
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["label"] == "Consultants" and body["max_uses"] == 5 and body["expires_at"] is None
    assert body["target_email"] == "alice@example.test" and body["membership_days"] == 30
    assert body["grants"]["directory"]["mode"] == "everyone"
    assert body["web_link"] == inv["web_link"]  # same link after editing
    # Untouched fields stay as they were.
    r = env.call("PATCH", f"/organization/guest-invites/{inv['id']}", "globex_org", json={"label": "X"})
    assert r.json()["max_uses"] == 5 and r.json()["target_email"] == "alice@example.test"

    # The edited invite works with its new settings (alice now matches the email lock).
    assert env.call("POST", f"/guest-invites/{inv['token']}/accept", "alice").status_code == 200
    # Can't lower the limit below what's been used, or edit after revoking.
    assert env.call("PATCH", f"/organization/guest-invites/{inv['id']}", "globex_org", json={"max_uses": 1}).status_code == 200
    env.call("DELETE", f"/organization/guest-invites/{inv['id']}", "globex_org")
    assert env.call("PATCH", f"/organization/guest-invites/{inv['id']}", "globex_org", json={"label": "Y"}).status_code == 409
    assert env.call("PATCH", f"/organization/guest-invites/{inv['id']}", "bob", json={"label": "Y"}).status_code == 403


def test_cannot_lower_invite_limit_below_uses(env):
    inv = _invite(env, max_uses=3)
    assert env.call("POST", f"/guest-invites/{inv['token']}/accept", "alice").status_code == 200
    assert env.call("POST", f"/guest-invites/{inv['token']}/accept", "carl").status_code == 200
    r = env.call("PATCH", f"/organization/guest-invites/{inv['id']}", "globex_org", json={"max_uses": 1})
    assert r.status_code == 400


def test_old_invites_show_link_unavailable(env):
    inv = _invite(env)
    with env.Session() as db:
        db.query(OrgGuestInvite).filter(OrgGuestInvite.id == inv["id"]).update({"token": None})
        db.commit()
    listed = env.call("GET", "/organization/guest-invites", "globex_org").json()["invites"]
    assert listed[0]["link_available"] is False and listed[0]["web_link"] is None


def test_accept_shows_both_orgs_and_single_use(env):
    inv, joined = _join(env)
    assert joined["organization"]["name"] == "Globex"
    orgs = env.call("GET", "/me/organizations", "alice").json()["organizations"]
    assert [(o["name"], o["role"]) for o in orgs] == [("Acme", "home"), ("Globex", "guest")]
    # Single-use: nobody else can use it, and alice can't use it twice.
    assert env.call("POST", f"/guest-invites/{inv['token']}/accept", "andy").status_code == 410
    assert env.call("GET", f"/guest-invites/{inv['link']}/preview", "andy").status_code == 410


def test_invite_rules(env):
    inv = _invite(env, target_email="andy@example.test")
    assert env.call("POST", f"/guest-invites/{inv['token']}/accept", "alice").status_code == 403
    own = _invite(env, max_uses=None)
    assert env.call("POST", f"/guest-invites/{own['token']}/accept", "bob").status_code == 403  # already a member
    assert env.call("POST", f"/guest-invites/{own['token']}/accept", "globex_org").status_code == 403
    r = env.call("POST", "/organization/guest-invites", "globex_org",
                 json={"role_id": _role_id(env, GLOBEX, "admin")})
    assert r.status_code == 400  # guests can't be given admin roles
    r = env.call("POST", "/organization/guest-invites", "globex_org",
                 json={"grants": {"groups": {"group_ids": [env.groups["acme"]]}}})
    assert r.status_code == 400  # another organization's group
    env.call("DELETE", f"/organization/guest-invites/{own['id']}", "globex_org")
    assert env.call("POST", f"/guest-invites/{own['token']}/accept", "alice").status_code == 410
    expired = _invite(env)
    with env.Session() as db:
        db.query(OrgGuestInvite).filter(OrgGuestInvite.id == expired["id"]).update(
            {"expires_at": datetime.utcnow() - timedelta(minutes=1)})
        db.commit()
    assert env.call("POST", f"/guest-invites/{expired['token']}/accept", "alice").status_code == 410


def _role_id(env, org_id, key):
    env.call("GET", "/org/roles", "globex_org")  # creates the built-in roles
    from org_roles import OrgRole
    with env.Session() as db:
        return db.query(OrgRole).filter(OrgRole.organization_id == org_id, OrgRole.key == key).first().id


# ─── Active-organization context ─────────────────────────────────────────────

def test_org_header_needs_membership(env):
    _join(env)
    assert env.call("GET", "/users", "carl", org=GLOBEX).status_code == 403
    assert env.call("GET", "/users", "alice", org=INITECH).status_code == 403
    assert env.call("GET", "/users", "alice", org="nope").status_code == 400
    assert env.call("GET", "/users", "alice", org=ACME).status_code == 200  # home id is fine


# ─── Two-way directory scope ─────────────────────────────────────────────────

def test_directory_scope_both_ways(env):
    _join(env)
    # The guest in Globex sees only Sales (and herself); nothing from Acme.
    assert _usernames(env.call("GET", "/users", "alice", org=GLOBEX)) == {"alice", "bob"}
    # At home she still sees Acme only.
    assert "bob" not in _usernames(env.call("GET", "/users", "alice"))
    # Globex people outside her scope don't see her; those inside do, flagged as a guest.
    assert "alice" not in _usernames(env.call("GET", "/users", "bea"))
    bob_view = {u["username"]: u for u in env.call("GET", "/users", "bob").json()}
    assert bob_view["alice"]["is_guest"] is True
    assert bob_view["alice"]["home_organization"] == "Acme"
    assert bob_view["bea"]["is_guest"] is False
    # Host admins always see every guest. Acme people never see Globex.
    assert "alice" in _usernames(env.call("GET", "/users", "globex_org"))
    assert "alice" in _usernames(env.call("GET", "/users", "bmgr"))
    assert not {"bob", "bea"} & _usernames(env.call("GET", "/users", "andy"))


def test_search_hides_guest_home_department(env):
    _join(env)
    r = env.call("GET", "/search", "bob", params={"q": "ali"})
    assert r.status_code == 200, r.text
    people = {p["username"]: p for p in r.json()["people"]}
    assert people["alice"]["department"] is None and people["alice"]["is_guest"] is True
    r = env.call("GET", "/search", "bea", params={"q": "ali"})
    assert "alice" not in {p["username"] for p in r.json()["people"]}
    r = env.call("GET", "/search", "alice", org=GLOBEX, params={"q": "b"})
    assert {p["username"] for p in r.json()["people"]} == {"bob"}


def test_profile_badges_only_reveal_shared_orgs(env):
    _join(env)
    alice = env.ids["alice"]
    orgs = env.call("GET", f"/users/{alice}/organizations", "bob").json()["organizations"]
    assert [(o["name"], o["role"]) for o in orgs] == [("Acme", "home"), ("Globex", "guest")]
    # andy (Acme only) doesn't learn about Globex.
    orgs = env.call("GET", f"/users/{alice}/organizations", "andy").json()["organizations"]
    assert [o["name"] for o in orgs] == ["Acme"]
    assert env.call("GET", f"/users/{alice}/organizations", "bea").status_code == 404
    assert env.call("GET", f"/users/{alice}/organizations", "carl").status_code == 404
    assert len(env.call("GET", "/users/alice/organizations", "bob").json()["organizations"]) == 2


# ─── Messaging and calls follow the grant ────────────────────────────────────

def _dm(env, who, to, org=None):
    return env.call("POST", "/messages/send", who, org=org, json={"username": to, "message": "hi"})


def test_dm_scope(env):
    _join(env)
    assert _dm(env, "alice", "bob", GLOBEX).status_code == 200
    assert _dm(env, "alice", "bea", GLOBEX).status_code == 404
    assert _dm(env, "alice", "andy", GLOBEX).status_code == 404  # Acme people aren't reachable from Globex
    assert _dm(env, "alice", "andy").status_code == 200          # but are from home
    assert _dm(env, "bob", "alice").status_code == 200
    assert _dm(env, "bea", "alice").status_code == 404
    assert _dm(env, "andy", "bob").status_code == 404


def test_dm_grant_off_blocks_both_directions(env):
    _join(env, grants={"directory": {"mode": "everyone"}, "dm": False})
    assert _dm(env, "alice", "bob", GLOBEX).status_code == 404
    assert _dm(env, "bob", "alice").status_code == 404


def test_inbox_follows_active_org(env):
    _join(env)
    assert _dm(env, "alice", "bob", GLOBEX).status_code == 200
    assert _dm(env, "alice", "andy").status_code == 200

    def partners(org):
        msgs = env.call("GET", "/messages/inbox", "alice", org=org).json()["messages"]
        return {m["recipient"] for m in msgs}
    assert partners(GLOBEX) == {"bob"}
    assert partners(None) == {"andy"}


# ─── Admin powers never cross over ───────────────────────────────────────────

def test_org_account_can_join_another_org_as_guest(env):
    _join(env, who="acme_org")
    body = {"message": "hello"}
    # In Globex it is a guest: none of Acme's admin powers.
    assert env.call("POST", "/organization/broadcast", "acme_org", org=GLOBEX, json=body).status_code == 403
    assert env.call("GET", "/organization/staff", "acme_org", org=GLOBEX).status_code == 403
    assert env.call("POST", "/organization/guest-invites", "acme_org", org=GLOBEX, json={}).status_code == 403
    perms = env.call("GET", "/org/me/permissions", "acme_org", org=GLOBEX).json()
    assert perms["role"]["key"] == "guest"
    assert env.call("GET", "/organization/me/privileges", "acme_org", org=GLOBEX).json()["privileges"] == []
    # At home it is still the organization account.
    assert env.call("POST", "/organization/broadcast", "acme_org", json=body).status_code == 201


def test_home_privileges_stay_home(env):
    _join(env)
    body = {"message": "hello"}
    assert env.call("POST", "/organization/broadcast", "alice", org=GLOBEX, json=body).status_code == 403
    assert env.call("GET", "/organization/staff", "alice", org=GLOBEX).status_code == 403
    assert env.call("POST", "/organization/guest-invites", "alice", org=GLOBEX, json={}).status_code == 403
    assert env.call("GET", "/organization/guests", "alice", org=GLOBEX).status_code == 403
    perms = env.call("GET", "/org/me/permissions", "alice", org=GLOBEX).json()
    assert perms["role"]["key"] == "guest"
    assert not {"broadcast", "manage_staff", "call_control", "manage_roles"} & set(perms["permissions"])
    privs = env.call("GET", "/organization/me/privileges", "alice", org=GLOBEX).json()
    assert privs["privileges"] == []
    # At home her privileges still work.
    assert env.call("POST", "/organization/broadcast", "alice", json=body).status_code == 201


def test_broadcast_reaches_guests_per_grant(env):
    _join(env)
    r = env.call("POST", "/organization/broadcast", "globex_org", json={"message": "all hands"})
    assert r.status_code == 201
    assert any(uid == env.ids["alice"] and p["type"] == "org_broadcast" for uid, p in env.sent)
    assert env.call("GET", "/organization/broadcasts", "alice", org=GLOBEX).json()["count"] == 1
    # Acme's broadcasts stay in Acme.
    assert env.call("GET", "/organization/broadcasts", "alice").json()["count"] == 0
    gid = env.call("GET", "/organization/guests", "globex_org").json()["guests"][0]["id"]
    env.call("PATCH", f"/organization/guests/{gid}", "globex_org",
             json={"grants": {"directory": {"mode": "departments", "departments": ["Sales"]},
                              "groups": {"group_ids": [env.groups["projects"]]}, "broadcast_receive": False}})
    env.sent.clear()
    assert env.call("POST", "/organization/broadcast", "globex_org", json={"message": "again"}).status_code == 201
    assert not any(uid == env.ids["alice"] for uid, _ in env.sent)
    assert env.call("GET", "/organization/broadcasts", "alice", org=GLOBEX).json()["count"] == 0


# ─── Groups, channels, Drive ─────────────────────────────────────────────────

def test_groups_follow_grant_and_active_org(env):
    _join(env)
    names = lambda org: {g["name"] for g in env.call("GET", "/groups", "alice", org=org).json()}  # noqa: E731
    assert names(GLOBEX) == {"Projects"}
    assert names(None) == {"Acme Eng"}
    r = env.call("POST", "/groups/create", "alice", org=GLOBEX, json={"name": "Mine", "members": []})
    assert r.status_code == 403, r.text
    # Groups made at home belong to the home organization.
    r = env.call("POST", "/groups/create", "alice", json={"name": "Home team", "members": ["andy"]})
    assert r.status_code == 200, r.text
    assert "Home team" in names(None) and "Home team" not in names(GLOBEX)
    # A Globex member can't pull an Acme person (who is not a guest here) into a group.
    r = env.call("POST", "/groups/create", "bob", json={"name": "Mixed", "members": ["andy"]})
    assert r.status_code == 404
    assert env.call("GET", "/channels/browse", "alice", org=GLOBEX).json() == []


def test_drive_none_blocks_drive(env):
    _join(env)
    assert env.call("GET", "/drive/items", "alice", org=GLOBEX).status_code == 403
    assert env.call("GET", "/drive/items", "alice").status_code == 200


# ─── Edit and revoke ─────────────────────────────────────────────────────────

def test_admin_edits_scope_and_revokes(env):
    _join(env)
    gid = env.call("GET", "/organization/guests", "globex_org").json()["guests"][0]["id"]
    r = env.call("PATCH", f"/organization/guests/{gid}", "bmgr",
                 json={"grants": {"directory": {"mode": "everyone"}, "groups": {"group_ids": []}}})
    assert r.status_code == 200, r.text
    assert _usernames(env.call("GET", "/users", "alice", org=GLOBEX)) >= {"bob", "bea", "bmgr"}
    assert "alice" in _usernames(env.call("GET", "/users", "bea"))
    # Removing a group from the grant takes her out of it.
    assert env.call("GET", "/groups", "alice", org=GLOBEX).json() == []
    assert env.call("DELETE", f"/organization/guests/{gid}", "bob").status_code == 403
    assert env.call("DELETE", f"/organization/guests/{gid}", "globex_org").status_code == 204
    assert env.call("GET", "/users", "alice", org=GLOBEX).status_code == 403
    assert "alice" not in _usernames(env.call("GET", "/users", "bob"))
    assert _dm(env, "bob", "alice").status_code == 404
    assert [o["role"] for o in env.call("GET", "/me/organizations", "alice").json()["organizations"]] == ["home"]
    assert any(p["type"] == "org_membership_revoked" for _, p in env.sent)


def test_regranting_groups_re_adds_and_revoke_removes(env):
    _join(env, grants={"groups": {"group_ids": [env.groups["projects"], env.groups["board"]]}})
    with env.Session() as db:
        assert db.query(GroupMember).filter(GroupMember.user_id == env.ids["alice"]).count() == 3
    gid = env.call("GET", "/organization/guests", "globex_org").json()["guests"][0]["id"]
    env.call("DELETE", f"/organization/guests/{gid}", "globex_org")
    with env.Session() as db:
        left = {m.group_id for m in db.query(GroupMember).filter(GroupMember.user_id == env.ids["alice"]).all()}
    assert left == {env.groups["acme"]}  # her home group is untouched


def test_expired_membership_stops_working(env):
    _join(env)
    with env.Session() as db:
        db.query(OrgGuestMembership).update({"expires_at": datetime.utcnow() - timedelta(seconds=1)})
        db.commit()
    assert env.call("GET", "/users", "alice", org=GLOBEX).status_code == 403
    assert "alice" not in _usernames(env.call("GET", "/users", "bob"))


def test_guest_can_leave(env):
    _join(env)
    assert env.call("POST", f"/me/organizations/{GLOBEX}/leave", "alice").status_code == 204
    assert env.call("GET", "/users", "alice", org=GLOBEX).status_code == 403


# ─── Home organization's say ─────────────────────────────────────────────────

def test_home_org_sees_and_can_block(env):
    inv, _ = _join(env)
    out = env.call("GET", "/organization/outbound-guests", "acme_org").json()
    assert [(m["username"], m["organization"]) for m in out["memberships"]] == [("alice", "Globex")]
    assert env.call("GET", "/organization/outbound-guests", "andy").status_code == 403
    r = env.call("PUT", "/organization/guest-policy", "acme_org", json={"allow_external_guest_memberships": False})
    assert r.status_code == 200
    assert env.call("GET", "/users", "alice", org=GLOBEX).status_code == 403
    assert "alice" not in _usernames(env.call("GET", "/users", "bob"))
    fresh = _invite(env, max_uses=None)
    assert env.call("POST", f"/guest-invites/{fresh['token']}/accept", "andy").status_code == 403
    env.call("PUT", "/organization/guest-policy", "acme_org", json={"allow_external_guest_memberships": True})
    assert env.call("GET", "/users", "alice", org=GLOBEX).status_code == 200


# ─── Pure helpers ────────────────────────────────────────────────────────────

def test_guest_permissions_caps():
    from org_roles import ALL_PERMISSIONS
    grants = org_guests.normalize_grants({"dm": True, "calls": True, "ai": True, "whiteboard": "edit",
                                          "groups": {"create": True}, "start_meetings": True})
    perms = org_guests.guest_permissions(ALL_PERMISSIONS, grants)
    assert not perms & org_guests.GUEST_FORBIDDEN
    tight = org_guests.guest_permissions(ALL_PERMISSIONS, org_guests.normalize_grants(
        {"dm": False, "calls": False, "whiteboard": "none"}))
    assert not {"chat_private", "start_instant_meetings", "view_org_whiteboard", "create_groups"} & tight


def test_parse_invite_token():
    assert org_guests.parse_invite_token("dilarion://guest-invite/abc") == "abc"
    assert org_guests.parse_invite_token("https://x.test/guest-invite/abc/") == "abc"
    assert org_guests.parse_invite_token("  abc ") == "abc"


# ─── Backend completion: unread, meetings, calls, live updates, admin ────────

def test_unread_counts_per_org(env):
    _join(env)
    assert _dm(env, "bob", "alice").status_code == 200
    assert _dm(env, "andy", "alice").status_code == 200
    assert _dm(env, "andy", "alice").status_code == 200
    unread = env.call("GET", "/me/organizations/unread", "alice").json()["unread"]
    assert unread == {str(ACME): 2, str(GLOBEX): 1}


def test_meeting_invites_follow_scope(env):
    _join(env, grants={"directory": {"mode": "departments", "departments": ["Sales"]}, "start_meetings": True})
    from database_models import MeetingParticipant
    body = {"title": "Sync", "scheduled_at": "2027-01-05T10:00:00Z", "invitee_usernames": ["bob", "bea", "andy"]}
    r = env.call("POST", "/meetings/create", "alice", org=GLOBEX, json=body)
    assert r.status_code == 200, r.text
    with env.Session() as db:
        invited = {p.user_id for p in db.query(MeetingParticipant).all()}
    assert invited == {env.ids["alice"], env.ids["bob"]}
    # Another organization's group can't be used to invite people.
    r = env.call("POST", "/meetings/create", "bob", json={**body, "group_id": env.groups["acme"]})
    assert r.status_code == 404


def test_guest_needs_grant_to_schedule(env):
    _join(env)
    body = {"title": "Sync", "scheduled_at": "2027-01-05T10:00:00Z"}
    assert env.call("POST", "/meetings/create", "alice", org=GLOBEX, json=body).status_code == 403
    assert env.call("POST", "/meetings/create", "alice", json=body).status_code == 200


def test_status_updates_stay_in_shared_orgs(env):
    _join(env)
    env.sent.clear()
    r = env.call("POST", "/users/me/availability", "alice", json={"availability_status": "busy"})
    assert r.status_code == 200
    told = {uid for uid, p in env.sent if p["type"] == "availability_changed"}
    assert env.ids["andy"] in told and env.ids["bob"] in told  # home, and an in-scope Globex member
    assert env.ids["bea"] not in told and env.ids["carl"] not in told
    env.sent.clear()
    env.call("POST", "/users/me/availability", "carl", json={"availability_status": "away"})
    assert not ({uid for uid, p in env.sent} & {env.ids["alice"], env.ids["bob"], env.ids["andy"]})


def test_admin_guest_routes(env):
    _join(env)
    assert env.call("GET", "/admin/guest-memberships", "bob").status_code == 403
    rows = env.call("GET", "/admin/guest-memberships", "op", params={"organization_id": ACME}).json()["memberships"]
    assert [(m["username"], m["organization"]["name"], m["home_organization"]) for m in rows] == [("alice", "Globex", "Acme")]
    assert env.call("GET", "/admin/guest-memberships", "root", params={"organization_id": INITECH}).json()["count"] == 0
    orgs = {o["name"]: o for o in env.call("GET", "/admin/organizations", "root").json()}
    assert orgs["Globex"]["guest_count"] == 1 and orgs["Acme"]["outbound_guest_count"] == 1
    assert env.call("GET", "/admin/guest-invites", "root", params={"organization_id": GLOBEX}).json()["count"] == 1
    mid = rows[0]["id"]
    assert env.call("DELETE", f"/admin/guest-memberships/{mid}", "op").status_code == 403
    assert env.call("DELETE", f"/admin/guest-memberships/{mid}", "root").status_code == 204
    assert env.call("GET", "/users", "alice", org=GLOBEX).status_code == 403
    r = env.call("PUT", f"/admin/organizations/{ACME}/guest-policy", "root", json={"allow_external_guest_memberships": False})
    assert r.status_code == 200
    assert {o["name"]: o for o in env.call("GET", "/admin/organizations", "root").json()}["Acme"]["allow_external_guest_memberships"] is False


def test_websocket_events_carry_org_tags(env):
    """Events from a person, group or message say which of the recipient's
    organizations they belong to; one-organization users get no tag."""
    org_guests.clear_event_tag_cache()
    _join(env)  # alice (Acme) is a guest in Globex, sees Sales (bob) + Projects
    org_guests.clear_event_tag_cache()
    ids, g = env.ids, env.groups
    tag = lambda uid, ev: org_guests.tag_event(uid, ev, env.Session).get("organization_ids")  # noqa: E731
    # DM from a Globex colleague she can see: Globex only. From Acme: Acme only.
    assert tag(ids["alice"], {"type": "new_message", "data": {"sender_username": "bob"}}) == [GLOBEX]
    assert tag(ids["alice"], {"type": "new_message", "data": {"sender_username": "andy"}}) == [ACME]
    assert tag(ids["alice"], {"type": "typing", "sender": "andy", "is_typing": True}) == [ACME]
    assert tag(ids["alice"], {"type": "incoming_call", "data": {"caller_username": "bob"}}) == [GLOBEX]
    # Group events follow the group's organization.
    assert tag(ids["alice"], {"type": "new_group_message", "data": {"group_id": g["projects"]}}) == [GLOBEX]
    assert tag(ids["alice"], {"type": "group_updated", "data": {"group_id": g["acme"]}}) == [ACME]
    # A reaction on a DM is tagged by the other person in that DM.
    db = env.Session()
    from database_models import Message
    m = Message(sender_id=ids["alice"], recipient_id=ids["bob"], encrypted_content="x", content_type="text")
    db.add(m)
    db.commit()
    mid = m.id
    db.close()
    assert tag(ids["alice"], {"type": "message_reaction_updated", "data": {"message_id": mid, "group_id": None, "username": "bob"}}) == [GLOBEX]
    # Account events and one-organization users stay untagged.
    assert tag(ids["alice"], {"type": "auth_expired"}) is None
    assert tag(ids["bob"], {"type": "new_message", "data": {"sender_username": "alice"}}) is None
    # Already tagged broadcasts keep their organization.
    assert tag(ids["alice"], {"type": "org_broadcast", "organization_id": GLOBEX}) == [GLOBEX]
    assert tag(ids["alice"], {"type": "org_broadcast", "data": {"organization_id": GLOBEX}}) == [GLOBEX]


def _seed_dm(env, a, b):
    from database_models import Message
    with env.Session() as db:
        db.add(Message(sender_id=env.ids[a], recipient_id=env.ids[b], encrypted_content="x", content_type="text"))
        db.commit()


def test_invite_preview_shows_size_and_mutuals(env):
    _seed_dm(env, "bob", "alice")  # alice knows bob; nobody else in Globex
    inv = _invite(env, max_uses=None)
    p = env.call("GET", f"/guest-invites/{inv['token']}/preview", "alice").json()
    assert p["member_count"] == 3  # bob, bea, bmgr (not the organization account)
    assert p["mutual_count"] == 1
    assert [m["username"] for m in p["mutuals"]] == ["bob"]
    assert set(p["mutuals"][0]) == {"id", "username", "name", "has_profile_picture"}
    # Someone who knows nobody there sees only the size.
    p = env.call("GET", f"/guest-invites/{inv['token']}/preview", "andy").json()
    assert (p["member_count"], p["mutual_count"], p["mutuals"]) == (3, 0, [])


def test_public_invite_preview_needs_no_sign_in(env):
    inv = _invite(env, max_uses=None)
    r = env.call("GET", f"/guest-invites/{inv['token']}/public", "nobody-signed-in")
    assert r.status_code == 200, r.text
    assert r.json() == {"organization": {"name": "Globex"}, "member_count": 3}
    env.call("DELETE", f"/organization/guest-invites/{inv['id']}", "globex_org")
    assert env.call("GET", f"/guest-invites/{inv['token']}/public", "x").status_code == 410


def test_group_invite_preview_shows_mutuals(env):
    _seed_dm(env, "acme_org", "andy")
    with env.Session() as db:
        g = db.query(Group).filter(Group.id == env.groups["acme"]).first()
        g.invite_code = "acmecode123"
        db.commit()
    p = env.call("GET", "/groups/invite/acmecode123", "acme_org").json()
    assert p["member_count"] == 2
    assert p["mutual_count"] == 1 and p["mutuals"][0]["username"] == "andy"


def test_platform_admin_can_join_as_guest(env):
    inv, joined = _join(env, who="root")
    assert joined["organization"]["name"] == "Globex"
    orgs = env.call("GET", "/me/organizations", "root").json()["organizations"]
    assert [(o["name"], o["role"]) for o in orgs] == [("Globex", "guest")]
    # Switched into Globex, the admin acts there as a guest.
    perms = env.call("GET", "/org/me/permissions", "root", org=GLOBEX).json()
    assert perms["role"]["key"] == "guest"
    # An organization the admin never joined: header ignored, platform view as before.
    assert env.call("GET", "/me/organizations", "root", org=INITECH).status_code == 200
