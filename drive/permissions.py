"""Who may do what with a Drive item.

Checked on every request, in this order:
  1. Tenant boundary: the user's ``organization_id`` must equal the item's.
     Inactive or suspended users get nothing. The one exception is a platform
     admin (``is_admin`` with ``admin_role`` superadmin or admin; operators are
     not included): they act as owner of every organization's Drive and can
     approve its downloads, and choose which organization they are working in
     with the ``X-Drive-Organization`` header (see ``drive_org_id``).
  2. Deleted items (or items under a deleted folder) are invisible.
  3. The organization account (``is_org_account``) is owner of everything in
     its organization's Drive.
  4. Owning an item or any folder above it makes you owner.
  5. Explicit shares on the item or any folder above it (viewer / editor).
  6. ``visibility == "organization"`` on the item or a folder above gives
     every member viewer.
Guests from another organization (org_guests.py) follow their Drive grant:
"none" sees nothing, "shared" only what is shared with them (no
organization-visible items, no new top-level items), "member" acts as a member.
The highest role wins. Roles: viewer < editor < owner.

Reading bytes is not covered by any role: downloads and exports need an
approved download request (see downloads.py).
"""

from typing import Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from org_guests import active_org_id, guest_grants, normalize_grants, usable_membership
from org_privileges import has_explicit_org_privilege, is_org_account

from .models import DriveItem, DriveItemPermission

ROLE_RANK = {None: 0, "viewer": 1, "editor": 2, "owner": 3}
MAX_DEPTH = 64


def _best(a: Optional[str], b: Optional[str]) -> Optional[str]:
    return a if ROLE_RANK[a] >= ROLE_RANK[b] else b


def user_is_usable(user) -> bool:
    return bool(user is not None and getattr(user, "is_active", False)
                and getattr(user, "suspended_at", None) is None)


SITE_ADMIN_ROLES = {"superadmin", "admin"}


def is_site_admin(user) -> bool:
    """Platform superadmin or admin: full access to every organization's Drive."""
    return bool(user_is_usable(user) and getattr(user, "is_admin", False)
                and getattr(user, "admin_role", None) in SITE_ADMIN_ROLES)


def drive_org_id(user) -> Optional[int]:
    """The organization whose Drive this request works in: a member's own, or
    for a site admin the one they picked (set per request by routes.build_router)."""
    if is_site_admin(user):
        picked = getattr(user, "_drive_org_id", None)
        return int(picked) if picked else None
    own = active_org_id(user)
    return int(own) if own else None


def guest_drive_mode(user) -> Optional[str]:
    """None outside guest context, else the guest's Drive grant."""
    grants = guest_grants(user)
    return None if grants is None else grants.get("drive", "none")


def same_tenant(user, organization_id: Optional[int]) -> bool:
    """For the requesting user: the organization the request acts in. For any
    other user (a share target): a home member, or a guest whose Drive grant is
    not "none"."""
    if organization_id is not None and is_site_admin(user):
        return True
    if organization_id is None:
        return False
    if getattr(user, "_org_ctx", None) is not None:
        own = active_org_id(user)
        return own is not None and int(own) == int(organization_id) and guest_drive_mode(user) != "none"
    own = getattr(user, "organization_id", None)
    if own is not None and int(own) == int(organization_id):
        return True
    from sqlalchemy.orm import object_session
    db = object_session(user)
    m = usable_membership(db, int(user.id), int(organization_id), user) if db is not None else None
    return m is not None and normalize_grants(m.grants).get("drive") != "none"


def ancestors(db: Session, item: DriveItem):
    """The item and every folder above it, nearest first."""
    chain, seen, node = [], set(), item
    while node is not None and node.id not in seen and len(chain) < MAX_DEPTH:
        chain.append(node)
        seen.add(node.id)
        node = db.query(DriveItem).filter(DriveItem.id == node.parent_id).first() if node.parent_id else None
    return chain


def effective_role(db: Session, user, item: Optional[DriveItem]) -> Optional[str]:
    if item is None or not user_is_usable(user):
        return None
    if not same_tenant(user, item.organization_id):
        return None
    chain = ancestors(db, item)
    if any(node.deleted_at is not None for node in chain):
        return None
    if is_org_account(user) or is_site_admin(user):
        return "owner"
    uid = int(user.id)
    role = None
    ids = [node.id for node in chain]
    for node in chain:
        if int(node.owner_id) == uid:
            return "owner"
        if node.visibility == "organization" and guest_drive_mode(user) in (None, "member"):
            role = _best(role, "viewer")
    for perm in db.query(DriveItemPermission).filter(
        DriveItemPermission.item_id.in_(ids), DriveItemPermission.user_id == uid
    ).all():
        role = _best(role, perm.role if perm.role in ("viewer", "editor") else None)
    return role


def require_item(db: Session, user, item_id: str, need: str = "viewer",
                 kinds: Optional[Tuple[str, ...]] = None) -> Tuple[DriveItem, str]:
    """Load an item the user may act on. 404 when it does not exist, is in
    another organization, or the user has no access at all (so IDs from other
    tenants are indistinguishable from missing ones); 403 when the user can see
    it but needs a higher role."""
    item = db.query(DriveItem).filter(DriveItem.id == str(item_id)).first()
    role = effective_role(db, user, item)
    if item is None or role is None or (kinds and item.kind not in kinds):
        raise HTTPException(status_code=404, detail="Item not found")
    if ROLE_RANK[role] < ROLE_RANK[need]:
        raise HTTPException(status_code=403, detail=f"This needs {need} access")
    return item, role


def require_org_member(user) -> int:
    org_id = drive_org_id(user)
    if org_id and guest_drive_mode(user) == "none":
        raise HTTPException(status_code=403, detail="Guests in this organization cannot use Drive")
    if not org_id:
        if is_site_admin(user):
            raise HTTPException(status_code=400, detail="Choose an organization (X-Drive-Organization header)")
        raise HTTPException(status_code=403, detail="Drive needs an organization membership")
    return org_id


def is_download_approver(user, organization_id: int) -> bool:
    """The organization account, or staff explicitly granted approve_downloads,
    in the same organization as the request, or a platform superadmin/admin
    (any organization). "*" holders are not approvers unless granted
    approve_downloads by name."""
    if not user_is_usable(user) or not same_tenant(user, organization_id):
        return False
    return is_org_account(user) or is_site_admin(user) or has_explicit_org_privilege(user, "approve_downloads")
