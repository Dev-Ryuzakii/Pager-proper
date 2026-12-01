"""Who may do what with a Drive item.

Checked on every request, in this order:
  1. Tenant boundary: the user's ``organization_id`` must equal the item's.
     There is no exception, not even for site admins (they have the separate
     /admin/drive archive). Inactive or suspended users get nothing.
  2. Deleted items (or items under a deleted folder) are invisible.
  3. The organization account (``is_org_account``) is owner of everything in
     its organization's Drive.
  4. Owning an item or any folder above it makes you owner.
  5. Explicit shares on the item or any folder above it (viewer / editor).
  6. ``visibility == "organization"`` on the item or a folder above gives
     every member viewer.
The highest role wins. Roles: viewer < editor < owner.

Reading bytes is not covered by any role: downloads and exports need an
approved download request (see downloads.py).
"""

from typing import Optional, Tuple

from fastapi import HTTPException
from sqlalchemy.orm import Session

from org_privileges import has_explicit_org_privilege, is_org_account

from .models import DriveItem, DriveItemPermission

ROLE_RANK = {None: 0, "viewer": 1, "editor": 2, "owner": 3}
MAX_DEPTH = 64


def _best(a: Optional[str], b: Optional[str]) -> Optional[str]:
    return a if ROLE_RANK[a] >= ROLE_RANK[b] else b


def user_is_usable(user) -> bool:
    return bool(user is not None and getattr(user, "is_active", False)
                and getattr(user, "suspended_at", None) is None)


def same_tenant(user, organization_id: Optional[int]) -> bool:
    own = getattr(user, "organization_id", None)
    return own is not None and organization_id is not None and int(own) == int(organization_id)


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
    if is_org_account(user):
        return "owner"
    uid = int(user.id)
    role = None
    ids = [node.id for node in chain]
    for node in chain:
        if int(node.owner_id) == uid:
            return "owner"
        if node.visibility == "organization":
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
    org_id = getattr(user, "organization_id", None)
    if not org_id:
        raise HTTPException(status_code=403, detail="Drive needs an organization membership")
    return int(org_id)


def is_download_approver(user, organization_id: int) -> bool:
    """The organization account, or staff explicitly granted approve_downloads,
    in the same organization as the request. Site admins and "*" holders are
    not approvers unless granted approve_downloads by name."""
    if not user_is_usable(user) or not same_tenant(user, organization_id):
        return False
    return is_org_account(user) or has_explicit_org_privilege(user, "approve_downloads")
