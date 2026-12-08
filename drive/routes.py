"""Drive and Docs HTTP API (everything except WOPI and downloads).

Drive
  GET    /drive/me                        organization, and whether this user approves downloads
  GET    /drive/items                     list a folder, or a root view (mine / shared / organization / recent), or search
                                          (shared also lists files sent and received in chats; see chat_files.py)
  GET    /drive/items/{id}                metadata (stable link)
  GET    /drive/folders/{id}              folder, breadcrumbs and children (stable link)
  POST   /drive/folders                   create a folder
  POST   /drive/files                     upload a file (a .docx becomes an editable document)
  PATCH  /drive/items/{id}                rename / move / change visibility
  DELETE /drive/items/{id}                delete (soft; the whole subtree)
  GET    /drive/items/{id}/permissions    explicit shares
  POST   /drive/items/{id}/permissions    share with a member of the same organization
  DELETE /drive/items/{id}/permissions/{user_id}

Docs
  POST   /docs                            create a blank document; returns its /docs/{id} URL
  GET    /docs                            recent documents
  GET    /docs/{id}                       metadata
  PATCH  /docs/{id}                       rename
  GET    /docs/{id}/versions              saved versions
  POST   /docs/{id}/versions/{n}/restore  make version n current again (as a new version)

No route here returns file bytes. See downloads.py.
"""

import mimetypes
import os
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import or_
from sqlalchemy.orm import Session

from database_models import Organization, User
from org_guests import can_reach
from org_privileges import is_org_account

from .content import (
    DOCX_MIME, aware, blank_docx, clean_name, iso, now, person, present, user_color, write_content,
)
from .models import DocumentVersion, DownloadRequest, DriveItem, DriveItemPermission, EditorToken, new_id
from .permissions import (
    ROLE_RANK, ancestors, drive_org_id, effective_role, is_download_approver, is_site_admin, require_item,
    guest_drive_mode, require_org_member, same_tenant,
    user_is_usable,
)
from .chat_files import shared_chat_entries
from .collab import record_permission_event
from .invites import notify_share
from .storage import get_storage

MAX_UPLOAD_BYTES = int(float(os.environ.get("DRIVE_MAX_UPLOAD_MB", "100")) * 1024 * 1024)
SCAN_LIMIT = 2000


class FolderCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    parent_id: Optional[str] = None


class ItemUpdate(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    parent_id: Optional[str] = None  # send null explicitly to move to the root
    visibility: Optional[Literal["private", "organization"]] = None


class ShareCreate(BaseModel):
    user_id: Optional[int] = None
    username: Optional[str] = None
    role: Literal["viewer", "editor"] = "viewer"


class DocCreate(BaseModel):
    title: Optional[str] = Field(None, max_length=255)
    parent_id: Optional[str] = None


class DocUpdate(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)


def _folder_for_write(db: Session, user, parent_id: Optional[str]) -> Optional[DriveItem]:
    if not parent_id:
        return None
    folder, _ = require_item(db, user, parent_id, need="editor", kinds=("folder",))
    return folder


def _visible(db: Session, user, rows) -> List[dict]:
    pairs = []
    for row in rows:
        role = effective_role(db, user, row)
        if role:
            pairs.append((row, role))
    return present(db, pairs)


def _one(db: Session, item: DriveItem, role: Optional[str]) -> dict:
    return present(db, [(item, role)])[0]


def _new_item(user, kind: str, name: str, parent: Optional[DriveItem], mime: Optional[str]) -> DriveItem:
    if parent is None and guest_drive_mode(user) not in (None, "member"):
        raise HTTPException(status_code=403, detail="Guests here can only work in folders shared with them")
    ts = now()
    return DriveItem(
        id=new_id(), organization_id=int(parent.organization_id if parent else drive_org_id(user)), owner_id=int(user.id),
        parent_id=parent.id if parent else None, kind=kind, name=name, mime_type=mime,
        size_bytes=0, created_by_id=int(user.id), updated_by_id=int(user.id),
        created_at=ts, updated_at=ts, visibility="private", current_version=0,
    )


def _subtree(db: Session, root: DriveItem) -> List[DriveItem]:
    out, frontier = [root], [root.id]
    while frontier:
        children = db.query(DriveItem).filter(DriveItem.parent_id.in_(frontier), DriveItem.deleted_at.is_(None)).all()
        out.extend(children)
        frontier = [c.id for c in children if c.kind == "folder"]
    return out


def create_document(db: Session, user, title: Optional[str], parent_id: Optional[str]) -> DriveItem:
    require_org_member(user)
    parent = _folder_for_write(db, user, parent_id)
    name = clean_name(title or "") or "Untitled document"
    item = _new_item(user, "document", name, parent, DOCX_MIME)
    db.add(item)
    db.flush()
    write_content(db, item, blank_docx(), int(user.id), source="create")
    db.commit()
    db.refresh(item)
    return item


def _share(p: DriveItemPermission, u: User) -> dict:
    return {"user_id": int(u.id), "username": u.username, "full_name": u.full_name, "role": p.role,
            "color": user_color(u.id), "created_at": iso(p.created_at)}


def build_router(get_current_user, get_db, audit=None, notify=None, send_email=None) -> APIRouter:
    router = APIRouter()

    def _audit(db, user, event, text):
        if audit:
            try:
                audit(db, int(user.id), event, text)
            except Exception:
                pass

    # ── Drive ────────────────────────────────────────────────────────────────

    @router.get("/drive/items")
    async def list_items(
        parent_id: Optional[str] = Query(None, description="Folder to list; omit for a root view"),
        view: Literal["mine", "shared", "organization", "recent", "all"] = Query(
            "mine", description="mine: your top level; shared: shared with you; organization: visible to everyone; recent: files and documents you can open, newest first; all: every top-level item (organization account and platform admins only)"),
        q: Optional[str] = Query(None, max_length=100, description="Search names across what you can see"),
        limit: int = Query(200, ge=1, le=500),
        offset: int = Query(0, ge=0),
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        org_id = require_org_member(current_user)
        base = db.query(DriveItem).filter(DriveItem.organization_id == org_id, DriveItem.deleted_at.is_(None))
        if not parent_id:
            # Copies of chat attachments only show under Shared with me.
            base = base.filter(DriveItem.source_media_id.is_(None))
        if q and q.strip():
            like = f"%{q.strip()}%"
            rows = base.filter(DriveItem.name.ilike(like)).order_by(DriveItem.updated_at.desc()).limit(SCAN_LIMIT).all()
            items = _visible(db, current_user, rows)
            return {"items": items[offset:offset + limit], "count": len(items)}
        if parent_id:
            folder, role = require_item(db, current_user, parent_id, kinds=("folder",))
            rows = base.filter(DriveItem.parent_id == folder.id).order_by(
                DriveItem.kind != "folder", DriveItem.name).offset(offset).limit(limit).all()
            # Children inherit at least the folder's role; compute exactly anyway.
            return {"folder": _one(db, folder, role), "items": _visible(db, current_user, rows)}
        uid = int(current_user.id)
        if view == "mine":
            rows = base.filter(DriveItem.parent_id.is_(None), DriveItem.owner_id == uid)
        elif view == "shared":
            shared_ids = db.query(DriveItemPermission.item_id).filter(DriveItemPermission.user_id == uid)
            rows = base.filter(DriveItem.id.in_(shared_ids), DriveItem.owner_id != uid).order_by(
                DriveItem.kind != "folder", DriveItem.name).offset(offset).limit(limit).all()
            items = _visible(db, current_user, rows)
            if offset == 0:
                items += shared_chat_entries(db, current_user)
            return {"view": view, "items": items}
        elif view == "all":
            if not (is_org_account(current_user) or is_site_admin(current_user)):
                raise HTTPException(status_code=403, detail="Only the organization account and platform admins can list everything")
            rows = base.filter(DriveItem.parent_id.is_(None))
        elif view == "recent":
            rows = base.filter(DriveItem.kind != "folder").order_by(DriveItem.updated_at.desc()).limit(SCAN_LIMIT).all()
            items = _visible(db, current_user, rows)
            return {"view": view, "items": items[offset:offset + limit], "count": len(items)}
        else:
            rows = base.filter(DriveItem.visibility == "organization")
        rows = rows.order_by(DriveItem.kind != "folder", DriveItem.name).offset(offset).limit(limit).all()
        return {"view": view, "items": _visible(db, current_user, rows)}

    @router.get("/drive/me")
    async def drive_me(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        """What the Drive UI should offer this user. Platform admins also get the
        list of organizations; the one they picked comes back as `organization`."""
        admin = is_site_admin(current_user)
        org_id = drive_org_id(current_user)
        org = db.query(Organization).filter(Organization.id == org_id).first() if org_id else None
        approver = bool(org) and is_download_approver(current_user, org.id)
        pending = 0
        if approver:
            pending = db.query(DownloadRequest).filter(DownloadRequest.organization_id == org.id,
                                                       DownloadRequest.status == "pending").count()
        out = {
            "user": person(current_user),
            "organization": {"id": org.id, "name": org.name} if org else None,
            "has_drive": org is not None or admin,
            "is_org_account": is_org_account(current_user),
            "is_site_admin": admin,
            "can_approve_downloads": approver,
            "pending_download_reviews": pending,
        }
        if admin:
            out["organizations"] = [{"id": o.id, "name": o.name} for o in
                                    db.query(Organization).order_by(Organization.name).all()]
        return out

    @router.get("/drive/items/{item_id}")
    async def get_item(item_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        item, role = require_item(db, current_user, item_id)
        return _one(db, item, role)

    @router.get("/drive/folders/{folder_id}")
    async def get_folder(folder_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        folder, role = require_item(db, current_user, folder_id, kinds=("folder",))
        crumbs = []
        for node in reversed(ancestors(db, folder)):
            node_role = effective_role(db, current_user, node)
            # Show names only for folders the user can see on their own.
            crumbs.append({"id": node.id, "name": node.name if node_role else None, "url": f"/drive/folders/{node.id}"})
        children = db.query(DriveItem).filter(DriveItem.parent_id == folder.id, DriveItem.deleted_at.is_(None)).order_by(
            DriveItem.kind != "folder", DriveItem.name).limit(1000).all()
        return {**_one(db, folder, role), "breadcrumbs": crumbs, "items": _visible(db, current_user, children)}

    @router.post("/drive/folders", status_code=201)
    async def create_folder(payload: FolderCreate, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        require_org_member(current_user)
        parent = _folder_for_write(db, current_user, payload.parent_id)
        name = clean_name(payload.name)
        if not name:
            raise HTTPException(status_code=400, detail="Folder name is required")
        folder = _new_item(current_user, "folder", name, parent, None)
        db.add(folder)
        db.commit()
        db.refresh(folder)
        _audit(db, current_user, "drive_folder_created", f"Created folder {folder.id}")
        return _one(db, folder, "owner")

    @router.post("/drive/files", status_code=201)
    async def upload_file(
        file: UploadFile = File(...),
        parent_id: Optional[str] = Form(None),
        is_decoy: bool = Form(False),
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        require_org_member(current_user)
        parent = _folder_for_write(db, current_user, parent_id)
        name = clean_name(file.filename or "") or "Untitled file"
        data = bytearray()
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > MAX_UPLOAD_BYTES:
                raise HTTPException(status_code=413, detail="File is too large")
        mime = (file.content_type or "").split(";")[0].strip() or mimetypes.guess_type(name)[0] or "application/octet-stream"
        if name.lower().endswith(".docx"):
            mime = DOCX_MIME
        kind = "document" if mime == DOCX_MIME else "file"
        if kind == "document" and name.lower().endswith(".docx"):
            name = name[:-5] or "Untitled document"
        item = _new_item(current_user, kind, name, parent, mime)
        item.is_decoy = bool(is_decoy)
        db.add(item)
        db.flush()
        write_content(db, item, bytes(data), int(current_user.id), source="upload")
        db.commit()
        db.refresh(item)
        _audit(db, current_user, "drive_file_uploaded", f"Uploaded {item.kind} {item.id} ({item.size_bytes} bytes)")
        return _one(db, item, "owner")

    @router.patch("/drive/items/{item_id}")
    async def update_item(item_id: str, payload: ItemUpdate, current_user: User = Depends(get_current_user),
                          db: Session = Depends(get_db)):
        item, role = require_item(db, current_user, item_id, need="editor")
        fields = payload.model_fields_set
        if "name" in fields and payload.name is not None:
            name = clean_name(payload.name)
            if not name:
                raise HTTPException(status_code=400, detail="Name is required")
            item.name = name
        if "visibility" in fields and payload.visibility:
            if role != "owner":
                raise HTTPException(status_code=403, detail="Only the owner can change who can see this")
            if payload.visibility != item.visibility:
                record_permission_event(db, item.id, "visibility", current_user,
                                        old_role=item.visibility, new_role=payload.visibility)
            item.visibility = payload.visibility
        if "parent_id" in fields and payload.parent_id != item.parent_id:
            if payload.parent_id is None:
                if role != "owner":
                    raise HTTPException(status_code=403, detail="Only the owner can move this to the top level")
            else:
                target = _folder_for_write(db, current_user, payload.parent_id)
                if any(node.id == item.id for node in ancestors(db, target)):
                    raise HTTPException(status_code=400, detail="A folder cannot be moved inside itself")
            item.parent_id = payload.parent_id
        item.updated_by_id = int(current_user.id)
        item.updated_at = now()
        db.commit()
        db.refresh(item)
        _audit(db, current_user, "drive_item_updated", f"Updated {item.id}: {sorted(fields)}")
        return _one(db, item, effective_role(db, current_user, item))

    @router.delete("/drive/items/{item_id}")
    async def delete_item(item_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        item, _ = require_item(db, current_user, item_id, need="owner")
        ts = now()
        nodes = _subtree(db, item)
        ids = [n.id for n in nodes]
        for node in nodes:
            node.deleted_at = ts
            node.deleted_by_id = int(current_user.id)
        db.query(EditorToken).filter(EditorToken.item_id.in_(ids), EditorToken.revoked_at.is_(None)).update(
            {EditorToken.revoked_at: ts}, synchronize_session=False)
        db.commit()
        _audit(db, current_user, "drive_item_deleted", f"Deleted {item.id} and {len(ids) - 1} item(s) inside it")
        return {"status": "deleted", "id": item.id, "count": len(ids)}

    @router.get("/drive/items/{item_id}/permissions")
    async def list_permissions(item_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        item, role = require_item(db, current_user, item_id)
        rows = db.query(DriveItemPermission, User).join(User, User.id == DriveItemPermission.user_id).filter(
            DriveItemPermission.item_id == item.id).all()
        owner = db.query(User).filter(User.id == item.owner_id).first() if item.owner_id is not None else None
        return {
            "id": item.id, "owner_id": item.owner_id, "owner": person(owner), "visibility": item.visibility,
            "your_role": role,
            "shares": [_share(p, u) for p, u in rows],
        }

    @router.post("/drive/items/{item_id}/permissions", status_code=201)
    async def share_item(item_id: str, payload: ShareCreate, current_user: User = Depends(get_current_user),
                         db: Session = Depends(get_db)):
        item, _ = require_item(db, current_user, item_id, need="owner")
        q = db.query(User)
        if payload.user_id is not None:
            target = q.filter(User.id == payload.user_id).first()
        elif payload.username:
            target = q.filter(User.username == payload.username.strip().lower()).first()
        else:
            raise HTTPException(status_code=400, detail="user_id or username is required")
        # Only members of the item's organization can be added; others look missing.
        if (not target or not user_is_usable(target) or not same_tenant(target, item.organization_id)
                or not can_reach(current_user, target, "see", db)):
            raise HTTPException(status_code=404, detail="Member not found in your organization")
        row = db.query(DriveItemPermission).filter(DriveItemPermission.item_id == item.id,
                                                   DriveItemPermission.user_id == target.id).first()
        old_role = row.role if row else None
        if row:
            row.role = payload.role
        else:
            row = DriveItemPermission(item_id=item.id, user_id=int(target.id), role=payload.role,
                                      granted_by_id=int(current_user.id), created_at=now())
            db.add(row)
        if old_role != payload.role:
            record_permission_event(db, item.id, "role_changed" if old_role else "added", current_user, target,
                                    old_role=old_role, new_role=payload.role)
        db.commit()
        db.refresh(row)
        _audit(db, current_user, "drive_item_shared", f"Shared {item.id} with user {target.id} as {payload.role}")
        if old_role != payload.role and int(target.id) != int(current_user.id):
            await notify_share(db, item, current_user, target, payload.role, changed=old_role is not None,
                               notify=notify, send_email=send_email)
        # Same transaction, so the response is the stored share (role changes are an upsert).
        return {"status": "shared", "user_id": target.id, "role": payload.role, "previous_role": old_role,
                "share": _share(row, target)}

    @router.delete("/drive/items/{item_id}/permissions/{user_id}")
    async def unshare_item(item_id: str, user_id: int, current_user: User = Depends(get_current_user),
                           db: Session = Depends(get_db)):
        item, _ = require_item(db, current_user, item_id, need="owner")
        row = db.query(DriveItemPermission).filter(DriveItemPermission.item_id == item.id,
                                                   DriveItemPermission.user_id == user_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="No share for that member")
        target = db.query(User).filter(User.id == user_id).first()
        record_permission_event(db, item.id, "removed", current_user, target, old_role=row.role)
        db.delete(row)
        db.commit()
        _audit(db, current_user, "drive_item_unshared", f"Removed user {user_id} from {item.id}")
        return {"status": "removed"}

    # ── Docs ─────────────────────────────────────────────────────────────────

    @router.post("/docs", status_code=201)
    async def create_doc(payload: Optional[DocCreate] = None, current_user: User = Depends(get_current_user),
                         db: Session = Depends(get_db)):
        payload = payload or DocCreate()
        item = create_document(db, current_user, payload.title, payload.parent_id)
        _audit(db, current_user, "doc_created", f"Created document {item.id}")
        return _one(db, item, "owner")

    @router.get("/docs")
    async def recent_docs(limit: int = Query(50, ge=1, le=200), current_user: User = Depends(get_current_user),
                          db: Session = Depends(get_db)):
        org_id = require_org_member(current_user)
        rows = db.query(DriveItem).filter(
            DriveItem.organization_id == org_id, DriveItem.kind == "document", DriveItem.deleted_at.is_(None),
        ).order_by(DriveItem.updated_at.desc()).limit(SCAN_LIMIT).all()
        return {"documents": _visible(db, current_user, rows)[:limit]}

    @router.get("/docs/{doc_id}")
    async def get_doc(doc_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        item, role = require_item(db, current_user, doc_id, kinds=("document",))
        return _one(db, item, role)

    @router.patch("/docs/{doc_id}")
    async def rename_doc(doc_id: str, payload: DocUpdate, current_user: User = Depends(get_current_user),
                         db: Session = Depends(get_db)):
        item, role = require_item(db, current_user, doc_id, need="editor", kinds=("document",))
        title = clean_name(payload.title)
        if not title:
            raise HTTPException(status_code=400, detail="Title is required")
        item.name = title
        item.updated_by_id = int(current_user.id)
        item.updated_at = now()
        db.commit()
        db.refresh(item)
        return _one(db, item, role)

    @router.get("/docs/{doc_id}/versions")
    async def list_versions(doc_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        item, _ = require_item(db, current_user, doc_id, kinds=("document",))
        rows = db.query(DocumentVersion).filter(DocumentVersion.item_id == item.id).order_by(
            DocumentVersion.version.desc()).all()
        return {"id": item.id, "current_version": item.current_version, "versions": [
            {"version": v.version, "size": v.size_bytes, "source": v.source, "restored_from": v.restored_from,
             "created_by_id": v.created_by_id, "created_at": iso(v.created_at)} for v in rows]}

    @router.post("/docs/{doc_id}/versions/{version}/restore")
    async def restore_version(doc_id: str, version: int, current_user: User = Depends(get_current_user),
                              db: Session = Depends(get_db)):
        item, role = require_item(db, current_user, doc_id, need="editor", kinds=("document",))
        old = db.query(DocumentVersion).filter(DocumentVersion.item_id == item.id,
                                               DocumentVersion.version == version).first()
        if not old:
            raise HTTPException(status_code=404, detail="Version not found")
        if item.lock_id and item.lock_expires_at and aware(item.lock_expires_at) > now():
            raise HTTPException(status_code=409, detail="The document is open in the editor; close it first")
        write_content(db, item, get_storage().get(old.storage_key), int(current_user.id), source="restore",
                      restored_from=old.version)
        db.commit()
        db.refresh(item)
        _audit(db, current_user, "doc_version_restored", f"Restored {item.id} to version {version}")
        return _one(db, item, role)

    return router


__all__ = ["build_router", "create_document", "ROLE_RANK"]
