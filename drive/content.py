"""Shared helpers: time, serialization and content writes (new blob + version)."""

import os
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from .models import DocumentVersion, DriveItem
from .storage import get_storage

DOCX_MIME = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")


def now() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: Optional[datetime]) -> Optional[datetime]:
    """SQLite hands back naive datetimes; treat them as UTC."""
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def iso(dt: Optional[datetime]) -> Optional[str]:
    dt = aware(dt)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z") if dt else None


def clean_name(raw: str, limit: int = 255) -> str:
    name = " ".join(str(raw or "").replace("/", " ").replace("\\", " ").split())
    return name[:limit]


def blank_docx() -> bytes:
    with open(os.path.join(TEMPLATE_DIR, "blank.docx"), "rb") as fh:
        return fh.read()


def item_url(item: DriveItem) -> str:
    if item.kind == "document":
        return f"/docs/{item.id}"
    if item.kind == "folder":
        return f"/drive/folders/{item.id}"
    return f"/drive/items/{item.id}"


# Distinct, readable on white. One colour per person everywhere (avatars, Drive, Docs).
PALETTE = ["#078fc5", "#d83428", "#2e9d5b", "#8e44ad", "#e67e22", "#16a085",
           "#c0397a", "#5b6abf", "#b8860b", "#0b7a75", "#a0522d", "#6c7a89"]


def user_color(user_id) -> str:
    import hashlib

    digest = hashlib.sha256(f"dilarion-color:{int(user_id)}".encode()).digest()
    return PALETTE[digest[0] % len(PALETTE)]


def person(user) -> Optional[dict]:
    if user is None:
        return None
    return {"id": int(user.id), "username": user.username, "full_name": user.full_name, "color": user_color(user.id)}


def people_by_id(db: Session, ids) -> dict:
    """Batch-load users for display ({id: person dict})."""
    from database_models import User

    wanted = {int(i) for i in ids if i is not None}
    if not wanted:
        return {}
    return {int(u.id): person(u) for u in db.query(User).filter(User.id.in_(wanted)).all()}


def item_dict(item: DriveItem, role: Optional[str] = None, people: Optional[dict] = None,
              stats: Optional[dict] = None) -> dict:
    people = people or {}
    out = {
        "id": item.id,
        "kind": item.kind,
        "name": item.name,
        "title": item.name if item.kind == "document" else None,
        "parent_id": item.parent_id,
        "organization_id": item.organization_id,
        "owner_id": item.owner_id,
        "mime_type": item.mime_type,
        "size": int(item.size_bytes or 0),
        "visibility": item.visibility,
        "version": int(item.current_version or 0),
        "created_at": iso(item.created_at),
        "updated_at": iso(item.updated_at),
        "updated_by_id": item.updated_by_id,
        "owner": people.get(int(item.owner_id)) if item.owner_id is not None else None,
        "updated_by": people.get(int(item.updated_by_id)) if item.updated_by_id is not None else None,
        "url": item_url(item),
        "role": role,
    }
    # A decoy that announces itself is no decoy: only owners see the flag.
    if role == "owner":
        out["is_decoy"] = bool(item.is_decoy)
    if item.kind == "folder" and stats is not None:
        count, total = stats.get(item.id, (0, 0))
        out["item_count"] = int(count)
        out["total_size"] = int(total or 0)
    return out


def folder_stats(db: Session, folder_ids) -> dict:
    """Direct (non-deleted) children per folder: {folder_id: (count, bytes)}."""
    from sqlalchemy import func as sa_func

    ids = list(folder_ids)
    if not ids:
        return {}
    rows = db.query(DriveItem.parent_id, sa_func.count(DriveItem.id), sa_func.coalesce(sa_func.sum(DriveItem.size_bytes), 0)).filter(
        DriveItem.parent_id.in_(ids), DriveItem.deleted_at.is_(None)).group_by(DriveItem.parent_id).all()
    return {pid: (count, total) for pid, count, total in rows}


def present(db: Session, rows_with_roles) -> list:
    """item_dicts for (item, role) pairs, with names and folder counts batch-loaded."""
    pairs = list(rows_with_roles)
    people = people_by_id(db, [i.owner_id for i, _ in pairs] + [i.updated_by_id for i, _ in pairs])
    stats = folder_stats(db, [i.id for i, _ in pairs if i.kind == "folder"])
    from .collab import presence_counts

    live = presence_counts(db, [i.id for i, _ in pairs if i.kind in ("document", "file")])
    out = [item_dict(i, r, people, stats) for i, r in pairs]
    for d in out:
        if d["kind"] in ("document", "file"):
            d["editing_now"] = live.get(d["id"], 0)
    return out


def write_content(db: Session, item: DriveItem, data: bytes, user_id: int, source: str,
                  restored_from: Optional[int] = None) -> DocumentVersion:
    """Store bytes as a new blob and point the item at it. Every write adds a
    version row, so documents can be rolled back and approvals stay pinned to
    the exact bytes they covered. Caller commits."""
    storage = get_storage()
    key = storage.new_key(item.organization_id, item.id)
    size, digest = storage.put(key, data)
    version = int(item.current_version or 0) + 1
    row = DocumentVersion(item_id=item.id, version=version, storage_key=key, size_bytes=size,
                          sha256=digest, source=source, restored_from=restored_from,
                          created_by_id=int(user_id), created_at=now())
    db.add(row)
    item.storage_key = key
    item.size_bytes = size
    item.sha256 = digest
    item.current_version = version
    item.updated_by_id = int(user_id)
    item.updated_at = now()
    return row
