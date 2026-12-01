"""Files shared in chats, shown in Drive under "Shared with me".

Chat attachments live in the ``media`` table next to their message, not in
Drive. ``GET /drive/items?view=shared`` lists the ones this user sent or
received (1:1 and groups) as read-only entries with ``source: "chat"``.

  POST /drive/chat-files/{media_id}/open
      Make (or reuse) this user's Drive copy of the attachment and return it,
      so it opens in the viewer and downloads go through organization approval
      like any other Drive file. The copy is private, owned by the user, and
      kept out of the other Drive views (it only appears under Shared with me).

Left out on purpose: one-time and disappearing attachments, messages deleted
for everyone, voice notes, and attachments encrypted on the sender's device
(the server cannot read those).
"""

import mimetypes
import os
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Session

from database_models import Group, GroupMember, Media, Message, User

from .content import DOCX_MIME, clean_name, iso, now, people_by_id
from .models import DriveItem, new_id
from .permissions import require_org_member

CHAT_LIMIT = 300


def upload_dir() -> str:
    return os.environ.get("MEDIA_UPLOAD_DIR") or "media_uploads"


def _group_ids(db: Session, user_id: int):
    return db.query(GroupMember.group_id).filter(GroupMember.user_id == user_id)


def _eligible(query):
    """Attachments that are meant to stay and that the server can read."""
    return query.filter(
        or_(Message.is_deleted.is_(None), Message.is_deleted == False),  # noqa: E712
        or_(Media.auto_delete.is_(None), Media.auto_delete == False),  # noqa: E712
        Media.expires_at.is_(None),
        Media.media_type != "voice",
        ~Media.content_type.ilike("audio/%"),
        ~Media.content_type.ilike("%encrypted%"),
        Media.content_type != "media/voice",
    )


def visible_media(db: Session, user, q: Optional[str] = None, limit: int = CHAT_LIMIT):
    uid = int(user.id)
    query = db.query(Media).join(Message, Message.id == Media.message_id).filter(
        or_(Media.sender_id == uid, Media.recipient_id == uid, Media.group_id.in_(_group_ids(db, uid))))
    query = _eligible(query)
    if q and q.strip():
        query = query.filter(Media.filename.ilike(f"%{q.strip()}%"))
    return query.order_by(Media.uploaded_at.desc()).limit(limit).all()


def _file_path(media: Media) -> Optional[str]:
    path = getattr(media, "encrypted_file_path", None) or os.path.join(upload_dir(), media.media_id)
    if not os.path.isabs(path) and not os.path.exists(path):
        path = os.path.join(upload_dir(), os.path.basename(path))
    if os.path.exists(path):
        return path
    if os.path.exists(f"{path}.enc"):
        return f"{path}.enc"
    return None


def _mime(media: Media) -> str:
    mime = (media.content_type or "").split(";")[0].strip()
    if not mime or "/" not in mime:
        mime = mimetypes.guess_type(media.filename or "")[0] or "application/octet-stream"
    return mime


def _mirrors(db: Session, user_id: int, media_ids) -> dict:
    ids = list(media_ids)
    if not ids:
        return {}
    rows = db.query(DriveItem).filter(DriveItem.owner_id == user_id, DriveItem.source_media_id.in_(ids),
                                      DriveItem.deleted_at.is_(None)).all()
    return {r.source_media_id: r for r in rows}


def shared_chat_entries(db: Session, user, q: Optional[str] = None) -> list:
    """Item-shaped dicts for the Shared with me list, newest first."""
    uid = int(user.id)
    media = visible_media(db, user, q)
    if not media:
        return []
    people = people_by_id(db, [m.sender_id for m in media] + [m.recipient_id for m in media])
    group_names = {g.id: g.name for g in db.query(Group).filter(
        Group.id.in_({m.group_id for m in media if m.group_id})).all()}
    mirrors = _mirrors(db, uid, [m.media_id for m in media])
    out = []
    for m in media:
        mirror = mirrors.get(m.media_id)
        sent = int(m.sender_id) == uid
        if m.group_id:
            where = {"type": "group", "id": int(m.group_id), "name": group_names.get(m.group_id)}
        else:
            other = m.recipient_id if sent else m.sender_id
            where = {"type": "direct", "person": people.get(int(other)) if other else None}
        at = iso(m.uploaded_at)
        out.append({
            "id": mirror.id if mirror else f"chat-{m.media_id}",
            "kind": "file",
            "name": m.filename,
            "title": None,
            "parent_id": None,
            "organization_id": mirror.organization_id if mirror else None,
            "owner_id": int(m.sender_id),
            "mime_type": _mime(m),
            "size": int(m.file_size or 0),
            "visibility": "private",
            "version": 1,
            "created_at": at,
            "updated_at": at,
            "updated_by_id": int(m.sender_id),
            "owner": people.get(int(m.sender_id)),
            "updated_by": people.get(int(m.sender_id)),
            "url": f"/drive/items/{mirror.id}" if mirror else None,
            "role": "viewer",
            "source": "chat",
            "chat": {"media_id": m.media_id, "direction": "sent" if sent else "received", "where": where},
        })
    return out


def open_chat_file(db: Session, user, media_id: str) -> DriveItem:
    """This user's Drive copy of a chat attachment, made on first open."""
    org_id = require_org_member(user)
    uid = int(user.id)
    media = _eligible(db.query(Media).join(Message, Message.id == Media.message_id).filter(
        Media.media_id == media_id,
        or_(Media.sender_id == uid, Media.recipient_id == uid, Media.group_id.in_(_group_ids(db, uid))),
    )).first()
    if not media:
        raise HTTPException(status_code=404, detail="File not found")
    existing = _mirrors(db, uid, [media.media_id]).get(media.media_id)
    if existing:
        return existing
    path = _file_path(media)
    if not path:
        raise HTTPException(status_code=410, detail="This file is no longer on the server")
    with open(path, "rb") as fh:
        data = fh.read()
    from .content import write_content

    mime = _mime(media)
    name = clean_name(media.filename or "") or "Chat file"
    if name.lower().endswith(".docx"):
        mime = DOCX_MIME
    ts = now()
    item = DriveItem(
        id=new_id(), organization_id=org_id, owner_id=uid, parent_id=None, kind="file", name=name,
        mime_type=mime, size_bytes=0, created_by_id=int(media.sender_id), updated_by_id=int(media.sender_id),
        created_at=media.uploaded_at or ts, updated_at=ts, visibility="private", current_version=0,
        source_media_id=media.media_id,
    )
    db.add(item)
    db.flush()
    write_content(db, item, data, int(media.sender_id), source="chat")
    db.commit()
    db.refresh(item)
    return item


def build_router(get_current_user, get_db, audit=None) -> APIRouter:
    router = APIRouter()

    @router.post("/drive/chat-files/{media_id}/open")
    async def open_chat(media_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        from .routes import _one

        item = open_chat_file(db, current_user, media_id)
        if audit:
            try:
                audit(db, int(current_user.id), "drive_chat_file_opened", f"Opened chat file {media_id} as {item.id}")
            except Exception:
                pass
        return {**_one(db, item, "owner"), "source": "chat"}

    return router


__all__ = ["build_router", "open_chat_file", "shared_chat_entries", "visible_media"]
