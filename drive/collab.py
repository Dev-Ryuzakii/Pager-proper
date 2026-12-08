"""Collaboration helpers for Drive and Docs: people colours, avatars for the
editor, live presence and the history of access changes.

Endpoints (bearer auth unless noted)
  POST   /docs/{id}/presence                 heartbeat from an open editor ({read_only})
  DELETE /docs/{id}/presence                 editor closed
  GET    /drive/items/{id}/presence          who has it open now
  GET    /drive/items/{id}/permissions/audit access history (owner only)
  GET    /drive/avatars/{user_id}            profile picture by signed URL (no bearer;
                                             the editor and <img> tags cannot send one)

Presence is a heartbeat, not Collabora's own view list: Drive needs it while
no editor is open in this browser, and Collabora cannot tell the backend.
"""

import hashlib
import hmac
import mimetypes
import os
import secrets
import time
from datetime import timedelta
from typing import Dict, Iterable, List, Optional
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database_models import User

from .content import PALETTE, iso, now, user_color  # noqa: F401  (re-exported)
from .models import DrivePermissionEvent, DrivePresence
from .permissions import require_item

PRESENCE_TTL_SECONDS = int(os.environ.get("DRIVE_PRESENCE_TTL_SECONDS", "75"))
AVATAR_URL_TTL_SECONDS = int(os.environ.get("DRIVE_AVATAR_URL_TTL_SECONDS", "3600"))
# A fresh random secret per process if none is set: avatar URLs then stop
# working after a restart, which only costs a re-fetch.
_AVATAR_SECRET = (os.environ.get("DRIVE_AVATAR_SECRET") or os.environ.get("SECRET_KEY") or "").encode() \
    or secrets.token_bytes(32)

def _sign(user_id: int, exp: int) -> str:
    return hmac.new(_AVATAR_SECRET, f"{int(user_id)}:{int(exp)}".encode(), hashlib.sha256).hexdigest()[:32]


def avatar_url(user, base_url: str) -> Optional[str]:
    """Signed, expiring URL of the user's profile picture, or None if they have none."""
    path = getattr(user, "profile_picture_path", None)
    if not path or not base_url:
        return None
    exp = int(time.time()) + AVATAR_URL_TTL_SECONDS
    return f"{base_url.rstrip('/')}/drive/avatars/{int(user.id)}?" + urlencode({"exp": exp, "sig": _sign(user.id, exp)})


def user_extra_info(user, base_url: str) -> dict:
    """UserExtraInfo for WOPI CheckFileInfo: shown to the other people in the document."""
    info = {"color": user_color(user.id)}
    url = avatar_url(user, base_url)
    if url:
        info["avatar"] = url
    if getattr(user, "email", None):
        info["mail"] = user.email
    return info


def presence_counts(db: Session, item_ids: Iterable[str]) -> Dict[str, int]:
    """{item_id: people with it open now} for the given items."""
    from sqlalchemy import func as sa_func

    ids = [i for i in item_ids if i]
    if not ids:
        return {}
    cutoff = now() - timedelta(seconds=PRESENCE_TTL_SECONDS)
    rows = db.query(DrivePresence.item_id, sa_func.count(DrivePresence.id)).filter(
        DrivePresence.item_id.in_(ids), DrivePresence.seen_at >= cutoff).group_by(DrivePresence.item_id).all()
    return {item_id: int(n) for item_id, n in rows}


def record_permission_event(db: Session, item_id: str, action: str, actor=None, target=None,
                            old_role: Optional[str] = None, new_role: Optional[str] = None) -> None:
    """Add a history row. The caller commits."""
    def name(u):
        return (getattr(u, "full_name", None) or getattr(u, "username", None)) if u is not None else None
    db.add(DrivePermissionEvent(
        item_id=item_id, action=action,
        actor_id=int(actor.id) if actor is not None else None, actor_name=name(actor),
        target_id=int(target.id) if target is not None else None, target_name=name(target),
        old_role=old_role, new_role=new_role, created_at=now(),
    ))


class PresenceBeat(BaseModel):
    read_only: bool = False


def build_router(get_current_user, get_db) -> APIRouter:
    router = APIRouter()

    @router.post("/docs/{doc_id}/presence")
    async def heartbeat(doc_id: str, payload: PresenceBeat, current_user: User = Depends(get_current_user),
                        db: Session = Depends(get_db)):
        item, role = require_item(db, current_user, doc_id, kinds=("document", "file"))
        read_only = payload.read_only or role == "viewer"
        row = db.query(DrivePresence).filter(DrivePresence.item_id == item.id,
                                             DrivePresence.user_id == int(current_user.id)).first()
        if row:
            row.seen_at, row.read_only = now(), read_only
        else:
            db.add(DrivePresence(item_id=item.id, user_id=int(current_user.id), read_only=read_only, seen_at=now()))
        # Keep the table small.
        db.query(DrivePresence).filter(DrivePresence.seen_at < now() - timedelta(hours=1)).delete(synchronize_session=False)
        db.commit()
        return {"ok": True, "ttl_seconds": PRESENCE_TTL_SECONDS}

    @router.delete("/docs/{doc_id}/presence")
    async def leave(doc_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        db.query(DrivePresence).filter(DrivePresence.item_id == doc_id,
                                       DrivePresence.user_id == int(current_user.id)).delete(synchronize_session=False)
        db.commit()
        return {"ok": True}

    @router.get("/drive/items/{item_id}/presence")
    async def who_is_here(item_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        item, _ = require_item(db, current_user, item_id)
        cutoff = now() - timedelta(seconds=PRESENCE_TTL_SECONDS)
        rows = db.query(DrivePresence, User).join(User, User.id == DrivePresence.user_id).filter(
            DrivePresence.item_id == item.id, DrivePresence.seen_at >= cutoff).order_by(DrivePresence.seen_at.desc()).all()
        return {"users": [{"user_id": int(u.id), "username": u.username, "full_name": u.full_name,
                           "color": user_color(u.id), "read_only": bool(p.read_only), "seen_at": iso(p.seen_at)}
                          for p, u in rows]}

    @router.get("/drive/items/{item_id}/permissions/audit")
    async def access_history(item_id: str, limit: int = 100, current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_db)):
        item, _ = require_item(db, current_user, item_id, need="owner")
        rows = db.query(DrivePermissionEvent).filter(DrivePermissionEvent.item_id == item.id).order_by(
            DrivePermissionEvent.created_at.desc(), DrivePermissionEvent.id.desc()).limit(max(1, min(limit, 500))).all()
        return {"events": [{"id": e.id, "action": e.action, "actor": {"id": e.actor_id, "name": e.actor_name},
                            "target": {"id": e.target_id, "name": e.target_name} if e.target_id is not None else None,
                            "old_role": e.old_role, "new_role": e.new_role, "created_at": iso(e.created_at)}
                           for e in rows]}

    @router.get("/drive/avatars/{user_id}")
    async def avatar(user_id: int, exp: int, sig: str, db: Session = Depends(get_db)):
        if exp < time.time() or not hmac.compare_digest(sig, _sign(user_id, exp)):
            raise HTTPException(status_code=404, detail="Not found")
        user = db.query(User).filter(User.id == user_id).first()
        path = getattr(user, "profile_picture_path", None) if user else None
        if not path or not os.path.isfile(path):
            raise HTTPException(status_code=404, detail="Not found")
        return FileResponse(path, media_type=mimetypes.guess_type(path)[0] or "image/jpeg",
                            headers={"Cache-Control": "private, max-age=600"})

    return router


__all__ = ["build_router", "presence_counts", "record_permission_event", "user_color", "user_extra_info"]
