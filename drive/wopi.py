"""WOPI host for Dilarion Docs (Collabora Online / any WOPI client).

Flow
  1. The signed-in app calls POST /docs/{id}/editor-session. Access is checked,
     and a random editor token bound to that one document and that one user is
     issued (default 30 minutes; the page can ask for a fresh one and pass it to
     the editor with the Reset_Access_Token postMessage).
  2. The editor calls the WOPI endpoints with ?access_token=. Every call looks
     the token up, checks it belongs to the file in the URL, then re-checks the
     user is still active and still has access to the item. Writes also need
     editor access now, not just when the token was issued.

App endpoints (bearer auth)
  POST /docs/{id}/editor-session          edit a document (read-only for viewers)
  POST /drive/items/{id}/viewer-session   read-only preview of any file or document
                                          (PDF, spreadsheets, slides, images... whatever
                                          the editor's discovery lists a view action for)

WOPI endpoints (access_token)
  GET  /wopi/files/{id}            CheckFileInfo
  GET  /wopi/files/{id}/contents   GetFile
  POST /wopi/files/{id}/contents   PutFile (X-WOPI-Override: PUT)
  POST /wopi/files/{id}            LOCK, GET_LOCK, REFRESH_LOCK, UNLOCK (X-WOPI-Override)

Concurrency
  * Locks follow the WOPI spec: a write with the wrong X-WOPI-Lock gets 409 and
    the current lock in X-WOPI-Lock. Locks expire after 30 minutes.
  * Collabora's X-COOL-WOPI-Timestamp (or X-LOOL-) is compared with the time of
    the current version; a stale save gets 409 with COOLStatusCode 1010 so the
    editor offers to reload or overwrite instead of silently losing work.
  * The item row is locked (SELECT ... FOR UPDATE) while a save is written.

Every save is a new version with the editor's user ID (see content.write_content).

Export, print and copy-out are switched off in CheckFileInfo: getting a copy of
a document goes through the download approval flow (downloads.py).

GetFile hands the document to the editor. The editor token reaches the user's
browser (it is posted to the editor iframe), so set DRIVE_WOPI_ALLOWED_IPS to
the editor server's address(es) in production; then WOPI calls from anywhere
else are refused and the token cannot be used to pull the file directly.
"""

import hashlib
import logging
import mimetypes
import os
import re
import secrets
import time
from datetime import timedelta
from typing import Optional
from urllib.parse import quote, urlencode, urlparse, parse_qsl, urlunparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from database_models import User

from .collab import user_extra_info
from .content import DOCX_MIME, aware, iso, now, write_content
from .models import DocumentVersion, DriveItem, EditorToken
from .permissions import ROLE_RANK, effective_role, require_item
from .storage import get_storage

logger = logging.getLogger(__name__)

TOKEN_TTL_SECONDS = int(os.environ.get("DRIVE_EDITOR_TOKEN_TTL_SECONDS", "1800"))
LOCK_SECONDS = 30 * 60
MAX_DOC_BYTES = int(float(os.environ.get("DRIVE_MAX_DOCUMENT_MB", "100")) * 1024 * 1024)
# Origin of the Docs page that embeds the editor (e.g. https://docs.dilarion.xyz).
# With it the editor posts load / modified / saved events to that page.
EDITOR_PAGE_ORIGIN = os.environ.get("DRIVE_EDITOR_PAGE_ORIGIN", "").strip().rstrip("/")
_discovery_cache = {"at": 0.0, "actions": None}
# Address browsers use to reach this API (for signed avatar URLs). The WOPI
# base is the same public address in production.
PUBLIC_API_URL = (os.environ.get("DRIVE_PUBLIC_API_URL") or os.environ.get("DRIVE_WOPI_BASE_URL") or "").strip().rstrip("/")


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_editor_token(db: Session, user, item: DriveItem, can_write: bool) -> tuple:
    token = secrets.token_urlsafe(32)
    expires = now() + timedelta(seconds=TOKEN_TTL_SECONDS)
    db.add(EditorToken(token_hash=hash_token(token), item_id=item.id, user_id=int(user.id),
                       can_write=bool(can_write), expires_at=expires, created_at=now()))
    # Housekeeping: drop this user's tokens that expired more than a day ago.
    db.query(EditorToken).filter(EditorToken.user_id == int(user.id),
                                 EditorToken.expires_at < now() - timedelta(days=1)).delete(synchronize_session=False)
    db.commit()
    return token, expires


def _allowed_clients():
    raw = os.environ.get("DRIVE_WOPI_ALLOWED_IPS", "").strip()
    return {ip.strip() for ip in raw.split(",") if ip.strip()} if raw else None


async def _discovery_actions() -> Optional[dict]:
    """WOPI discovery from the editor (COLLABORA_URL), cached for 10 minutes:
    {extension: {action name: urlsrc}}. None when no editor is configured or
    it cannot be reached."""
    base = os.environ.get("COLLABORA_URL", "").strip().rstrip("/")
    if not base:
        return None
    if _discovery_cache["actions"] is not None and time.time() - _discovery_cache["at"] < 600:
        return _discovery_cache["actions"]
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            resp = await client.get(base + "/hosting/discovery")
        resp.raise_for_status()
    except Exception as exc:
        logger.warning("WOPI discovery failed: %s", exc)
        return None
    actions: dict = {}
    public = os.environ.get("COLLABORA_PUBLIC_URL", "").strip().rstrip("/")
    for tag in re.findall(r"<action\b[^>]*>", resp.text):
        name, ext, src = (re.search(rf'\b{attr}="([^"]*)"', tag) for attr in ("name", "ext", "urlsrc"))
        if not (name and ext and src) or not ext.group(1):
            continue
        url = src.group(1).replace("&amp;", "&")
        if public:
            parsed, pub = urlparse(url), urlparse(public)
            url = urlunparse(parsed._replace(scheme=pub.scheme, netloc=pub.netloc))
        actions.setdefault(ext.group(1).lower(), {})[name.group(1)] = url
    _discovery_cache.update(at=time.time(), actions=actions)
    return actions


def file_extension(item: DriveItem) -> str:
    if item.kind == "document":
        return "docx"
    ext = os.path.splitext(item.name or "")[1].lstrip(".").lower()
    if not ext and item.mime_type:
        ext = (mimetypes.guess_extension(item.mime_type) or "").lstrip(".")
    return ext


def base_file_name(item: DriveItem) -> str:
    ext = file_extension(item)
    name = item.name or "file"
    return name if not ext or name.lower().endswith("." + ext) else f"{name}.{ext}"


def pick_action(actions: dict, item: DriveItem, write: bool) -> Optional[str]:
    by_name = actions.get(file_extension(item)) or {}
    order = ("edit", "view") if write else ("view", "edit", "embedview")
    for name in order:
        if name in by_name:
            return by_name[name]
    return None


def _wopi_error(status: int, detail: str, headers: Optional[dict] = None) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": detail}, headers=headers or {})


def _lock_active(item: DriveItem) -> Optional[str]:
    if item.lock_id and item.lock_expires_at and aware(item.lock_expires_at) > now():
        return item.lock_id
    return None


def _content_time(db: Session, item: DriveItem):
    row = db.query(DocumentVersion).filter(DocumentVersion.item_id == item.id,
                                           DocumentVersion.version == item.current_version).first()
    return aware(row.created_at) if row else aware(item.updated_at)


class _Auth:
    def __init__(self, token_row: EditorToken, user: User, item: DriveItem, role: str):
        self.token, self.user, self.item, self.role = token_row, user, item, role

    @property
    def can_write(self) -> bool:
        # Only documents are editable; other files open read-only (preview).
        return (bool(self.token.can_write) and self.item.kind == "document"
                and ROLE_RANK[self.role] >= ROLE_RANK["editor"])


def authenticate(db: Session, request: Request, file_id: str, for_update: bool = False):
    """Resolve the access token for this file, or return an error response."""
    allowed = _allowed_clients()
    if allowed is not None:
        client = request.client.host if request.client else None
        if client not in allowed:
            return _wopi_error(403, "WOPI client not allowed")
    supplied = request.query_params.get("access_token") or ""
    if not supplied:
        header = request.headers.get("authorization", "")
        supplied = header[7:] if header.lower().startswith("bearer ") else ""
    if not supplied:
        return _wopi_error(401, "Missing access token")
    row = db.query(EditorToken).filter(EditorToken.token_hash == hash_token(supplied)).first()
    if (row is None or row.revoked_at is not None or aware(row.expires_at) <= now()
            or row.item_id != str(file_id)):
        return _wopi_error(401, "Invalid access token")
    q = db.query(DriveItem).filter(DriveItem.id == row.item_id)
    if for_update:
        q = q.with_for_update()
    item = q.first()
    user = db.query(User).filter(User.id == row.user_id).first()
    if item is None or item.kind not in ("document", "file"):
        return _wopi_error(404, "File not found")
    role = effective_role(db, user, item)  # re-checked on every request
    if role is None:
        return _wopi_error(401, "Access revoked")
    return _Auth(row, user, item, role)


def build_router(get_current_user, get_db, audit=None) -> APIRouter:
    router = APIRouter()

    async def _open_session(item: DriveItem, role: str, request: Request, current_user, db: Session, write: bool):
        actions = await _discovery_actions()
        action = pick_action(actions, item, write) if actions is not None else None
        if actions is not None and action is None:
            raise HTTPException(status_code=415, detail="This file type cannot be opened in Dilarion")
        token, expires = issue_editor_token(db, current_user, item, write)
        base = os.environ.get("DRIVE_WOPI_BASE_URL", "").strip().rstrip("/") or str(request.base_url).rstrip("/")
        wopi_src = f"{base}/wopi/files/{item.id}"
        editor_url = None
        if action:
            parsed = urlparse(action)
            # Discovery urlsrc ends with placeholders like <ui=UI_LLCC&>; drop them.
            query = [(k, v) for k, v in parse_qsl(re.sub(r"<[^>]*>", "", parsed.query), keep_blank_values=True)]
            query.append(("WOPISrc", wopi_src))
            editor_url = urlunparse(parsed._replace(query=urlencode(query, quote_via=quote)))
        if audit:
            try:
                audit(db, int(current_user.id), "doc_editor_session",
                      f"{'Edit' if write else 'View'} session for {item.id}")
            except Exception:
                pass
        return {
            "id": item.id,
            "access_token": token,
            "access_token_ttl": int(expires.timestamp() * 1000),  # WOPI wants ms since epoch
            "expires_at": iso(expires),
            "wopi_src": wopi_src,
            "editor_url": editor_url,
            "editor_available": editor_url is not None,
            "can_write": write,
        }

    @router.post("/docs/{doc_id}/editor-session")
    async def editor_session(doc_id: str, request: Request, current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_db)):
        """Open a document in the editor (read-only for viewers)."""
        item, role = require_item(db, current_user, doc_id, kinds=("document",))
        return await _open_session(item, role, request, current_user, db, ROLE_RANK[role] >= ROLE_RANK["editor"])

    @router.post("/drive/items/{item_id}/viewer-session")
    async def viewer_session(item_id: str, request: Request, current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_db)):
        """Preview any file or document read-only inside the editor. The bytes go
        to the editor server over WOPI, not to the browser, so this is not a
        download and needs no approval. 415 when the editor cannot show the type."""
        item, role = require_item(db, current_user, item_id, kinds=("document", "file"))
        return await _open_session(item, role, request, current_user, db, False)

    @router.get("/wopi/files/{file_id}")
    async def check_file_info(file_id: str, request: Request, db: Session = Depends(get_db)):
        auth = authenticate(db, request, file_id)
        if isinstance(auth, Response):
            return auth
        item, user = auth.item, auth.user
        return {
            "BaseFileName": base_file_name(item),
            "OwnerId": str(item.owner_id),
            "Size": int(item.size_bytes or 0),
            "UserId": str(user.id),
            "UserFriendlyName": user.full_name or user.username,
            # Avatar, colour and mail shown to the other people in the document.
            "UserExtraInfo": user_extra_info(user, PUBLIC_API_URL or str(request.base_url)),
            "Version": str(item.current_version),
            "LastModifiedTime": iso(_content_time(db, item)),
            "UserCanWrite": auth.can_write,
            "ReadOnly": not auth.can_write,
            "UserCanNotWriteRelative": True,
            "UserCanRename": False,
            "SupportsUpdate": True,
            "SupportsLocks": True,
            "SupportsGetLock": True,
            "SupportsRename": False,
            "SupportsExtendedLockLength": True,
            # Copies leave only through approved download requests.
            "DisableExport": True,
            "HideExportOption": True,
            "DisablePrint": True,
            "HidePrintOption": True,
            "DisableCopy": True,
            "EnableOwnerTermination": False,
            # Sharing happens in Dilarion (ShareDialog), and the Dilarion header
            # shows who is in the document; Collabora's own share button and user
            # list would compete with both. Cursors and their names stay.
            "EnableShare": False,
            "IsAdminUser": False,
            "HideUserList": "desktop,tablet,mobile",
            **({"PostMessageOrigin": EDITOR_PAGE_ORIGIN} if EDITOR_PAGE_ORIGIN else {}),
        }

    @router.get("/wopi/files/{file_id}/contents")
    async def get_file(file_id: str, request: Request, db: Session = Depends(get_db)):
        auth = authenticate(db, request, file_id)
        if isinstance(auth, Response):
            return auth
        data = get_storage().get(auth.item.storage_key)
        return Response(content=data, media_type=auth.item.mime_type or DOCX_MIME, headers={
            "X-WOPI-ItemVersion": str(auth.item.current_version), "Cache-Control": "no-store"})

    @router.post("/wopi/files/{file_id}/contents")
    async def put_file(file_id: str, request: Request, db: Session = Depends(get_db)):
        override = request.headers.get("x-wopi-override", "PUT").upper()
        if override != "PUT":
            return _wopi_error(501, "Unsupported operation")
        auth = authenticate(db, request, file_id, for_update=True)
        if isinstance(auth, Response):
            return auth
        if not auth.can_write:
            db.rollback()
            return _wopi_error(401, "This session cannot save")
        item = auth.item
        current = _lock_active(item)
        supplied = request.headers.get("x-wopi-lock")
        if current is not None and supplied != current:
            db.rollback()
            return _wopi_error(409, "Locked by another session", {"X-WOPI-Lock": current})
        stamp = request.headers.get("x-cool-wopi-timestamp") or request.headers.get("x-lool-wopi-timestamp")
        if stamp and stamp != iso(_content_time(db, item)):
            db.rollback()
            return JSONResponse(status_code=409, content={"COOLStatusCode": 1010, "LOOLStatusCode": 1010})
        data = await request.body()
        if len(data) > MAX_DOC_BYTES:
            db.rollback()
            return _wopi_error(413, "Document is too large")
        autosave = request.headers.get("x-cool-wopi-isautosave", request.headers.get("x-lool-wopi-isautosave", "")).lower() == "true"
        write_content(db, item, data, int(auth.user.id), source="autosave" if autosave else "editor")
        db.commit()
        db.refresh(item)
        if audit:
            try:
                audit(db, int(auth.user.id), "doc_saved", f"Saved {item.id} version {item.current_version}")
            except Exception:
                pass
        return JSONResponse(content={"LastModifiedTime": iso(_content_time(db, item))},
                            headers={"X-WOPI-ItemVersion": str(item.current_version)})

    @router.post("/wopi/files/{file_id}")
    async def file_operation(file_id: str, request: Request, db: Session = Depends(get_db)):
        override = request.headers.get("x-wopi-override", "").upper()
        if override not in ("LOCK", "GET_LOCK", "REFRESH_LOCK", "UNLOCK"):
            return _wopi_error(501, "Unsupported operation")
        auth = authenticate(db, request, file_id, for_update=True)
        if isinstance(auth, Response):
            return auth
        item = auth.item
        current = _lock_active(item)
        if override == "GET_LOCK":
            db.rollback()
            return Response(status_code=200, headers={"X-WOPI-Lock": current or ""})
        if not auth.can_write:
            db.rollback()
            return _wopi_error(401, "This session cannot lock")
        lock = request.headers.get("x-wopi-lock", "")
        old = request.headers.get("x-wopi-oldlock")
        if not lock or len(lock) > 1024:
            db.rollback()
            return _wopi_error(400, "Missing or invalid X-WOPI-Lock")

        def conflict():
            db.rollback()
            return _wopi_error(409, "Lock mismatch", {"X-WOPI-Lock": current or ""})

        if override == "LOCK":
            if old is not None:  # UnlockAndRelock
                if current != old:
                    return conflict()
            elif current is not None and current != lock:
                return conflict()
            item.lock_id, item.lock_user_id = lock, int(auth.user.id)
            item.lock_expires_at = now() + timedelta(seconds=LOCK_SECONDS)
        elif override == "REFRESH_LOCK":
            if current != lock:
                return conflict()
            item.lock_expires_at = now() + timedelta(seconds=LOCK_SECONDS)
        else:  # UNLOCK
            if current != lock:
                return conflict()
            item.lock_id = item.lock_expires_at = item.lock_user_id = None
        db.commit()
        return Response(status_code=200, headers={"X-WOPI-ItemVersion": str(item.current_version)})

    return router
