"""Organization approval for downloads and exports.

Nobody gets a copy of a Drive file or document without the organization's
approval, the owner included:

  1. A member who can view an item asks:  POST /drive/items/{id}/download-requests {reason}
  2. The organization account, or staff explicitly granted ``approve_downloads``
     (same organization), approves or rejects it. Approval pins the exact
     version being approved and lasts ``valid_hours`` (default 24, max 168).
  3. The requester exchanges the approved, unexpired request for a download
     grant:                               POST /drive/download-requests/{id}/grant
     The grant is single-use and lives a few minutes (DRIVE_DOWNLOAD_GRANT_SECONDS,
     default 300).
  4. The bytes come only from            GET /drive/downloads/{grant}
     (and the equivalent GET /drive/items/{id}/content?grant= and
     GET /docs/{id}/export?grant=, which refuse to serve anything without one).

At use time the grant, the request (still approved, not expired, not revoked),
the requester's identity and their access to the item are all checked again.
Every step is appended to the request's ``history``. The policy is the same for
real and decoy items; nothing here looks at ``is_decoy``.
"""

import hashlib
import os
import secrets
from datetime import timedelta
from typing import Literal, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from database_models import User
from org_privileges import is_org_account

from .content import DOCX_MIME, aware, iso, now, people_by_id
from .models import DownloadGrant, DownloadRequest, DriveItem
from .permissions import effective_role, is_download_approver, is_site_admin, require_item, require_org_member, same_tenant
from .storage import StorageError, get_storage

GRANT_SECONDS = int(os.environ.get("DRIVE_DOWNLOAD_GRANT_SECONDS", "300"))
MAX_APPROVAL_HOURS = 168


class RequestCreate(BaseModel):
    reason: str = Field(..., min_length=3, max_length=2000)


class Decision(BaseModel):
    note: Optional[str] = Field(None, max_length=2000)
    valid_hours: int = Field(24, ge=1, le=MAX_APPROVAL_HOURS)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _log(req: DownloadRequest, actor_id: Optional[int], action: str, note: Optional[str] = None):
    # Reassign so the JSON column is marked dirty.
    req.history = list(req.history or []) + [{"at": iso(now()), "actor_id": actor_id, "action": action, "note": note}]


def effective_status(req: DownloadRequest) -> str:
    if req.status == "approved" and req.expires_at is not None and aware(req.expires_at) <= now():
        return "expired"
    return req.status


def request_dict(req: DownloadRequest, item: Optional[DriveItem] = None, people: Optional[dict] = None) -> dict:
    people = people or {}
    return {
        "id": req.id,
        "item_id": req.item_id,
        "item_name": item.name if item else req.approved_name,
        "item_kind": item.kind if item else None,
        "item_mime_type": item.mime_type if item else req.approved_mime_type,
        "item_size": int(item.size_bytes or 0) if item else None,
        "requester": people.get(int(req.requester_id)),
        "approver": people.get(int(req.approver_id)) if req.approver_id is not None else None,
        "organization_id": req.organization_id,
        "requester_id": req.requester_id,
        "reason": req.reason,
        "status": effective_status(req),
        "approver_id": req.approver_id,
        "decision_note": req.decision_note,
        "decided_at": iso(req.decided_at),
        "expires_at": iso(req.expires_at),
        "approved_version": req.approved_version,
        "created_at": iso(req.created_at),
        "history": req.history or [],
    }


def present_requests(db: Session, reqs) -> list:
    """request_dicts with item and people names batch-loaded."""
    reqs = list(reqs)
    items = {i.id: i for i in db.query(DriveItem).filter(DriveItem.id.in_({r.item_id for r in reqs})).all()} if reqs else {}
    people = people_by_id(db, [r.requester_id for r in reqs] + [r.approver_id for r in reqs])
    return [request_dict(r, items.get(r.item_id), people) for r in reqs]


def _one(db: Session, req: DownloadRequest) -> dict:
    return present_requests(db, [req])[0]


def _load_request(db: Session, request_id: str, for_update: bool = False) -> DownloadRequest:
    q = db.query(DownloadRequest).filter(DownloadRequest.id == str(request_id))
    if for_update:
        q = q.with_for_update()
    req = q.first()
    if not req:
        raise HTTPException(status_code=404, detail="Download request not found")
    return req


def _require_visible_request(db: Session, user, request_id: str, for_update: bool = False) -> DownloadRequest:
    req = _load_request(db, request_id, for_update)
    if int(req.requester_id) == int(user.id) and getattr(user, "organization_id", None) == req.organization_id:
        return req
    if is_download_approver(user, req.organization_id):
        return req
    raise HTTPException(status_code=404, detail="Download request not found")


def _require_approver(db: Session, user, request_id: str) -> DownloadRequest:
    req = _load_request(db, request_id, for_update=True)
    if not is_download_approver(user, req.organization_id):
        if int(req.requester_id) == int(user.id):
            raise HTTPException(status_code=403, detail="Only the organization or an approver can decide this")
        raise HTTPException(status_code=404, detail="Download request not found")
    return req


def redeem_grant(db: Session, user, token: str, item_id: Optional[str] = None) -> Response:
    """Check everything again and stream the approved bytes. Single use."""
    grant = db.query(DownloadGrant).filter(DownloadGrant.token_hash == _hash(token or "")).with_for_update().first()
    if grant is None or int(grant.user_id) != int(user.id) or (item_id and grant.item_id != str(item_id)):
        raise HTTPException(status_code=403, detail="Download needs a valid grant from an approved request")
    if grant.used_at is not None:
        raise HTTPException(status_code=403, detail="This download grant was already used")
    if aware(grant.expires_at) <= now():
        raise HTTPException(status_code=403, detail="This download grant has expired")
    req = db.query(DownloadRequest).filter(DownloadRequest.id == grant.request_id).first()
    if req is None or effective_status(req) != "approved" or int(req.requester_id) != int(user.id):
        raise HTTPException(status_code=403, detail="The download request is no longer approved")
    item = db.query(DriveItem).filter(DriveItem.id == req.item_id).first()
    if effective_role(db, user, item) is None:
        raise HTTPException(status_code=403, detail="You no longer have access to this item")
    try:
        data = get_storage().get(req.approved_storage_key)
    except StorageError:
        raise HTTPException(status_code=410, detail="The approved version is no longer available")
    grant.used_at = now()
    _log(req, int(user.id), "downloaded", f"version {req.approved_version}")
    db.commit()
    name = req.approved_name or item.name
    if (req.approved_mime_type or "") == DOCX_MIME and not name.lower().endswith(".docx"):
        name += ".docx"
    return Response(content=data, media_type=req.approved_mime_type or "application/octet-stream", headers={
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(name)}",
        "Cache-Control": "no-store",
    })


def build_router(get_current_user, get_db, audit=None, notify=None) -> APIRouter:
    router = APIRouter()

    def _audit(db, user, event, text):
        if audit:
            try:
                audit(db, int(user.id), event, text)
            except Exception:
                pass

    async def _notify(user_ids, payload):
        if notify and user_ids:
            try:
                await notify(list(user_ids), payload)
            except Exception:
                pass

    def _approver_ids(db: Session, org_id: int):
        rows = db.query(User).filter(User.organization_id == org_id, User.is_active == True).all()  # noqa: E712
        return [int(u.id) for u in rows if is_download_approver(u, org_id)]

    @router.post("/drive/items/{item_id}/download-requests", status_code=201)
    async def create_request(item_id: str, payload: RequestCreate, current_user: User = Depends(get_current_user),
                             db: Session = Depends(get_db)):
        require_org_member(current_user)
        item, _ = require_item(db, current_user, item_id)
        if item.kind == "folder":
            raise HTTPException(status_code=400, detail="Folders cannot be downloaded; request individual files")
        existing = db.query(DownloadRequest).filter(
            DownloadRequest.item_id == item.id, DownloadRequest.requester_id == int(current_user.id),
            DownloadRequest.status == "pending").first()
        if existing:
            return _one(db, existing)
        req = DownloadRequest(organization_id=item.organization_id, requester_id=int(current_user.id),
                              item_id=item.id, reason=payload.reason.strip(), status="pending",
                              history=[], created_at=now(), updated_at=now())
        _log(req, int(current_user.id), "requested", req.reason)
        db.add(req)
        db.commit()
        db.refresh(req)
        _audit(db, current_user, "drive_download_requested", f"Requested download of {item.id} ({req.id})")
        await _notify(_approver_ids(db, item.organization_id),
                      {"type": "drive_download_requested", "data": {"request_id": req.id, "item_id": item.id}})
        return _one(db, req)

    @router.get("/drive/download-requests")
    async def list_requests(
        scope: Literal["mine", "review"] = Query("mine", description="mine: requests you made; review: your organization's, for approvers"),
        status: Optional[Literal["pending", "approved", "rejected", "cancelled", "revoked", "expired"]] = Query(None),
        limit: int = Query(100, ge=1, le=500),
        current_user: User = Depends(get_current_user),
        db: Session = Depends(get_db),
    ):
        org_id = require_org_member(current_user)
        q = db.query(DownloadRequest).filter(DownloadRequest.organization_id == org_id)
        if scope == "review":
            if not is_download_approver(current_user, org_id):
                raise HTTPException(status_code=403, detail="Approving downloads needs the approve_downloads privilege")
        else:
            q = q.filter(DownloadRequest.requester_id == int(current_user.id))
        if status and status != "expired":
            q = q.filter(DownloadRequest.status == status)
        rows = q.order_by(DownloadRequest.created_at.desc()).limit(limit if not status else 2000).all()
        out = present_requests(db, rows)
        if status:
            out = [r for r in out if r["status"] == status]
        return {"requests": out[:limit]}

    @router.get("/drive/download-requests/{request_id}")
    async def get_request(request_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        req = _require_visible_request(db, current_user, request_id)
        return _one(db, req)

    @router.post("/drive/download-requests/{request_id}/approve")
    async def approve(request_id: str, payload: Decision, current_user: User = Depends(get_current_user),
                      db: Session = Depends(get_db)):
        req = _require_approver(db, current_user, request_id)
        if req.status != "pending":
            raise HTTPException(status_code=409, detail=f"Request is already {effective_status(req)}")
        if int(req.requester_id) == int(current_user.id) and not (is_org_account(current_user) or is_site_admin(current_user)):
            raise HTTPException(status_code=403, detail="You cannot approve your own download request")
        item = db.query(DriveItem).filter(DriveItem.id == req.item_id).first()
        if item is None or item.deleted_at is not None or not item.storage_key:
            raise HTTPException(status_code=409, detail="The item no longer exists")
        ts = now()
        req.status = "approved"
        req.approver_id = int(current_user.id)
        req.decision_note = payload.note
        req.decided_at = ts
        req.expires_at = ts + timedelta(hours=payload.valid_hours)
        req.approved_storage_key = item.storage_key
        req.approved_version = item.current_version
        req.approved_name = item.name
        req.approved_mime_type = item.mime_type
        _log(req, int(current_user.id), "approved",
             f"version {item.current_version}, valid {payload.valid_hours}h" + (f": {payload.note}" if payload.note else ""))
        db.commit()
        _audit(db, current_user, "drive_download_approved", f"Approved download request {req.id}")
        await _notify([req.requester_id], {"type": "drive_download_decided", "data": {"request_id": req.id, "status": "approved"}})
        return _one(db, req)

    @router.post("/drive/download-requests/{request_id}/reject")
    async def reject(request_id: str, payload: Decision, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
        req = _require_approver(db, current_user, request_id)
        if req.status != "pending":
            raise HTTPException(status_code=409, detail=f"Request is already {effective_status(req)}")
        req.status = "rejected"
        req.approver_id = int(current_user.id)
        req.decision_note = payload.note
        req.decided_at = now()
        _log(req, int(current_user.id), "rejected", payload.note)
        db.commit()
        _audit(db, current_user, "drive_download_rejected", f"Rejected download request {req.id}")
        await _notify([req.requester_id], {"type": "drive_download_decided", "data": {"request_id": req.id, "status": "rejected"}})
        return _one(db, req)

    @router.post("/drive/download-requests/{request_id}/revoke")
    async def revoke(request_id: str, payload: Decision, current_user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
        req = _require_approver(db, current_user, request_id)
        if req.status != "approved":
            raise HTTPException(status_code=409, detail=f"Request is {effective_status(req)}, not approved")
        req.status = "revoked"
        _log(req, int(current_user.id), "revoked", payload.note)
        db.query(DownloadGrant).filter(DownloadGrant.request_id == req.id, DownloadGrant.used_at.is_(None)).update(
            {DownloadGrant.expires_at: now()}, synchronize_session=False)
        db.commit()
        _audit(db, current_user, "drive_download_revoked", f"Revoked download request {req.id}")
        return _one(db, req)

    @router.post("/drive/download-requests/{request_id}/cancel")
    async def cancel(request_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        req = _load_request(db, request_id, for_update=True)
        if int(req.requester_id) != int(current_user.id):
            raise HTTPException(status_code=404, detail="Download request not found")
        if req.status != "pending":
            raise HTTPException(status_code=409, detail=f"Request is already {effective_status(req)}")
        req.status = "cancelled"
        _log(req, int(current_user.id), "cancelled")
        db.commit()
        return _one(db, req)

    @router.post("/drive/download-requests/{request_id}/grant", status_code=201)
    async def issue_grant(request_id: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        req = _load_request(db, request_id, for_update=True)
        if int(req.requester_id) != int(current_user.id) or not same_tenant(current_user, req.organization_id):
            raise HTTPException(status_code=404, detail="Download request not found")
        status = effective_status(req)
        if status != "approved":
            raise HTTPException(status_code=403, detail=f"Download request is {status}; it must be approved and unexpired")
        item = db.query(DriveItem).filter(DriveItem.id == req.item_id).first()
        if effective_role(db, current_user, item) is None:
            raise HTTPException(status_code=403, detail="You no longer have access to this item")
        token = secrets.token_urlsafe(32)
        expires = min(now() + timedelta(seconds=GRANT_SECONDS), aware(req.expires_at))
        db.add(DownloadGrant(token_hash=_hash(token), request_id=req.id, user_id=int(current_user.id),
                             item_id=req.item_id, expires_at=expires, created_at=now()))
        _log(req, int(current_user.id), "grant_issued")
        db.commit()
        return {"grant": token, "download_url": f"/drive/downloads/{token}", "expires_at": iso(expires),
                "request_id": req.id, "item_id": req.item_id}

    @router.get("/drive/downloads/{grant}")
    async def download(grant: str, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        return redeem_grant(db, current_user, grant)

    @router.get("/drive/items/{item_id}/content")
    async def item_content(item_id: str, grant: Optional[str] = Query(None),
                           current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        require_item(db, current_user, item_id)
        if not grant:
            raise HTTPException(status_code=403, detail="Downloads need an approved download request")
        return redeem_grant(db, current_user, grant, item_id=item_id)

    @router.get("/docs/{doc_id}/export")
    async def export_doc(doc_id: str, grant: Optional[str] = Query(None),
                         current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        require_item(db, current_user, doc_id, kinds=("document",))
        if not grant:
            raise HTTPException(status_code=403, detail="Exporting needs an approved download request")
        return redeem_grant(db, current_user, grant, item_id=doc_id)

    return router
