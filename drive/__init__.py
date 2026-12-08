"""Dilarion Drive and Docs (user-facing).

Persistent files, folders and documents for organization members, a WOPI host
for the document editor, and organization approval for downloads. Kept apart
from the superadmin /admin/drive archive of chat media and recordings.

Mount with:

    import drive
    drive.install_drive_routes(app, get_current_user, get_database_session, audit, notify)

Importing the package registers its tables on ``database_models.Base`` so
``Base.metadata.create_all`` and ``schema_sync.py`` pick them up.
"""

import logging

from fastapi import Depends, FastAPI, HTTPException, Request

from database_models import Organization

from . import models  # noqa: F401  registers tables on Base
from . import chat_files, collab, downloads, routes, wopi
from .permissions import is_site_admin

logger = logging.getLogger(__name__)


def install_drive_routes(app: FastAPI, get_current_user, get_database_session, audit=None, notify=None,
                         send_email=None) -> None:
    if getattr(app, "docs_url", None) == "/docs":
        # GET /docs is the recent-documents list; FastAPI's Swagger page would shadow it.
        logger.warning("Swagger UI is mounted at /docs and shadows GET /docs (recent documents); "
                       "move docs_url if EXPOSE_API_DOCS is on")

    async def current_drive_user(request: Request, user=Depends(get_current_user), db=Depends(get_database_session)):
        """get_current_user, plus the organization a platform admin is working in
        (X-Drive-Organization header). Members always work in their own."""
        picked = None
        if is_site_admin(user):
            raw = (request.headers.get("X-Drive-Organization") or "").strip()
            if raw:
                if not raw.isdigit() or not db.query(Organization.id).filter(Organization.id == int(raw)).first():
                    raise HTTPException(status_code=404, detail="Organization not found")
                picked = int(raw)
        user._drive_org_id = picked  # per request; never persisted
        return user

    app.include_router(routes.build_router(current_drive_user, get_database_session, audit, notify, send_email), tags=["drive"])
    app.include_router(wopi.build_router(current_drive_user, get_database_session, audit), tags=["docs-wopi"])
    app.include_router(collab.build_router(current_drive_user, get_database_session), tags=["drive-collaboration"])
    app.include_router(chat_files.build_router(current_drive_user, get_database_session, audit), tags=["drive"])
    app.include_router(downloads.build_router(current_drive_user, get_database_session, audit, notify), tags=["drive-downloads"])


__all__ = ["install_drive_routes", "models"]
