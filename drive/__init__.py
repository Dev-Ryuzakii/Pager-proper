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

from fastapi import FastAPI

from . import models  # noqa: F401  registers tables on Base
from . import downloads, routes, wopi

logger = logging.getLogger(__name__)


def install_drive_routes(app: FastAPI, get_current_user, get_database_session, audit=None, notify=None) -> None:
    if getattr(app, "docs_url", None) == "/docs":
        # GET /docs is the recent-documents list; FastAPI's Swagger page would shadow it.
        logger.warning("Swagger UI is mounted at /docs and shadows GET /docs (recent documents); "
                       "move docs_url if EXPOSE_API_DOCS is on")
    app.include_router(routes.build_router(get_current_user, get_database_session, audit), tags=["drive"])
    app.include_router(wopi.build_router(get_current_user, get_database_session, audit), tags=["docs-wopi"])
    app.include_router(downloads.build_router(get_current_user, get_database_session, audit, notify), tags=["drive-downloads"])


__all__ = ["install_drive_routes", "models"]
