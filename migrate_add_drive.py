"""
Database Migration Script: user-facing Drive and Docs.

Creates drive_items, drive_item_permissions, drive_document_versions,
drive_editor_tokens, download_requests and drive_download_grants (see
drive/models.py). Nothing existing is changed; the superadmin /admin/drive
archive keeps its own tables.

The approve_downloads org privilege needs no schema change: it is stored in
users.org_privileges like the others.

Idempotent: create_all only adds missing tables. schema_sync.py --apply (run by
scripts/deploy_backend_update.sh) does the same thing on deploy.
"""

import logging

from sqlalchemy import create_engine

from database_config import get_database_url
from database_models import Base
import drive.models as drive_models

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

TABLES = [
    drive_models.DriveItem.__table__,
    drive_models.DriveItemPermission.__table__,
    drive_models.DocumentVersion.__table__,
    drive_models.EditorToken.__table__,
    drive_models.DownloadRequest.__table__,
    drive_models.DownloadGrant.__table__,
]


def migrate():
    engine = create_engine(get_database_url())
    logger.info("Creating Drive and Docs tables ...")
    Base.metadata.create_all(bind=engine, tables=TABLES)
    logger.info("Drive and Docs migration complete.")


if __name__ == "__main__":
    migrate()
