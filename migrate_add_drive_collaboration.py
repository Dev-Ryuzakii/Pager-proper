"""
Database Migration Script: Drive and Docs collaboration.

Creates drive_permission_events (history of access changes) and drive_presence
(who has a document open). Nothing existing is changed.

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


def migrate():
    engine = create_engine(get_database_url())
    logger.info("Creating Drive collaboration tables ...")
    Base.metadata.create_all(bind=engine, tables=[
        drive_models.DrivePermissionEvent.__table__,
        drive_models.DrivePresence.__table__,
    ])
    logger.info("Done.")


if __name__ == "__main__":
    migrate()
