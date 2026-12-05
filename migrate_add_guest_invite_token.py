"""
Database Migration Script: org_guest_invites.token

Keeps each new guest invite's link token so the host organization's admins
can copy the link again and review it later. Invites created before this
only have the hash; the apps show those as "link not available".

Idempotent (ADD COLUMN IF NOT EXISTS).

    python migrate_add_guest_invite_token.py
"""

import logging

from sqlalchemy import create_engine, text

from database_config import get_database_url

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def migrate():
    engine = create_engine(get_database_url())
    with engine.begin() as conn:
        logger.info("Adding org_guest_invites.token ...")
        conn.execute(text("ALTER TABLE org_guest_invites ADD COLUMN IF NOT EXISTS token VARCHAR(64)"))
    logger.info("Done.")


if __name__ == "__main__":
    migrate()
