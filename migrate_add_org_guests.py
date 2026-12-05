"""
Database Migration Script: cross-organization guest membership (org_guests.py).

  * organizations.allow_external_guest_memberships (BOOLEAN, default true):
    the home organization's switch for letting its staff be guests elsewhere.
  * org_guest_invites and org_guest_memberships tables.
  * Backfills groups.organization_id from the creator's organization for
    ordinary groups that predate it, so group lists can follow the active
    organization. Channels already carry it. Groups whose creator has no
    organization stay null (they keep showing in the home context only).

Idempotent: ADD COLUMN IF NOT EXISTS, create_all, and the backfill only
touches rows where organization_id is still null.

    python migrate_add_org_guests.py
"""

import logging

from sqlalchemy import create_engine, text

import org_guests  # noqa: F401  registers the new tables on Base
import org_roles  # noqa: F401  org_roles table (memberships reference role ids)
from database_config import get_database_url
from database_models import Base

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def migrate():
    engine = create_engine(get_database_url())
    with engine.begin() as conn:
        logger.info("Adding organizations.allow_external_guest_memberships ...")
        conn.execute(text(
            "ALTER TABLE organizations ADD COLUMN IF NOT EXISTS "
            "allow_external_guest_memberships BOOLEAN DEFAULT TRUE"
        ))
    logger.info("Creating org_guest_invites / org_guest_memberships ...")
    Base.metadata.create_all(bind=engine)
    with engine.begin() as conn:
        result = conn.execute(text(
            "UPDATE groups SET organization_id = users.organization_id "
            "FROM users "
            "WHERE groups.created_by = users.id "
            "AND groups.organization_id IS NULL "
            "AND users.organization_id IS NOT NULL "
            "AND groups.kind <> 'channel'"
        ))
        logger.info("Backfilled organization_id on %s group(s).", result.rowcount)
    logger.info("Migration for organization guests complete.")


if __name__ == "__main__":
    migrate()
