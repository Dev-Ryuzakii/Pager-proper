"""
Database Migration Script: decoy cover-story engine (phase 1).

Creates:
  decoy_stories   - one cover story per conversation (dm:<a>:<b>, group:<id>,
                    conf:<id>): scenario, cast (role per participant), facts
                    ledger, and the thread position that carries across days.
  message_decoys  - the decoy built for a media message at send time (plan,
                    caption or spoken line, stored file), served identically
                    to every viewer by /media/decoy-file|image|video|voice.

Nothing existing is changed. Idempotent: create_all only adds missing tables,
so running it twice is safe. schema_sync.py --apply does the same on deploy.

    venv/bin/python migrate_add_decoy_story.py
"""

import logging

from sqlalchemy import create_engine, inspect

from database_config import get_database_url
from database_models import Base
import decoy_story

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

TABLES = [decoy_story.DecoyStory.__table__, decoy_story.MessageDecoy.__table__]


def migrate(url: str = None) -> None:
    engine = create_engine(url or get_database_url())
    before = set(inspect(engine).get_table_names())
    Base.metadata.create_all(bind=engine, tables=TABLES)
    for table in TABLES:
        state = "already present" if table.name in before else "created"
        logger.info("%s: %s", table.name, state)
    logger.info("Decoy story migration complete.")


if __name__ == "__main__":
    migrate()
