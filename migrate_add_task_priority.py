"""
Database Migration Script: task priority.

  * tasks.priority (VARCHAR(10), default 'normal'): urgent / high / normal / low.

Idempotent (ADD COLUMN IF NOT EXISTS).

    python migrate_add_task_priority.py
"""

import logging

from sqlalchemy import create_engine, text

from database_config import get_database_url

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def migrate():
    engine = create_engine(get_database_url())
    with engine.begin() as conn:
        logger.info("Adding tasks.priority ...")
        conn.execute(text("ALTER TABLE tasks ADD COLUMN IF NOT EXISTS priority VARCHAR(10) DEFAULT 'normal'"))
    logger.info("Done.")


if __name__ == "__main__":
    migrate()
