"""Move every email address from one domain to another.

    venv/bin/python scripts/change_email_domain.py eibstratoc.com eibgroup.com           # preview only
    venv/bin/python scripts/change_email_domain.py eibstratoc.com eibgroup.com --apply   # make the change

Changes users.email, organizations.contact_email and
organization_access_requests.contact_email. google_calendar_links.google_email
is the person's real Google account, so it is left alone.

Matching ignores case ("Ada@EIBStratoc.com" matches). The local part (before
the @) is kept as it is. Runs in one transaction: if any user would end up with
an address another user already has, nothing changes.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import create_engine, text  # noqa: E402

from database_config import get_database_url  # noqa: E402

COLUMNS = [
    ("users", "email"),
    ("organizations", "contact_email"),
    ("organization_access_requests", "contact_email"),
]


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    apply = "--apply" in sys.argv
    if len(args) != 2:
        print(__doc__)
        return 2
    old, new = (a.lstrip("@").lower() for a in args)
    old_suffix = "@" + old
    params = {"pattern": "%" + old_suffix, "n": len(old_suffix), "new": "@" + new}

    engine = create_engine(get_database_url())
    with engine.connect() as conn:
        # A user moving to an address someone else already holds would break
        # the unique index on users.email. Stop before touching anything.
        clashes = conn.execute(text("""
            SELECT u.id, u.email, o.id AS other_id, o.email AS other_email
            FROM users u
            JOIN users o
              ON lower(o.email) = lower(left(u.email, length(u.email) - :n)) || :new
            WHERE lower(u.email) LIKE :pattern
        """), params).fetchall()
        if clashes:
            print("Stopped: these users would get an address another user already has:")
            for c in clashes:
                print(f"  user {c.id} {c.email}  ->  taken by user {c.other_id} {c.other_email}")
            print("Sort these out (change or delete one of each pair), then run again.")
            return 1

        total = 0
        for table, col in COLUMNS:
            rows = conn.execute(text(f"""
                SELECT id, {col} AS email,
                       left({col}, length({col}) - :n) || :new AS new_email
                FROM {table}
                WHERE lower({col}) LIKE :pattern
                ORDER BY id
            """), params).fetchall()
            print(f"\n{table}.{col}: {len(rows)}")
            for r in rows:
                print(f"  {r.id}: {r.email}  ->  {r.new_email}")
            total += len(rows)
            if apply and rows:
                conn.execute(text(f"""
                    UPDATE {table}
                    SET {col} = left({col}, length({col}) - :n) || :new
                    WHERE lower({col}) LIKE :pattern
                """), params)

        if not apply:
            print(f"\nPreview only: {total} addresses would change. Add --apply to do it.")
            conn.rollback()
        else:
            conn.commit()
            print(f"\nDone: {total} addresses changed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
