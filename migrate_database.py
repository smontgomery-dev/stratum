"""Copy a Stratum database into a new, empty PostgreSQL database.

An offline copy, for use with the API, workers and hub stopped. The normal way
to move is Settings > Database or `stratumctl move-database` (dbfailover.py),
which copies while Stratum runs.
The source is DATABASE_URL (SQLite or PostgreSQL). The target is
TARGET_DATABASE_URL. Both come from the environment so passwords stay out of
argv. STRATUM_KEY must hold the installation key, which keeps encrypting the
copied credentials. The source is never changed.

Output names tables and row counts only: never rows, URLs or database errors.
"""

import os
import re
import sys
from pathlib import Path

from sqlalchemy import MetaData, create_engine, func, inspect, select
from sqlalchemy.exc import SQLAlchemyError

MIGRATIONS = "migrations"


class Refused(Exception):
    """A precondition failed. The message is safe to print."""


def normalize(url):
    """Accept postgres:// and postgresql:// and use the bundled psycopg driver."""
    return re.sub(r"^postgres(ql)?://", "postgresql+psycopg://", url.strip())


def migration_files():
    return {p.name for p in Path(__file__).parent.glob("[0-9][0-9][0-9].sql")}


def coerce(value, kind):
    # SQLite accepts any value in any column. PostgreSQL does not.
    if value is None:
        return None
    if kind is str and not isinstance(value, str):
        return value.decode() if isinstance(value, bytes) else str(value)
    if kind is int and isinstance(value, str):
        return int(value)
    return value


def python_type(column):
    try:
        return column.type.python_type
    except NotImplementedError:
        return None


def copy(source_url, target_url, batch=1000, log=print):
    import db
    import update_check

    source = create_engine(source_url)
    target = create_engine(target_url)
    with source.connect() as c:
        if MIGRATIONS not in inspect(c).get_table_names():
            raise Refused("The source has no Stratum schema")
        applied = {r[0] for r in c.exec_driver_sql("SELECT version FROM migrations")}
    if applied != migration_files():
        raise Refused(
            "The source and this version have different migrations. Start the "
            "current version once, or use the matching release, then retry"
        )
    if inspect(target).get_table_names():
        raise Refused("The target database must be empty")

    # Create the schema with the normal migrations, then replace seed rows.
    original = db.engine
    db.engine = target
    try:
        db.init()
        wanted = MetaData()
        wanted.reflect(target)
        found = MetaData()
        found.reflect(source)
        tables = [t for t in wanted.sorted_tables if t.name != MIGRATIONS]
        missing = [t.name for t in tables if t.name not in found.tables]
        if missing:
            raise Refused("The source is missing tables: " + ", ".join(missing))
        counts = {}
        with source.connect() as reader, target.begin() as writer:
            for table in reversed(tables):
                writer.execute(table.delete())
            for table in tables:
                columns = [c.name for c in table.columns]
                kinds = {c.name: python_type(c) for c in table.columns}
                origin = found.tables[table.name]
                rows = reader.execution_options(yield_per=batch).execute(
                    select(*(origin.c[name] for name in columns))
                )
                total = 0
                for part in rows.partitions():
                    writer.execute(
                        table.insert(),
                        [
                            {k: coerce(v, kinds[k]) for k, v in zip(columns, row)}
                            for row in part
                        ],
                    )
                    total += len(part)
                counts[table.name] = total
        with source.connect() as reader, target.connect() as writer:
            for table in tables:
                expected = reader.execute(
                    select(func.count()).select_from(found.tables[table.name])
                ).scalar_one()
                copied = writer.execute(
                    select(func.count()).select_from(table)
                ).scalar_one()
                if expected != copied:
                    raise Refused(f"Row counts differ for {table.name}")
        check = update_check.verify()
        if not check["ok"]:
            raise Refused("The copied database failed verification")
    except BaseException:
        # The target was empty when we started. Leave it empty again.
        try:
            leftover = MetaData()
            leftover.reflect(target)
            leftover.drop_all(target)
        except SQLAlchemyError:
            log("Could not empty the target. Drop and recreate it before retrying")
        raise
    finally:
        db.engine = original
    for name, total in counts.items():
        log(f"{name}: {total}")
    return counts


def main():
    source = os.getenv("DATABASE_URL", "")
    target = normalize(os.getenv("TARGET_DATABASE_URL", ""))
    if not target.startswith("postgresql+psycopg://"):
        sys.exit("Set TARGET_DATABASE_URL to a PostgreSQL URL")
    if not os.getenv("STRATUM_KEY"):
        sys.exit("Set STRATUM_KEY to the installation key")
    if normalize(source) == target:
        sys.exit("The target is the current database")
    try:
        copy(source, target)
    except Refused as exc:
        sys.exit(str(exc))
    except SQLAlchemyError as exc:  # The message can contain the URL.
        sys.exit(f"Database error ({type(exc).__name__}). The source is unchanged")
    print("Copied and verified")


if __name__ == "__main__":
    main()
