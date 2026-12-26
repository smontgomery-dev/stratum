"""Post-update verification. The updater runs this inside the new API container.

It prints one JSON object and never prints secrets, rows or raw database errors.
"""

import json
import sys
from pathlib import Path

from cryptography.fernet import InvalidToken
from sqlalchemy.exc import SQLAlchemyError

import db
from db import run


def verify():
    result = {"migrations": False, "database": False, "key": False, "missing": []}
    files = sorted(p.name for p in Path(__file__).parent.glob("[0-9][0-9][0-9].sql"))
    try:
        with db.engine.connect() as c:
            applied = {row[0] for row in run(c, "SELECT version FROM migrations")}
            result["missing"] = [f for f in files if f not in applied]
            result["migrations"] = bool(files) and not result["missing"]
            run(c, "SELECT COUNT(*) FROM devices").scalar_one()
            run(c, "SELECT COUNT(*) FROM users").scalar_one()
            result["database"] = True
            # A device read through its console or controller has no sign-in of its own,
            # only "-" in this column. Whichever row came first used to be tried.
            secret = run(
                c, "SELECT secret FROM devices WHERE secret NOT IN ('','-') LIMIT 1"
            ).scalar()
        # The restored key must still decrypt stored device credentials.
        cipher = db.vault()
        if secret:
            cipher.decrypt(secret.encode())
        result["key"] = True
    except (
        SQLAlchemyError,
        InvalidToken,
        OSError,
        ValueError,
    ) as exc:  # Report only the type.
        result["error"] = type(exc).__name__
    result["ok"] = result["migrations"] and result["database"] and result["key"]
    return result


if __name__ == "__main__":
    outcome = verify()
    print(json.dumps(outcome))
    sys.exit(0 if outcome["ok"] else 1)
