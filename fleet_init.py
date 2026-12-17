"""Provision the two persistent Docker volumes for a new fleet installation."""

import re
import secrets
from pathlib import Path

from cryptography.fernet import Fernet

STATE = Path("/state")
CREDENTIALS = Path("/run/stratum-db")


def credentials(state=STATE, folder=CREDENTIALS):
    key = (state / "key").read_bytes().strip()
    Fernet(key)
    password = (folder / "password").read_text(encoding="ascii").strip()
    if not re.fullmatch("[a-f0-9]{64}", password):
        raise RuntimeError("Restore the original fleet credentials volume")
    return key.decode(
        "ascii"
    ), f"postgresql+psycopg://stratum:{password}@db:5432/stratum"


def provision(state=STATE, folder=CREDENTIALS):
    # No network or Docker socket. Only the application receives the vault key.
    key = state / "key"
    password = folder / "password"
    if key.exists() != password.exists():
        raise RuntimeError("Restore both the original state and credentials volumes")
    if not key.exists():
        if (state / "stratum.db").exists():
            raise RuntimeError("Migrate existing SQLite installations separately")
        with key.open("xb") as stream:
            key.chmod(0o600)
            stream.write(Fernet.generate_key())
        with password.open("x", encoding="ascii") as stream:
            stream.write(secrets.token_hex(32))
        # A separate read-only volume is shared with the PostgreSQL container UID.
        password.chmod(0o444)
    credentials(state, folder)


if __name__ == "__main__":
    provision()
