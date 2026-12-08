"""First evidence schema upgrade for an existing private case database."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile

from websec_test.artifacts import create_schema


def upgrade_evidence_schema(db: sqlite3.Connection, path: Path) -> None:
    """Caller holds BEGIN IMMEDIATE. Keep a private, verified v1 recovery copy."""
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".backup-", delete=False) as tmp:
        backup = Path(tmp.name)
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as src:
            with closing(sqlite3.connect(backup)) as snapshot:
                src.backup(snapshot)
                if snapshot.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise sqlite3.DatabaseError("case snapshot failed integrity check")
                # Exercise the migration on the snapshot, retaining its original schema.
                snapshot.execute("PRAGMA foreign_keys=ON")
                snapshot.execute("BEGIN")
                create_schema(snapshot)
                if snapshot.execute("PRAGMA foreign_key_check").fetchone():
                    raise sqlite3.DatabaseError("case snapshot failed foreign key check")
                snapshot.rollback()
        # Retain older backups when a user has restored and upgraded more than once.
        backup.rename(backup.with_name("cases-v1-" + backup.name[len(".backup-"):] + ".db"))
        create_schema(db)
        db.execute("PRAGMA user_version=2")
    finally:
        backup.unlink(missing_ok=True)
