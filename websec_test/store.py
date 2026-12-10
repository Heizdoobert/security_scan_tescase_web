"""First evidence schema upgrade for an existing private case database."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile

from typing import Callable

from websec_test.artifacts import create_schema


def upgrade_evidence_schema(db: sqlite3.Connection, path: Path) -> None:
    """Caller holds BEGIN IMMEDIATE. Keep a private, verified v1 recovery copy."""
    _upgrade(db, path, create_schema, 1, 2)


def upgrade_review_schema(db: sqlite3.Connection, path: Path) -> None:
    from websec_test.review import create_schema as create_review_schema
    _upgrade(db, path, create_review_schema, 2, 3)


def upgrade_import_schema(db: sqlite3.Connection, path: Path) -> None:
    from websec_test.websec_import import create_schema as create_import_schema
    _upgrade(db, path, create_import_schema, 3, 4)


def upgrade_hunter_schema(db: sqlite3.Connection, path: Path) -> None:
    from websec_test.hunter_import import create_schema as create_hunter_schema
    _upgrade(db, path, create_hunter_schema, 4, 5)


def upgrade_watcher_schema(db: sqlite3.Connection, path: Path) -> None:
    from websec_test.watcher import create_schema as create_watcher_schema
    _upgrade(db, path, create_watcher_schema, 5, 6)


def upgrade_footprint_schema(db: sqlite3.Connection, path: Path) -> None:
    from websec_test.footprint import create_schema as create_footprint_schema
    _upgrade(db, path, create_footprint_schema, 6, 7)


def upgrade_merge_schema(db: sqlite3.Connection, path: Path) -> None:
    from websec_test.merge import create_schema as create_merge_schema
    _upgrade(db, path, create_merge_schema, 7, 8)


def upgrade_report_schema(db: sqlite3.Connection, path: Path) -> None:
    from websec_test.report_review import create_schema as create_report_schema
    _upgrade(db, path, create_report_schema, 8, 9)


def _upgrade(db: sqlite3.Connection, path: Path, migrate: Callable, old: int, new: int) -> None:
    """Trial the upgrade in a recovery snapshot before changing the live DB."""
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".backup-", delete=False) as tmp:
        backup = Path(tmp.name)
    try:
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as src:
            with closing(sqlite3.connect(backup)) as snapshot:
                snapshot.row_factory = sqlite3.Row
                src.backup(snapshot)
                if snapshot.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise sqlite3.DatabaseError("case snapshot failed integrity check")
                # Exercise the migration on the snapshot, retaining its original schema.
                snapshot.execute("PRAGMA foreign_keys=ON")
                snapshot.execute("BEGIN")
                migrate(snapshot)
                if snapshot.execute("PRAGMA foreign_key_check").fetchone():
                    raise sqlite3.DatabaseError("case snapshot failed foreign key check")
                snapshot.rollback()
        # Retain older backups when a user has restored and upgraded more than once.
        backup.rename(backup.with_name(f"cases-v{old}-" + backup.name[len(".backup-"):] + ".db"))
        migrate(db)
        db.execute(f"PRAGMA user_version={new}")
    finally:
        backup.unlink(missing_ok=True)
