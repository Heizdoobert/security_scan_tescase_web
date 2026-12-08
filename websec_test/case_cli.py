"""Local SQLite case files for evidence review."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4


def run_case(argv):
    parser = argparse.ArgumentParser(prog="websec-test case")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("new", help="Mark a new target").add_argument("target")
    commands.add_parser("show", help="Read a case by ID").add_argument("id")
    commands.add_parser("list", help="List local cases")
    args = parser.parse_args(argv)
    if args.action == "new" and not args.target.strip():
        parser.error("target must contain a label")

    root = Path(os.environ.get("WEBSEC_CASE_HOME") or Path.home() / ".websec-test")
    path = root / "cases.db"
    try:
        if args.action == "new":
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.close(os.open(path, os.O_CREAT | os.O_RDWR, 0o600))
        elif not path.exists():
            if args.action == "list":
                print("[]")
                return
            parser.error("case not found")

        mode = "rw" if args.action == "new" else "ro"
        with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode={mode}", uri=True)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                db.execute("BEGIN IMMEDIATE" if mode == "rw" else "BEGIN")
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version == 0 and mode == "rw" and not db.execute(
                    "SELECT 1 FROM sqlite_master LIMIT 1"
                ).fetchone():
                    db.execute("""CREATE TABLE casefile (
                        id TEXT PRIMARY KEY, target_label TEXT NOT NULL, opened_at TEXT NOT NULL,
                        head_revision_id TEXT NOT NULL, queue_generation INTEGER NOT NULL DEFAULT 0,
                        FOREIGN KEY (id, head_revision_id) REFERENCES revision(case_id, id)
                        DEFERRABLE INITIALLY DEFERRED)""")
                    db.execute("""CREATE TABLE revision (
                        id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES casefile(id),
                        created_at TEXT NOT NULL, UNIQUE(case_id, id))""")
                    db.execute("PRAGMA user_version=1")
                elif version != 1:
                    parser.error(f"unsupported case database schema {version}")

                if args.action == "list":
                    rows = db.execute("SELECT * FROM casefile ORDER BY opened_at, id")
                    result = [dict(row) for row in rows]
                else:
                    if args.action == "new":
                        case_id, revision_id = str(uuid4()), str(uuid4())
                        now = datetime.now(timezone.utc).isoformat()
                        db.execute("""INSERT INTO casefile
                            (id, target_label, opened_at, head_revision_id) VALUES (?, ?, ?, ?)""",
                                   (case_id, args.target.strip(), now, revision_id))
                        db.execute("INSERT INTO revision (id, case_id, created_at) VALUES (?, ?, ?)",
                                   (revision_id, case_id, now))
                    else:
                        case_id = args.id
                    row = db.execute("SELECT * FROM casefile WHERE id=?", (case_id,)).fetchone()
                    if row is None:
                        parser.error("case not found")
                    result = dict(row)
        print(json.dumps(result, ensure_ascii=False))
    except (OSError, sqlite3.Error) as error:
        parser.exit(1, f"case database: {error}\n")
