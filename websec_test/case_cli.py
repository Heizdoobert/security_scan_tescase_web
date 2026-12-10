"""Local SQLite case files for evidence review."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import sqlite3
import stat
from typing import Sequence
from uuid import uuid4

from websec_test import websec_import
from websec_test.hunter_import import HunterSourceError
from websec_test.watcher import WatcherServiceError


def _check_private_path(path: Path, *, directory: bool) -> None:
    """Reject paths that other local users can replace or read."""
    info = path.lstat()
    valid_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not valid_type:
        raise PermissionError(f"unsafe case storage path: {path}")
    if os.name != "posix":
        raise PermissionError("private case storage checks require POSIX permissions")
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise PermissionError(f"case storage must be private: {path}")


def _watcher_service_command(args, parser) -> None:
    """Install or remove the systemd user unit, validating inputs first."""
    from websec_test import hunter_import, watcher

    if args.action == "watcher-install":
        try:
            hunter_import.validate_source(args.hunter_db)
        except HunterSourceError as error:
            parser.exit(1, f"hunter source: {error}\n")
        root = Path(os.environ.get("WEBSEC_CASE_HOME") or Path.home() / ".websec-test")
        db_path = root / "cases.db"
        try:
            with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro",
                                         uri=True)) as ro:
                if not ro.execute("SELECT 1 FROM casefile WHERE id=?",
                                  (args.case_id,)).fetchone():
                    parser.error("case not found")
        except sqlite3.Error:
            parser.error("case not found")
    try:
        result = watcher.service_command(args.action, args.case_id,
                                         hunter_path=getattr(args, "hunter_db", None),
                                         interval=getattr(args, "interval", 120.0))
    except WatcherServiceError as error:
        parser.exit(1, f"watcher service: {error}\n")
    print(json.dumps(result, ensure_ascii=False))


def _evidence_command(db: sqlite3.Connection, path: Path, version: int,
                      args: argparse.Namespace, parser: argparse.ArgumentParser) -> dict:
    from websec_test.artifacts import add_artifact, get_artifact, write_artifact

    if not db.execute("SELECT 1 FROM casefile WHERE id=?", (args.case_id,)).fetchone():
        parser.error("case not found")
    if args.operation == "add":
        fd = os.open(args.file, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                parser.error("evidence input must be a regular file")
            item = add_artifact(db, args.case_id, stream, args.kind, args.source,
                                args.author, args.observed_at)
            from websec_test.review import propose_artifact
            item["proposal_id"] = propose_artifact(db, args.case_id, item["id"])["id"]
            return item
    if version == 1:
        parser.error("artifact not found")
    try:
        result = get_artifact(db, args.case_id, args.artifact_id)
    except KeyError:
        parser.error("artifact not found in this case")
    if args.operation == "read":
        with NamedTemporaryFile(dir=args.output.parent) as stream:
            write_artifact(db, args.case_id, args.artifact_id, stream)
            stream.flush()
            os.link(stream.name, args.output)
    return result


def run_case(argv: Sequence[str]) -> None:
    parser = argparse.ArgumentParser(prog="websec-test case")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("new", help="Mark a new target").add_argument("target")
    commands.add_parser("show", help="Read a case by ID").add_argument("id")
    commands.add_parser("list", help="List local cases")
    evidence = commands.add_parser("evidence", help="Keep and retrieve original evidence")
    actions = evidence.add_subparsers(dest="operation", required=True)
    add = actions.add_parser("add", help="Import one local file into an existing case")
    add.add_argument("case_id")
    add.add_argument("file", type=Path)
    add.add_argument("--kind", choices=("image", "log", "http", "note"), required=True)
    add.add_argument("--source", required=True)
    add.add_argument("--author", required=True)
    add.add_argument("--observed-at", help="Known ISO 8601 observation time with timezone")
    for operation in ("show", "read"):
        sub = actions.add_parser(operation, help="Show metadata" if operation == "show"
                                 else "Save the original bytes to a new private file")
        sub.add_argument("case_id")
        sub.add_argument("artifact_id")
        if operation == "read":
            sub.add_argument("--output", type=Path, required=True)
    review = commands.add_parser("review", help="Preview and decide pending changes")
    review_actions = review.add_subparsers(dest="operation", required=True)
    for operation in ("list", "diff", "accept", "reject", "history"):
        sub = review_actions.add_parser(operation)
        sub.add_argument("case_id")
        if operation in ("diff", "accept", "reject"):
            sub.add_argument("proposal_id")
        if operation in ("accept", "reject"):
            sub.add_argument("--token", required=True, help="Token from the diff you reviewed")
            sub.add_argument("--reason", required=True)
    importer = commands.add_parser("import", help="Import a websec-test JSON report")
    importer.add_argument("case_id")
    importer.add_argument("report", type=Path)
    importer.add_argument("--author", required=True)
    footprint = commands.add_parser("footprint", help="Review the asset footprint")
    fp_actions = footprint.add_subparsers(dest="operation", required=True)
    fp_add = fp_actions.add_parser("add", help="Propose a footprint entry (add or change)")
    fp_add.add_argument("case_id")
    fp_add.add_argument("asset")
    fp_add.add_argument("--tech", default="", help="Technology, e.g. nginx")
    fp_add.add_argument("--version", default="", help="Version observed")
    fp_add.add_argument("--observed-at",
                        help="Known ISO 8601 observation time with timezone")
    fp_add.add_argument("--source", required=True,
                        help="Where the entry came from (hunter, report, note)")
    fp_add.add_argument("--evidence",
                        help="Artifact ID in this case grounding the entry")
    fp_list = fp_actions.add_parser("list", help="Show the footprint and its gaps")
    fp_list.add_argument("case_id")
    for operation, help_text in (("diff", "Preview a pending change and get a token"),
                                 ("accept", "Apply the previewed change"),
                                 ("reject", "Decline the previewed change")):
        sub = fp_actions.add_parser(operation, help=help_text)
        sub.add_argument("case_id")
        sub.add_argument("proposal_id")
        if operation in ("accept", "reject"):
            sub.add_argument("--token", required=True, help="Token from the diff you reviewed")
            sub.add_argument("--reason", required=True)
    plan = commands.add_parser("plan",
                               help="Evaluation plan: questions, evidence, exit criteria")
    plan_actions = plan.add_subparsers(dest="operation", required=True)
    plan_propose = plan_actions.add_parser("propose", help="Create or replace the plan")
    plan_propose.add_argument("case_id")
    plan_propose.add_argument("--questions", required=True,
                              help="Semicolon-separated questions to clarify")
    plan_propose.add_argument("--evidence-needed", required=True,
                              help="Semicolon-separated evidence still missing")
    plan_propose.add_argument("--exit-criteria", required=True,
                              help="Semicolon-separated criteria to end the review")
    plan_approve = plan_actions.add_parser("approve",
                                           help="Approve the plan against the latest "
                                                "approved footprint (every entry must "
                                                "have evidence, version and time)")
    plan_approve.add_argument("case_id")
    plan_approve.add_argument("--reason", required=True)
    plan_show = plan_actions.add_parser("show", help="Show the plan and live blockers")
    plan_show.add_argument("case_id")
    merge = commands.add_parser("merge", help="Merge suspected-duplicate findings, or restore one")
    mg_actions = merge.add_subparsers(dest="operation", required=True)
    mg_compare = mg_actions.add_parser("compare", help="Sources, matching and differing points, both evidences")
    mg_compare.add_argument("case_id")
    mg_compare.add_argument("item_a_id")
    mg_compare.add_argument("item_b_id")
    mg_propose = mg_actions.add_parser("propose", help="Queue a merge proposal (same asset required)")
    mg_propose.add_argument("case_id")
    mg_propose.add_argument("item_a_id")
    mg_propose.add_argument("item_b_id")
    mg_list = mg_actions.add_parser("list", help="Show proposals, groups and merged items")
    mg_list.add_argument("case_id")
    mg_show = mg_actions.add_parser("show", help="Show one merge group with its decision history")
    mg_show.add_argument("case_id")
    mg_show.add_argument("merge_group_id")
    mg_diff = mg_actions.add_parser("diff", help="Preview a pending merge and get a token")
    mg_diff.add_argument("case_id")
    mg_diff.add_argument("proposal_id")
    for operation, help_text in (("accept", "Apply the previewed merge"),
                                 ("reject", "Decline the previewed merge")):
        sub = mg_actions.add_parser(operation, help=help_text)
        sub.add_argument("case_id")
        sub.add_argument("proposal_id")
        sub.add_argument("--token", required=True, help="Token from the diff you reviewed")
        sub.add_argument("--reason", required=True)
    restore = mg_actions.add_parser("restore", help="Restore a merged pair (undo the group)")
    rs_actions = restore.add_subparsers(dest="sub_operation", required=True)
    rs_propose = rs_actions.add_parser("propose", help="Queue a restore proposal")
    rs_propose.add_argument("case_id")
    rs_propose.add_argument("merge_group_id")
    rs_diff = rs_actions.add_parser("diff", help="Preview a pending restore and get a token")
    rs_diff.add_argument("case_id")
    rs_diff.add_argument("proposal_id")
    for operation, help_text in (("accept", "Dissolve the group; both items re-open"),
                                 ("reject", "Keep the group merged")):
        sub = rs_actions.add_parser(operation, help=help_text)
        sub.add_argument("case_id")
        sub.add_argument("proposal_id")
        sub.add_argument("--token", required=True, help="Token from the diff you reviewed")
        sub.add_argument("--reason", required=True)
    report = commands.add_parser("report", help="Review the whole draft report")
    rp_actions = report.add_subparsers(dest="operation", required=True)
    rp_show = rp_actions.add_parser("show", help="Show every item and its blocking reasons")
    rp_show.add_argument("case_id")
    rp_diff = rp_actions.add_parser("diff", help="Preview the report state and get a one-shot token")
    rp_diff.add_argument("case_id")
    rp_approve = rp_actions.add_parser("approve", help="Approve the whole report (refused while any item blocks)")
    rp_approve.add_argument("case_id")
    rp_approve.add_argument("--token", required=True, help="Token from the diff you reviewed")
    rp_approve.add_argument("--reason", required=True)
    rp_decide = rp_actions.add_parser("decide", help="Record an item decision (confirmed / wrong)")
    rp_decide.add_argument("case_id")
    rp_decide.add_argument("finding_id")
    rp_decide.add_argument("--action", dest="decision_action",
                           choices=("confirmed", "wrong"), required=True)
    rp_decide.add_argument("--token", required=True, help="Token from the diff you reviewed")
    rp_decide.add_argument("--reason", required=True)
    rp_decide.add_argument("--evidence", default="",
                           help="Semicolon-separated artifact IDs grounding the decision (required for 'wrong')")
    hunter = commands.add_parser("hunter-sync", help="Reconcile a CVE Hunter source DB")
    hunter.add_argument("case_id")
    hunter.add_argument("hunter_db", type=Path)
    watcher_run = commands.add_parser("watcher-run",
                                      help="Tick a Hunter source into the case queue (service loop)")
    watcher_run.add_argument("case_id")
    watcher_run.add_argument("hunter_db", type=Path)
    watcher_run.add_argument("--interval", type=float, default=120.0,
                             help="Seconds between ticks (default 120)")
    watcher_run.add_argument("--once", action="store_true",
                             help="Run one tick and exit")
    watcher_status = commands.add_parser("watcher-status",
                                         help="Show watcher last success and lag warning")
    watcher_status.add_argument("case_id")
    watcher_install = commands.add_parser("watcher-install",
                                          help="Install the systemd user service for a case")
    watcher_install.add_argument("case_id")
    watcher_install.add_argument("hunter_db", type=Path)
    watcher_install.add_argument("--interval", type=float, default=120.0,
                                 help="Seconds between ticks (default 120)")
    watcher_uninstall = commands.add_parser("watcher-uninstall",
                                            help="Remove the systemd user service for a case")
    watcher_uninstall.add_argument("case_id")
    args = parser.parse_args(argv)
    if args.action == "new" and not args.target.strip():
        parser.error("target must contain a label")
    if args.action in ("watcher-run", "watcher-install") and not (
            args.interval > 0 and math.isfinite(args.interval)):
        parser.error("--interval must be a positive number of seconds")
    if args.action in ("watcher-install", "watcher-uninstall"):
        _watcher_service_command(args, parser)
        return

    root = Path(os.environ.get("WEBSEC_CASE_HOME") or Path.home() / ".websec-test")
    path = root / "cases.db"
    try:
        if args.action == "new":
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            _check_private_path(root, directory=True)
        except FileNotFoundError:
            if args.action == "list":
                print("[]")
                return
            parser.error("case not found")
        try:
            _check_private_path(path, directory=False)
        except FileNotFoundError:
            if args.action != "new":
                if args.action == "list":
                    print("[]")
                    return
                parser.error("case not found")
        if args.action == "new":
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path, flags, 0o600)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise PermissionError(f"unsafe case storage path: {path}")
            finally:
                os.close(fd)
            _check_private_path(path, directory=False)

        adding_evidence = args.action == "evidence" and args.operation == "add"
        importing_report = args.action == "import"
        mode = "rw" if args.action in ("new", "review", "import", "hunter-sync",
                                       "watcher-run", "footprint", "plan", "merge",
                                       "report") \
               or adding_evidence else "ro"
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
                elif version not in (1, 2, 3, 4, 5, 6, 7, 8, 9):
                    parser.error(f"unsupported case database schema {version}")

                if adding_evidence or args.action in ("review", "import", "hunter-sync",
                                                      "watcher-run", "footprint", "plan",
                                                      "merge", "report"):
                    if not db.execute("SELECT 1 FROM casefile WHERE id=?", (args.case_id,)).fetchone():
                        parser.error("case not found")
                    # Loop mode deliberately skips this pre-validation: a bad
                    # source must become a recorded tick failure (visible in
                    # watcher-status), not a process death before the loop
                    # starts (a systemd restart storm with no recorded state).
                    # Per-tick validation inside sync_hunter owns that decision.
                    if args.action == "hunter-sync" or (
                            args.action == "watcher-run" and args.once):
                        # Validate the source BEFORE migrating so a bad source
                        # cannot leave the live DB upgraded past its version.
                        from websec_test import hunter_import
                        hunter_import.validate_source(args.hunter_db)
                    from websec_test.store import (upgrade_evidence_schema,
                                                   upgrade_footprint_schema,
                                                   upgrade_hunter_schema,
                                                   upgrade_import_schema,
                                                   upgrade_merge_schema,
                                                   upgrade_report_schema,
                                                   upgrade_review_schema,
                                                   upgrade_watcher_schema)
                    if version == 1:
                        upgrade_evidence_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 2:
                        upgrade_review_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 3 and args.action in ("import", "hunter-sync",
                                                        "watcher-run", "footprint",
                                                        "plan", "merge", "report"):
                        upgrade_import_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 4 and args.action in ("hunter-sync", "watcher-run",
                                                        "footprint", "plan", "merge",
                                                        "report"):
                        upgrade_hunter_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 5 and args.action in ("watcher-run", "footprint",
                                                        "plan", "merge", "report"):
                        upgrade_watcher_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 6 and args.action in ("footprint", "plan", "merge",
                                                        "report"):
                        upgrade_footprint_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 7 and args.action in ("merge", "report"):
                        upgrade_merge_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]
                    if version == 8 and args.action == "report":
                        upgrade_report_schema(db, path)
                        db.commit()
                        db.execute("BEGIN IMMEDIATE")
                        version = db.execute("PRAGMA user_version").fetchone()[0]

                if args.action == "import":
                    result = websec_import.import_report(db, args.case_id, args.report,
                                                         args.author)
                elif args.action == "hunter-sync":
                    from websec_test import hunter_import
                    result = hunter_import.sync_hunter(db, args.case_id, args.hunter_db)
                elif args.action == "watcher-run":
                    from websec_test import watcher
                    if args.once:
                        result = watcher.sync_with_retry(db, args.case_id, args.hunter_db)
                    else:
                        stop = watcher.install_stop_signal()
                        result = watcher.run_loop(db, args.case_id, args.hunter_db,
                                                  interval=args.interval, stop=stop,
                                                  sleep=stop.wait)
                elif args.action == "watcher-status":
                    from websec_test import watcher
                    if not db.execute("SELECT 1 FROM casefile WHERE id=?",
                                      (args.case_id,)).fetchone():
                        parser.error("case not found")
                    result = watcher.read_status(db, args.case_id)
                elif args.action == "footprint":
                    from websec_test import footprint
                    if args.operation == "add":
                        result = footprint.propose(db, args.case_id, asset=args.asset,
                                                   source=args.source, tech=args.tech,
                                                   version=args.version,
                                                   observed_at=args.observed_at,
                                                   evidence_artifact_id=args.evidence)
                    elif args.operation == "list":
                        result = footprint.list_entries(db, args.case_id)
                    elif args.operation == "diff":
                        result = footprint.diff(db, args.case_id, args.proposal_id)
                    else:
                        result = footprint.decide(db, args.case_id, args.proposal_id,
                                                  args.token, args.operation == "accept",
                                                  args.reason)
                elif args.action == "plan":
                    from websec_test import footprint
                    if args.operation == "propose":
                        result = footprint.plan_propose(
                            db, args.case_id,
                            questions=args.questions.split(";"),
                            evidence_needed=args.evidence_needed.split(";"),
                            exit_criteria=args.exit_criteria.split(";"))
                    elif args.operation == "approve":
                        result = footprint.plan_approve(db, args.case_id, args.reason)
                    else:
                        result = footprint.plan_show(db, args.case_id)
                elif args.action == "merge":
                    from websec_test import merge
                    if args.operation == "compare":
                        result = merge.compare(db, args.case_id,
                                               args.item_a_id, args.item_b_id)
                    elif args.operation == "propose":
                        result = merge.propose(db, args.case_id,
                                               args.item_a_id, args.item_b_id)
                    elif args.operation == "list":
                        result = merge.list_state(db, args.case_id)
                    elif args.operation == "show":
                        result = merge.show_group(db, args.case_id, args.merge_group_id)
                    elif args.operation == "diff":
                        result = merge.diff(db, args.case_id, args.proposal_id)
                    elif args.operation == "accept":
                        result = merge.accept(db, args.case_id, args.proposal_id,
                                              args.token, args.reason)
                    elif args.operation == "reject":
                        result = merge.reject(db, args.case_id, args.proposal_id,
                                              args.token, args.reason)
                    elif args.operation == "restore" and args.sub_operation == "propose":
                        result = merge.propose_restore(db, args.case_id,
                                                       args.merge_group_id)
                    elif args.operation == "restore" and args.sub_operation == "diff":
                        result = merge.restore_diff(db, args.case_id, args.proposal_id)
                    elif args.operation == "restore" and args.sub_operation == "accept":
                        result = merge.accept_restore(db, args.case_id, args.proposal_id,
                                                      args.token, args.reason)
                    else:
                        result = merge.reject_restore(db, args.case_id, args.proposal_id,
                                                      args.token, args.reason)
                elif args.action == "report":
                    from websec_test import report_review
                    if args.operation == "show":
                        result = report_review.show(db, args.case_id)
                    elif args.operation == "diff":
                        result = report_review.diff(db, args.case_id)
                    elif args.operation == "approve":
                        result = report_review.approve(db, args.case_id, args.token,
                                                       args.reason)
                    else:
                        result = report_review.decide(db, args.case_id, args.finding_id,
                                                      args.decision_action, args.token, args.reason,
                                                      [piece for piece in args.evidence.split(";") if piece.strip()])
                elif args.action == "review":
                    from websec_test import review
                    if args.operation == "list":
                        result = review.list_proposals(db, args.case_id)
                    elif args.operation == "diff":
                        result = review.preview(db, args.case_id, args.proposal_id)
                    elif args.operation == "history":
                        result = [dict(row) for row in db.execute(
                            "SELECT * FROM revision WHERE case_id=? ORDER BY created_at, id",
                            (args.case_id,))]
                    else:
                        result = review.decide(db, args.case_id, args.proposal_id, args.token,
                                               args.operation == "accept", args.reason)
                elif args.action == "evidence":
                    result = _evidence_command(db, path, version, args, parser)
                elif args.action == "list":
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
    except (OSError, ValueError, LookupError, sqlite3.Error) as error:
        parser.exit(1, f"case database: {error}\n")
    except HunterSourceError as error:
        parser.exit(1, f"hunter source: {error}\n")
