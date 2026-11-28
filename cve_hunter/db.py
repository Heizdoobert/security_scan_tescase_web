"""SQLite state (contracts S1+S2+S3+S4+S5+S6+S7+S9): schema init, audit log, CVE cache.

Tables: sites, audit_log, cves (normalized CVE cache, S2), cve_aliases (S2),
sync_runs (S2), recon_runs (S3), fingerprints (S3),
findings (S4-pinned final schema, migrated from the S1-era table),
agent_runs (S5: append-only audit log — one row per hunt attempt),
poc_runs (S6: append-only evidence log — one row per captured probe attempt),
verify_runs (S7: append-only verification log — one row per verification attempt),
run_snapshots (S9: per-site run history — one row per current kept finding
per snapshot batch; the report command is the only writer).
Every CLI action writes an audit_log row (spec F15).
"""
from __future__ import annotations

import sqlite3

from . import paths
from .sites import utc_now_iso

#: findings — S4-pinned final schema (contracts/s4.md): one row per
#: (site, cve_id, matched_tech); after every match run each row is kept or
#: dropped (no row may remain 'candidate').
FINDINGS_DDL = """
CREATE TABLE IF NOT EXISTS findings (
    site            TEXT NOT NULL,
    cve_id          TEXT NOT NULL,
    matched_tech    TEXT NOT NULL,
    matched_version TEXT NOT NULL DEFAULT '',
    ecosystem       TEXT NOT NULL DEFAULT '',
    affected_pkg    TEXT NOT NULL DEFAULT '',
    range_min       TEXT NOT NULL DEFAULT '',
    range_max       TEXT NOT NULL DEFAULT '',
    severity        TEXT NOT NULL DEFAULT '',
    cvss_score      REAL,
    kev             INTEGER NOT NULL DEFAULT 0,
    confidence      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'kept' CHECK (status IN ('kept', 'dropped')),
    reason          TEXT NOT NULL DEFAULT '',
    "references"    TEXT NOT NULL DEFAULT '',
    detected_at     TEXT NOT NULL,
    UNIQUE(site, cve_id, matched_tech)
);
"""

FINDINGS_INDEX_DDL = (
    "CREATE INDEX IF NOT EXISTS idx_findings_site ON findings (site);"
)

_SCHEMA_HEAD = """
CREATE TABLE IF NOT EXISTS sites (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    url        TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL UNIQUE,
    permission TEXT NOT NULL CHECK (permission IN ('safe', 'full')),
    notes      TEXT NOT NULL DEFAULT '',
    added_at   TEXT NOT NULL
);
"""

_SCHEMA_TAIL = """
CREATE TABLE IF NOT EXISTS audit_log (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    ts     TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log (ts, id);

CREATE TABLE IF NOT EXISTS cves (
    id           TEXT NOT NULL,
    ecosystem    TEXT NOT NULL DEFAULT '',
    affected_pkg TEXT NOT NULL DEFAULT '',
    range_min    TEXT NOT NULL DEFAULT '',
    range_max    TEXT NOT NULL DEFAULT '',
    summary      TEXT NOT NULL DEFAULT '',
    severity     TEXT NOT NULL DEFAULT '',
    cvss_score   REAL,
    published    TEXT NOT NULL DEFAULT '',
    kev          INTEGER NOT NULL DEFAULT 0,
    "references" TEXT NOT NULL DEFAULT '',
    sources      TEXT NOT NULL DEFAULT '',
    UNIQUE(id, ecosystem, affected_pkg, range_min, range_max)
);

CREATE TABLE IF NOT EXISTS cve_aliases (
    source    TEXT NOT NULL,
    source_id TEXT NOT NULL,
    cve_id    TEXT NOT NULL DEFAULT '',
    UNIQUE(source, source_id)
);

CREATE TABLE IF NOT EXISTS sync_runs (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    source   TEXT NOT NULL,
    started  TEXT NOT NULL,
    finished TEXT NOT NULL,
    status   TEXT NOT NULL CHECK (status IN ('OK', 'FAILED')),
    rows     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_cves_id ON cves (id);
CREATE INDEX IF NOT EXISTS idx_sync_runs_source ON sync_runs (source, id);

CREATE TABLE IF NOT EXISTS recon_runs (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    site     TEXT NOT NULL,
    started  TEXT NOT NULL,
    finished TEXT NOT NULL,
    status   TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    note     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS fingerprints (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    site     TEXT NOT NULL,
    started  TEXT NOT NULL,
    tech     TEXT NOT NULL,
    version  TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    UNIQUE(site, tech)
);

CREATE INDEX IF NOT EXISTS idx_recon_runs_site ON recon_runs (site, id);
CREATE INDEX IF NOT EXISTS idx_fingerprints_site ON fingerprints (site);

-- agent_runs (S5): append-only audit log — exactly ONE INSERT per hunt
-- attempt (success AND error alike); no UNIQUE constraint, no upsert (pinned).
CREATE TABLE IF NOT EXISTS agent_runs (
    site        TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    ended_at    TEXT NOT NULL,
    verdict     TEXT NOT NULL,
    confidence  REAL NOT NULL,
    rationale   TEXT NOT NULL,
    next_probe  TEXT NOT NULL,
    model       TEXT NOT NULL,
    prompt_hash TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_runs_site ON agent_runs (site);

-- poc_runs (S6): append-only evidence log — exactly ONE INSERT per captured
-- probe attempt (success AND failure alike); no UNIQUE constraint, no upsert
-- (pinned by contracts/s6.md). ``status`` NULL + ``error`` non-empty marks a
-- transport failure; failed captures store response_headers='[]',
-- body_bytes=0 and body_sha256=sha256('').
CREATE TABLE IF NOT EXISTS poc_runs (
    site             TEXT NOT NULL,
    cve_id           TEXT NOT NULL,
    probe_class      TEXT NOT NULL,
    method           TEXT NOT NULL,
    path             TEXT NOT NULL,
    status           INTEGER,
    response_headers TEXT NOT NULL,
    body_bytes       INTEGER NOT NULL,
    body_sha256      TEXT NOT NULL,
    request_at       TEXT NOT NULL,
    error            TEXT
);

CREATE INDEX IF NOT EXISTS idx_poc_runs_site ON poc_runs (site);

-- verify_runs (S7): append-only verification log — exactly ONE INSERT per
-- verification attempt (success AND failure alike); no UNIQUE constraint,
-- no upsert (pinned by contracts/s7.md). ``status`` NULL + ``error``
-- non-empty marks a transport failure (verdict 'inconclusive' per the
-- pinned detection rules); ``verdict`` restricted to the pinned set.
CREATE TABLE IF NOT EXISTS verify_runs (
    site        TEXT NOT NULL,
    cve_id      TEXT NOT NULL,
    procedure   TEXT NOT NULL,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    status      INTEGER,
    verdict     TEXT NOT NULL
        CHECK (verdict IN ('verified', 'not_reproducible', 'inconclusive')),
    body_bytes  INTEGER NOT NULL,
    body_sha256 TEXT NOT NULL,
    request_at  TEXT NOT NULL,
    error       TEXT
);

CREATE INDEX IF NOT EXISTS idx_verify_runs_site ON verify_runs (site);

-- run_snapshots (S9): per-site run history — one row per CURRENT kept finding
-- per snapshot batch; append-only (pinned by contracts/s9.md).
-- snapshot_id per site = (site's MAX(snapshot_id) or 0) + 1 at batch insert
-- time; the `report` command is the only writer; `diff` is read-only.
CREATE TABLE IF NOT EXISTS run_snapshots (
    site        TEXT NOT NULL,
    cve_id      TEXT NOT NULL,
    status      TEXT NOT NULL,
    severity    TEXT NOT NULL,
    snapshot_id INTEGER NOT NULL,
    taken_at    TEXT NOT NULL,
    UNIQUE(site, cve_id, snapshot_id)
);

CREATE INDEX IF NOT EXISTS idx_run_snapshots_site ON run_snapshots (site, snapshot_id);

-- assess_runs (S12): the "cover more" assessment findings — security-config
-- checks + detection-only injection probes. The site's CURRENT assessment is
-- authoritative: a new `assess` run replaces the previous one for that site
-- (delete-then-insert), so the professional report always reflects the latest
-- state. Severity is the pinned display set; status marks found vs
-- not_applicable (a check that did not apply, e.g. TLS on a plain-HTTP site).
CREATE TABLE IF NOT EXISTS assess_runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    site         TEXT NOT NULL,
    category     TEXT NOT NULL,
    check_id     TEXT NOT NULL,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    cvss_score   REAL,
    cvss_vector  TEXT NOT NULL DEFAULT '',
    cwe          TEXT NOT NULL DEFAULT '',
    owasp        TEXT NOT NULL DEFAULT '',
    description  TEXT NOT NULL DEFAULT '',
    impact       TEXT NOT NULL DEFAULT '',
    evidence     TEXT NOT NULL DEFAULT '',
    remediation  TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'found',
    created_at   TEXT NOT NULL,
    UNIQUE(site, check_id)
);

CREATE INDEX IF NOT EXISTS idx_assess_runs_site ON assess_runs (site, id);
"""

#: Final schema: sites, findings (S4-pinned), audit_log, then the S2/S3 tables.
SCHEMA = _SCHEMA_HEAD + FINDINGS_DDL + FINDINGS_INDEX_DDL + _SCHEMA_TAIL


def connect() -> sqlite3.Connection:
    """Open (and initialize if needed) data/hunter.db; never fails silently.

    The S4 findings migration runs BEFORE the schema script: an S1-era
    ``findings`` table must be dropped before ``SCHEMA``'s ``CREATE INDEX ...
    ON findings (site)`` is evaluated (the old table has no ``site`` column),
    and ``CREATE TABLE IF NOT EXISTS`` then recreates the pinned table.
    """
    db = paths.db_path()
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db))
    _migrate_findings(conn)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def _migrate_findings(conn: sqlite3.Connection) -> None:
    """S4 migration (pinned by contracts/s4.md).

    If the ``findings`` table exists WITHOUT column ``matched_tech`` it is an
    S1-era schema-only table: S1 shipped the table but never stored findings,
    so it held no user data — DROP it; the ``SCHEMA`` script then recreates
    the table (and its index) with the pinned S4 schema.
    """
    info = conn.execute("PRAGMA table_info(findings)").fetchall()
    if not info:  # fresh DB: SCHEMA will create the pinned table
        return
    if any(col[1] == "matched_tech" for col in info):
        return  # already the S4 schema
    conn.execute("DROP TABLE findings")  # its indexes are dropped with it


def log_action(action: str, target: str = "", result: str = "", detail: str = "") -> None:
    """Append one audit_log row (every CLI action does this)."""
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO audit_log (ts, action, target, result, detail) "
            "VALUES (?, ?, ?, ?, ?)",
            (utc_now_iso(), action, target, result, detail),
        )
        conn.commit()
    finally:
        conn.close()


def tail_audit(limit: int) -> list[tuple[str, str, str, str, str]]:
    """Newest audit rows first, capped at ``limit``."""
    conn = connect()
    try:
        return conn.execute(
            "SELECT ts, action, target, result, detail "
            "FROM audit_log ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    finally:
        conn.close()


# ------------------------------------------------------------------- S2: CVE cache
#
# Dedupe contract: UNIQUE(id, ecosystem, affected_pkg, range_min, range_max)
# with INSERT ... ON CONFLICT upsert. All text columns are coalesced to ''
# (never NULL) so package-less NVD rows dedupe too. ``sources`` accumulates
# every source that supplied the row (comma-joined, order of first sight).

def upsert_cve(conn: sqlite3.Connection, row, source_name: str) -> None:
    """Insert one normalized row or merge it into the existing one."""
    conn.execute(
        """
        INSERT INTO cves (
            id, ecosystem, affected_pkg, range_min, range_max,
            summary, severity, cvss_score, published, kev, "references", sources
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
        ON CONFLICT(id, ecosystem, affected_pkg, range_min, range_max) DO UPDATE SET
            summary    = COALESCE(NULLIF(excluded.summary, ''), cves.summary),
            severity   = COALESCE(NULLIF(excluded.severity, ''), cves.severity),
            cvss_score = COALESCE(excluded.cvss_score, cves.cvss_score),
            published  = COALESCE(NULLIF(excluded.published, ''), cves.published),
            "references" = COALESCE(NULLIF(excluded."references", ''), cves."references"),
            sources    = CASE
                WHEN instr(',' || cves.sources || ',', ',' || excluded.sources || ',') = 0
                    THEN cves.sources || ',' || excluded.sources
                ELSE cves.sources
            END
        """,
        (
            row.id,
            row.ecosystem,
            row.affected_pkg,
            row.range_min,
            row.range_max,
            row.summary,
            row.severity,
            row.cvss_score,
            row.published,
            row.references,
            source_name,
        ),
    )


def upsert_aliases(conn: sqlite3.Connection, aliases: list[tuple[str, str, str]]) -> None:
    """Insert (or refresh) cve_aliases rows: source-native id -> canonical CVE id."""
    conn.executemany(
        """
        INSERT INTO cve_aliases (source, source_id, cve_id) VALUES (?, ?, ?)
        ON CONFLICT(source, source_id) DO UPDATE SET cve_id = excluded.cve_id
        """,
        aliases,
    )


#: SQLite limits bound parameters per statement; 500 ids per IN (...) chunk.
_KEV_CHUNK = 500


def kev_merge(conn: sqlite3.Connection, kev_ids: list[str]) -> int:
    """MERGE-ONLY KEV update: flag matched rows, insert nothing.

    Returns the number of matched (updated) rows — may legitimately be 0.
    """
    ids = [i for i in kev_ids if i]
    if not ids:
        return 0
    matched = 0
    for i in range(0, len(ids), _KEV_CHUNK):
        chunk = ids[i : i + _KEV_CHUNK]
        placeholders = ",".join("?" for _ in chunk)
        cur = conn.execute(
            f"""
            UPDATE cves
            SET kev = 1,
                sources = CASE
                    WHEN instr(',' || sources || ',', ',cisa_kev,') = 0
                        THEN sources || ',cisa_kev'
                    ELSE sources
                END
            WHERE id IN ({placeholders})
            """,
            chunk,
        )
        matched += max(cur.rowcount, 0)
    return matched


def record_run(
    conn: sqlite3.Connection,
    source: str,
    started: str,
    finished: str,
    status: str,
    rows: int,
) -> None:
    """One sync_runs row per attempted source (pinned)."""
    conn.execute(
        "INSERT INTO sync_runs (source, started, finished, status, rows) "
        "VALUES (?, ?, ?, ?, ?)",
        (source, started, finished, status, rows),
    )


# ------------------------------------------------------------------- S3: recon
#
# recon_runs: one row per `recon` run (status in completed|aborted_5xx|error).
# fingerprints: UNIQUE(site, tech) with upsert — the latest run wins for a tech.

def record_recon_run(
    conn: sqlite3.Connection,
    site: str,
    started: str,
    finished: str,
    status: str,
    requests: int,
    note: str = "",
) -> None:
    """One recon_runs row for the run (pinned columns)."""
    conn.execute(
        "INSERT INTO recon_runs (site, started, finished, status, requests, note) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (site, started, finished, status, requests, note),
    )


def upsert_fingerprint(
    conn: sqlite3.Connection,
    site: str,
    started: str,
    tech: str,
    version: str,
    evidence: str,
) -> None:
    """Insert-or-update one fingerprint; latest run wins (UNIQUE(site, tech))."""
    conn.execute(
        """
        INSERT INTO fingerprints (site, started, tech, version, evidence)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(site, tech) DO UPDATE SET
            started  = excluded.started,
            version  = excluded.version,
            evidence = excluded.evidence
        """,
        (site, started, tech, version, evidence),
    )


# ------------------------------------------------------------------- S4: findings
#
# findings: the S4-pinned final schema (FINDINGS_DDL above); one row per
# (site, cve_id, matched_tech) — upserted by `cve-hunter match`, which always
# writes status kept|dropped (never 'candidate').

def record_agent_run(
    conn: sqlite3.Connection,
    site: str,
    started_at: str,
    ended_at: str,
    verdict: str,
    confidence: float,
    rationale: str,
    next_probe: str,
    model: str,
    prompt_hash: str,
) -> None:
    """One ``agent_runs`` INSERT (S5: append-only, exactly one per hunt
    attempt — success AND error alike; the caller commits)."""
    conn.execute(
        "INSERT INTO agent_runs ("
        "site, started_at, ended_at, verdict, confidence, rationale, "
        "next_probe, model, prompt_hash"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (site, started_at, ended_at, verdict, float(confidence), rationale,
         next_probe, model, prompt_hash),
    )


def record_poc_attempt(
    conn: sqlite3.Connection,
    site: str,
    cve_id: str,
    probe_class: str,
    method: str,
    path: str,
    status: int | None,
    response_headers: str,
    body_bytes: int,
    body_sha256: str,
    request_at: str,
    error: str | None = None,
) -> None:
    """One ``poc_runs`` INSERT (S6: append-only, exactly one per captured
    probe attempt — success AND failure alike; the caller commits).

    Failed capture: ``status`` None + ``error`` one-line reason,
    ``response_headers`` = ``"[]"``, ``body_bytes`` = 0,
    ``body_sha256`` = sha256 of the empty string.
    """
    conn.execute(
        "INSERT INTO poc_runs (site, cve_id, probe_class, method, path, status, "
        "response_headers, body_bytes, body_sha256, request_at, error) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (site, cve_id, probe_class, method, path, status, response_headers,
         body_bytes, body_sha256, request_at, error),
    )


def record_verify_attempt(
    conn: sqlite3.Connection,
    site: str,
    cve_id: str,
    procedure: str,
    method: str,
    path: str,
    status: int | None,
    verdict: str,
    body_bytes: int,
    body_sha256: str,
    request_at: str,
    error: str | None = None,
) -> None:
    """One ``verify_runs`` INSERT (S7: append-only, exactly one per
    verification attempt — success AND failure alike; the caller commits).

    Transport failure: ``status`` None + non-empty ``error``,
    ``body_bytes`` = 0, ``body_sha256`` = sha256 of the empty string,
    ``verdict`` = 'inconclusive' (pinned detection rules).
    """
    conn.execute(
        "INSERT INTO verify_runs (site, cve_id, procedure, method, path, "
        "status, verdict, body_bytes, body_sha256, request_at, error) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (site, cve_id, procedure, method, path, status, verdict,
         body_bytes, body_sha256, request_at, error),
    )


def upsert_finding(
    conn: sqlite3.Connection,
    site: str,
    f: dict,
    detected_at: str,
) -> None:
    """Insert-or-update one findings row on (site, cve_id, matched_tech)."""
    conn.execute(
        """
        INSERT INTO findings (
            site, cve_id, matched_tech, matched_version,
            ecosystem, affected_pkg, range_min, range_max,
            severity, cvss_score, kev, confidence, status, reason,
            "references", detected_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(site, cve_id, matched_tech) DO UPDATE SET
            matched_version = excluded.matched_version,
            ecosystem       = excluded.ecosystem,
            affected_pkg    = excluded.affected_pkg,
            range_min       = excluded.range_min,
            range_max       = excluded.range_max,
            severity        = excluded.severity,
            cvss_score      = excluded.cvss_score,
            kev             = excluded.kev,
            confidence      = excluded.confidence,
            status          = excluded.status,
            reason          = excluded.reason,
            "references"    = excluded."references",
            detected_at     = excluded.detected_at
        """,
        (
            site,
            f["cve_id"],
            f["matched_tech"],
            f["matched_version"],
            f["ecosystem"],
            f["affected_pkg"],
            f["range_min"],
            f["range_max"],
            f["severity"],
            f["cvss_score"],
            f["kev"],
            f["confidence"],
            f["status"],
            f["reason"],
            f["references"],
            detected_at,
        ),
    )


# ------------------------------------------------------------------- S9: history
#
# run_snapshots: per-site run history — one row per CURRENT kept finding per
# snapshot batch; append-only (pinned by contracts/s9.md). The `report`
# command is the only writer (one batch per invocation, AFTER the report
# write); `diff` is read-only w.r.t. this table.

def latest_snapshot(conn: sqlite3.Connection, site: str) -> dict[str, str] | None:
    """The site's latest EXISTING batch: ``{cve_id: severity}``, or ``None``
    when the site has no snapshot batch yet (pinned "previous").

    The batch is read at ``MAX(snapshot_id)`` — same-second re-runs are
    distinguished by the batch id, not by ``taken_at``.
    """
    row = conn.execute(
        "SELECT MAX(snapshot_id) FROM run_snapshots WHERE site = ?",
        (site,),
    ).fetchone()
    if row is None or row[0] is None:
        return None
    rows = conn.execute(
        "SELECT cve_id, severity FROM run_snapshots "
        "WHERE site = ? AND snapshot_id = ?",
        (site, row[0]),
    ).fetchall()
    return {cve_id: severity for cve_id, severity in rows}


def take_snapshot(
    conn: sqlite3.Connection,
    site: str,
    findings: list[tuple[str, str]],
    taken_at: str,
) -> int:
    """Insert one snapshot batch: one row per CURRENT kept finding
    (``(cve_id, severity)`` pairs, severity stored verbatim), ``status='kept'``,
    ``taken_at`` ISO-8601 UTC.

    Batch id = (site's ``MAX(snapshot_id)`` or 0) + 1 at insert time
    (deterministic, unique per batch even for same-second runs). Inserted via
    ``ON CONFLICT(site, cve_id, snapshot_id) DO NOTHING`` — a conflicting
    re-run is a silent no-op, never a traceback (pinned). Returns the batch id.
    """
    row = conn.execute(
        "SELECT MAX(snapshot_id) FROM run_snapshots WHERE site = ?",
        (site,),
    ).fetchone()
    batch_id = (row[0] or 0) + 1
    conn.executemany(
        "INSERT INTO run_snapshots (site, cve_id, status, severity, snapshot_id, taken_at) "
        "VALUES (?, ?, 'kept', ?, ?, ?) "
        "ON CONFLICT(site, cve_id, snapshot_id) DO NOTHING",
        [(site, cve_id, severity, batch_id, taken_at) for cve_id, severity in findings],
    )
    conn.commit()
    return batch_id


def diff_kept(current, previous) -> tuple[list[str], list[str], list[str]]:
    """Pinned S9 diff over KEPT cve ids (no 4th category):

    ``new`` = in current, not in previous; ``fixed`` = in previous, not in
    current (a kept finding dropped/absent this run counts as fixed);
    ``unchanged`` = in both. Each list sorted case-insensitively by cve id.
    """
    cur, prev = set(current), set(previous)
    sort = lambda ids: sorted(ids, key=lambda s: s.lower())  # noqa: E731 (pinned seam)
    return sort(cur - prev), sort(prev - cur), sort(cur & prev)


# ----------------------------------------------------------------- S12: assess
#
# assess_runs: the site's CURRENT "cover more" findings (security-config +
# detection-only injection). The latest run is authoritative — a new run
# replaces the site's previous rows (delete-then-insert inside one transaction).

_ASSESS_COLUMNS = (
    "category", "check_id", "title", "severity", "cvss_score", "cvss_vector",
    "cwe", "owasp", "description", "impact", "evidence", "remediation",
    "references", "status",
)


def replace_assess(conn: sqlite3.Connection, site: str, findings: list[dict], created_at: str) -> int:
    """Replace the site's current assessment with ``findings``.

    Each ``finding`` dict carries the 14 non-id columns (see
    ``_ASSESS_COLUMNS``); missing keys default to ''/None. Runs in one
    transaction: DELETE the site's rows, then INSERT the new set. Returns the
    number of rows now stored for the site. Never raises on a partial finding
    (missing key -> default), so a check that could not produce a value still
    records a clean row.
    """
    conn.execute("DELETE FROM assess_runs WHERE site = ?", (site,))
    # defensive dedupe by check_id (first occurrence wins) — enforces the
    # UNIQUE(site, check_id) constraint regardless of the finding source.
    dedup: dict[str, dict] = {}
    for f in findings:
        cid = str(f.get("check_id") or "")
        if cid and cid in dedup:
            continue
        dedup[cid] = f
    ordered = [f for f in findings if not str(f.get("check_id") or "")]
    ordered += [dedup[k] for k in dedup]
    rows = []
    for f in ordered:
        vals = []
        for col in _ASSESS_COLUMNS:
            v = f.get(col)
            if v is None:
                vals.append(None if col == "cvss_score" else "")
            else:
                vals.append(v)
        rows.append((site, *vals, created_at))
    cols = ", ".join(f'"{c}"' for c in ("site", *_ASSESS_COLUMNS, "created_at"))
    placeholders = ", ".join("?" for _ in ("site", *_ASSESS_COLUMNS, "created_at"))
    conn.executemany(
        f"INSERT INTO assess_runs ({cols}) VALUES ({placeholders})", rows,
    )
    conn.commit()
    return len(rows)


def latest_assess(conn: sqlite3.Connection, site: str) -> list[dict]:
    """The site's CURRENT assessment findings, ordered by severity (Critical
    first) then check_id. Each row is a dict with the 14 non-id columns plus
    ``created_at``. Empty list when the site has no assessment yet."""
    sev_rank = {
        "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4,
    }
    rows = conn.execute(
        'SELECT category, check_id, title, severity, cvss_score, cvss_vector, '
        'cwe, owasp, description, impact, evidence, remediation, "references", '
        'status, created_at FROM assess_runs WHERE site = ?',
        (site,),
    ).fetchall()
    out = [dict(zip(_ASSESS_COLUMNS + ("created_at",), r)) for r in rows]
    out.sort(key=lambda f: (
        sev_rank.get(str(f.get("severity", "")).lower(), 9),
        str(f.get("cvss_score") or 0.0),
        str(f.get("check_id", "")),
    ))
    return out
