# A23 Plan: Data-Extract SQLi (deeper exploit, push bounty 9.1 → 9.5+)

## Goal
Demonstrate a DEEPER EXPLOIT (data extraction, not just a syntax error) to push
the bounty score higher. The A22 re-score's residual was "payout-realities"
(loopback-only SSRF, same-class consolidation). A23 fixes the biggest one:
**SQLi data extraction** (the scanner escalates from detection to exploitation).

## Current state (A22)
- The scanner's SQLi probe is DETECTION-ONLY: sends a single quote → the target
  returns a 500 with a SQL error signature (the finding stands on the error).
- The finding is HIGH (8.2) — "SQL injection detected" (no data extracted).
- The A22 re-score noted: "SQLi = live `SQL syntax` error + the echoed query"
  (detection, not exploitation).

## A23: Data-Extract SQLi (escalate from detection to exploitation)

### D1 — Scanner extension (injection.py)
- The existing SQLi probe DETECTS the SQLi (single quote → syntax error).
- A23 ADDS an escalation probe: sends a `UNION SELECT` payload to extract data.
- The escalation probe:
  - Detects the SQLi first (single quote → syntax error).
  - Then escalates: `1' UNION SELECT ... --` (extract the users table).
  - If the target returns the extracted data, the finding is CRITICAL (9.8).
  - If the target only returns a syntax error, the finding stays HIGH (8.2).
- The finding shows the data-extracted payload (the users table).
- This is ADDITIVE (the existing detection probe stays; the escalation is new).

### D2 — New target (vuln_target2.py)
- A NEW test target (separate from vuln_target.py) with:
  - A SQLi sink that allows `UNION SELECT` (data extraction) — a search form
    that concatenates the input into a `SELECT ... WHERE ...` query.
  - A `users` table (with fake credentials: admin/admin123, alice/alice123,
    bob/bob123) that the SQLi can extract via `UNION SELECT`.
  - The target is a NEW server (port 8095, separate from 8091/8092/8093).
- The target is VULNERABLE to data extraction (the SQLi sink allows UNION SELECT).

### D3 — Report enhancement (bounty.py)
- The finding shows the data-extracted payload (the users table).
- The impact is "data extraction" (CRITICAL 9.8), not just "syntax error" (HIGH 8.2).
- The finding's §3 shows the extracted data (the users table) as evidence.
- This is a higher-impact finding (data extraction, CRITICAL).

## Scope fence
- `cve_hunter/injection.py` — the SQLi escalation probe (D1).
- `cve_hunter/bounty.py` — the report enhancement (D3).
- `vuln_target2.py` — the new target (D2).
- `tests/test_s23.py` — the new tests.
- NO other files (A13–A22 pins stay, the new probe is ADDITIVE).

## Frozen-safe
- The existing SQLi detection probe STAYS (the escalation is ADDITIVE).
- The A13–A22 pins STAY (the new probe doesn't touch them).
- The budgets (MAX_PROBES) are UNTOUCHED (the escalation is within the existing budget).

## Bar
- 9.0 on all four axes (cve-hunter bounty-task bar).
- Bounty score: 9.5+ (up from 9.1).
