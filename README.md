# CVE Hunter

A stdlib-only Python web vulnerability scanner and bounty report generator. Scans targets across 14 modules (SQLi, XSS, SSRF, LFI, IDOR, oredir, JSON API, auth), escalates detection to bounded exploitation (UNION SELECT data extraction), and generates client-grade, bug-bounty-quality assessment reports with CVSS 3.1 scores, verbatim evidence, and actionable remediation.

## Overview

CVE Hunter enables automated security assessments that:

- **Detect across 14 modules**: SQLi, XSS, SSRF, LFI, IDOR, oredir, JSON API, auth, config — no false Criticals (precision over recall)
- **Escalate to bounded exploitation**: confirmed-only UNION SELECT data extraction with echo-proof canaries (detection → canary → extract chain, no writes, no stacked queries)
- **Generate bounty-quality reports**: CVSS 3.1 vector-derived scores, verbatim evidence (§3.5), business impact, remediation with code, dedup justification, honest scope disclosure
- **Safe/full permission gate**: `safe` sites never get exploit probes — fail-closed, zero destructive payloads on safe targets
- **Zero runtime dependencies**: Python 3.11+ stdlib only — no pip install, no external services
- **255 hermetic tests**: full suite green in ~8.5 min (render/assess tests hit live targets), frozen-safety verified (A13–A22 pins byte-identical)

**Key principle**: `Bounty Report = CVSS Score + Verbatim Evidence + Honest Scope + Actionable Remediation`

## When to Use

Use CVE Hunter when you need:

- **Bug bounty submissions**: professional, evidence-backed reports with CVSS scores that a human triager would accept
- **Client-grade security assessments**: sellable assessment packages with clear findings, impact, and remediation
- **Internal security audits**: automated scanning across 14 modules with safe/full permission gating
- **Regression testing**: 255 hermetic tests verify the scanner's detection + escalation + render pipeline
- **Bounty score calibration**: A13–A23 sprint history (9.1/10 SUBMITTABLE) with independent evaluator evidence

## Quick Start

### Install

```bash
# Python 3.11+ required (stdlib only, no pip install)
python3 --version  # 3.11+

# Clone the repo
git clone https://github.com/Heizdoobert/security_scan_tescase_web.git
cd security_scan_tescase_web
```

### Run a Scan

```bash
# Add a site (safe permission = no exploit probes)
cve-hunter sites add http://target.com --name target --permission safe

# Scan all sites
cve-hunter scan-all

# Generate a bounty report for a site
cve-hunter report target
```

### Via the websec-test CLI Bridge

```bash
python -m websec_test.main --cve target   # scan one site
python -m websec_test.main --cve          # bare --cve = scan-all
```

## Core Concepts

### 1. Permission Gate (Safe vs Full)

The permission gate controls which probes are sent:

```bash
# Safe: detection-only, no exploit probes (fail-closed)
cve-hunter sites add http://target.com --permission safe

# Full: detection + bounded exploitation (UNION SELECT, no writes)
cve-hunter sites add http://target.com --permission full
```

**Key rule**: `safe` sites NEVER get exploit probes. The gate is fail-closed — if the permission is unclear, the scanner defaults to safe.

### 2. Detection → Escalation Chain

The scanner escalates from detection to bounded exploitation in a confirmed-only chain:

```
1. Detection probe (single quote → SQL syntax error)
2. Canary probe (echo-proof: DB-computed values, not input echo)
3. Extract probe (UNION SELECT → data extraction, only after canary confirmed)
```

**Key rule**: escalation is confirmed-only. If the canary is unconfirmed, the scanner stops at detection (byte-identical A13 finding). No writes, no stacked queries, no destructive payloads.

### 3. Bounty Report Structure

Every finding report follows the same structure:

```
§1  Headline (CRITICAL — CVSS 9.8, full vector)
§2  Impact (business impact, demonstrated vs potential)
§3  Method (detection → canary → extract chain, exact requests/responses)
§3.5  Evidence (verbatim extracted rows, DB-computed canary)
§4  Remediation (parameterized queries, before/after code)
§5  References (CWE, OWASP, NVD)
§6  Scope & Disclosure (local lab target, read-only, no writes)
```

### 4. CVSS 3.1 Score Derivation

Scores are always derived from the CVSS vector, never pinned:

```python
# CWE-89 (SQLi) → AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H → 9.8 CRITICAL
# CWE-79 (XSS)  → AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N  → 8.7 HIGH
# CWE-918 (SSRF)→ AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N  → 7.5 HIGH
```

**Key rule**: the A17 C1 invariant — score is always `_cvss31_score`-derived, never hardcoded.

### 5. Frozen-Safety (A13–A22 Pins)

The scanner's A13–A22 pins are frozen — no sprint can change them without explicit AUTHORIZED-UNFREEZE:

```
A17 C1: score always derived, never pinned
A18:    SSRF canary byte-identical (vh_ssrf_canary_5e8a1c)
A19:    XSS beacon byte-identical (18199 / vh-xssbeacon_6d4e2a)
A20:    sqli-admin CRITICAL + xss TAG REFLECTION byte-identical
A22:    D1 SSRF honest impact + D2 dedup + D3 KNOWN LIMITATION byte-identical
```

## Common Scan Patterns

### Pattern 1: Safe Scan (Detection Only)

```bash
cve-hunter sites add http://target.com --name target --permission safe
cve-hunter scan-all
cve-hunter report target
# → Detection-only findings (SQLi syntax error, XSS reflection, SSRF potential)
# → No exploit probes, no data extraction, zero destructive payloads
```

### Pattern 2: Full Scan (Detection + Bounded Exploitation)

```bash
cve-hunter sites add http://target.com --name target --permission full
cve-hunter scan-all
cve-hunter report target
# → Detection + escalation (UNION SELECT data extraction)
# → Verbatim evidence (§3.5): extracted rows + DB-computed canary
# → CVSS 9.8 CRITICAL (derived, not pinned)
```

### Pattern 3: Bug Bounty Submission

```bash
# Scan the target (full permission)
cve-hunter sites add http://target.com --name target --permission full
cve-hunter scan-all
cve-hunter report target

# The report is SUBMITTABLE (9.1/10) — professional, evidence-backed, honest
# → Submit to HackerOne / Bugcrowd / Intigriti
```

## CLI Commands

```bash
cve-hunter init                          # Initialize config
cve-hunter sites add <url> --name <n>    # Add a site (safe|full permission)
cve-hunter sites list                    # List sites
cve-hunter scan-all                      # Scan all sites
cve-hunter scan <site>                   # Scan one site
cve-hunter report <site>                 # Generate bounty report
cve-hunter digest                        # Daily digest (Telegram via Hermes)
cve-hunter --help                        # Full flag reference
```

## Best Practices

### 1. Use `safe` Permission for Production Targets

```bash
cve-hunter sites add http://production.com --permission safe
# → Detection-only, no exploit probes, zero destructive payloads
```

### 2. Use `full` Permission for Lab Targets

```bash
cve-hunter sites add http://lab.local --permission full
# → Detection + bounded exploitation (UNION SELECT, no writes)
# → Verbatim evidence for bounty reports
```

### 3. Run the Full Test Suite Before Delivery

```bash
python -m pytest -q  # 255 passed, ~8.5 min
# → Verifies detection + escalation + render pipeline
# → Frozen-safety (A13–A22 pins byte-identical)
```

### 4. Check the Report's Evidence Section (§3.5)

```bash
cve-hunter report target
# → §3.5 carries verbatim extracted rows + DB-computed canary
# → This is the "demonstrated data extraction" proof a human triager wants
```

## Troubleshooting

### No Findings on a Safe Site

```bash
# Safe sites never get exploit probes — detection-only
# → If you need escalation, use full permission
cve-hunter sites add http://target.com --permission full
```

### Report Says "No Data Extracted"

```bash
# This is correct for safe sites (detection-only)
# → For full sites, the report should show §3.5 evidence
# → Check the permission gate: cve-hunter sites list
```

### CVSS Score Looks Wrong

```bash
# Scores are always derived from the CVSS vector, never pinned
# → Check the vector: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
# → CWE-89 (SQLi) → 9.8 CRITICAL
# → CWE-79 (XSS) → 8.7 HIGH
# → CWE-918 (SSRF) → 7.5 HIGH
```

## Resources

### Sprint History (A13–A23)

| Sprint | Focus | Score | Status |
|--------|-------|-------|--------|
| A13 | JSON API SQLi | 9.0 | SHIP |
| A14–A16 | Serverside (SSRF, LFI, oredir) | 9.5×4 | SHIP |
| A17 | JSON API + score derivation | 9.5 | SHIP |
| A18 | CVSS calibration + XSS render | 9.6 | SHIP |
| A19 | XSS live-execution (beacon) | 9.5 | SHIP |
| A20 | Presentation calibration | 9.5 | SHIP |
| A21 | Bounty 9.0 calibration (6 D) | 9.5×5 | SHIP |
| A22 | Bounty 9.0 calibration (3 D) | 9.5×4 | SHIP |
| A23 | Data-Extract SQLi (UNION SELECT) | 9.1 | SHIP |

### Report Package

- `reports/2026-11-30/` — 24 files (11 findings, 10 unique weaknesses)
- `reports/qa/a23_accept.log` — A23 acceptance record
- `contracts/s23.md` — A23 contract (D1/D2/D3, A0–A12, 6 adjudications)

### Test Suite

```bash
python -m pytest -q  # 255 passed, 0 failed, ~8.5 min
# → tests/test_s23.py (8 hermetic tests)
# → tests/test_s13.py (A13–A23 pins, frozen-safety)
```

### External

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html)
- [CVSS v3.1 Calculator](https://www.first.org/cvss/calculator/3.1)
- [NVD: CVE Database](https://nvd.nist.gov/vuln)

## Version Note

This is CVE Hunter A13–A23 (bounty 9.1/10 SUBMITTABLE). The scanner is stdlib-only (Python 3.11+), zero runtime dependencies, 255 hermetic tests. The A13–A22 pins are frozen — no sprint can change them without explicit AUTHORIZED-UNFREEZE.

**Bounty trajectory**: 4.5 → 7.2 → 7.5 → 8.0 → 8.3 → 8.5 → 8.9 (A21) → 9.1 (A22) → 9.1 (A23)
