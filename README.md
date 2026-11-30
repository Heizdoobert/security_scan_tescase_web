<p align="center">
  <img src="docs/cve-hunter-flow.svg" alt="CVE Hunter scan flow" width="900"/>
</p>

# CVE Hunter

A stdlib-only Python web vulnerability scanner and bounty report generator. Scans targets across 14 modules (SQLi, XSS, SSRF, LFI, IDOR, oredir, JSON API, auth), escalates detection to bounded exploitation, and generates client-grade, bug-bounty-quality assessment reports with CVSS 3.1 scores, verbatim evidence, and actionable remediation.

**14 modules** · precision over recall · **safe/full gate** · **stdlib only** · 255 tests

## Quick Start

```bash
# Python 3.11+ required (stdlib only, no pip install)
git clone https://github.com/Heizdoobert/security_scan_tescase_web.git
cd security_scan_tescase_web

# Add a site (safe = detection-only, full = detection + escalation)
cve-hunter sites add http://target.com --name target --permission safe

# Scan + report
cve-hunter scan-all
cve-hunter report target
```

## Modules

| Module | CWE | Detection | Escalation |
|--------|-----|-----------|------------|
| SQL Injection | CWE-89 | syntax error | UNION SELECT (read-only) |
| Cross-Site Scripting | CWE-79 | reflection | — |
| Server-Side Request Forgery | CWE-918 | canary beacon | — |
| Local File Inclusion | CWE-98 | error-based | — |
| Insecure Direct Object Ref | CWE-639 | access control | — |
| Open Redirect | CWE-601 | URL validation | — |
| JSON API Injection | CWE-89 | API params | — |
| Auth Bypass | CWE-287 | credential tests | — |

## Permission Gate

```bash
# Safe: detection-only, no exploit probes (fail-closed)
cve-hunter sites add http://target.com --permission safe

# Full: detection + bounded exploitation (UNION SELECT, no writes)
cve-hunter sites add http://target.com --permission full
```

**Rule**: `safe` sites never get exploit probes. The gate is fail-closed.

## Report Structure

```
§1  Headline (CRITICAL — CVSS 9.8, full vector)
§2  Impact (business impact, demonstrated vs potential)
§3  Method (detection → canary → extract chain)
§3.5  Evidence (verbatim extracted rows, DB-computed canary)
§4  Remediation (parameterized queries, before/after code)
§5  References (CWE, OWASP, NVD)
§6  Scope & Disclosure (local lab target, read-only, no writes)
```

## CLI

```bash
cve-hunter init                          # Initialize config
cve-hunter sites add <url> --name <n>    # Add site (safe|full)
cve-hunter sites list                    # List sites
cve-hunter scan-all                      # Scan all sites
cve-hunter scan <site>                   # Scan one site
cve-hunter report <site>                 # Generate report
cve-hunter digest                        # Daily digest
cve-hunter --help                        # Full reference
```

## Project Structure

```
cve_hunter/       # Scanner + report generator (stdlib only)
websec_test/      # Web security testing CLI (14 modules)
tests/            # 255 hermetic tests
scripts/          # SAST, dependency, compliance CLIs
references/       # OWASP, MITRE ATT&CK, disclosure templates
docs/             # Architecture diagrams
```

## License

MIT
