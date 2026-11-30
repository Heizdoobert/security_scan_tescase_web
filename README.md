# Your code deserves _real security proof._

**Star us ❤️ →** [Star on GitHub](https://github.com/Heizdoobert/security_scan_tescase_web) · [MIT License](https://opensource.org/licenses/MIT)

CVE Hunter turns web targets into **evidence-backed security assessments** — 14 vulnerability modules detect, escalate to bounded exploitation, and generate **bounty-quality reports** with CVSS 3.1 scores, verbatim evidence, and actionable remediation. No false Criticals. No vague claims. Just proof.

**Detection** · 14 vuln classes, precision over recall · **Escalation** · UNION SELECT data extraction, read-only · **Report** · client-grade, evidence-gated, honest scope

[![Python](https://img.shields.io/badge/Python-3.11+-blue.svg)](https://www.python.org/) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://opensource.org/licenses/MIT) [![Tests](https://img.shields.io/badge/Tests-255-brightgreen.svg)]() [![Stdlib](https://img.shields.io/badge/Dependencies-stdlib_only-yellow.svg)]()

---

## Get started

```bash
# Python 3.11+ required — zero pip install, zero external deps
git clone https://github.com/Heizdoobert/security_scan_tescase_web.git
cd security_scan_tescase_web

# Add a target (safe = detection-only, full = detection + escalation)
cve-hunter sites add http://target.com --name target --permission safe

# Scan + generate report
cve-hunter scan-all
cve-hunter report target
```

## What can you build?

**Client-grade security assessments** — 14 vuln classes (SQLi, XSS, SSRF, LFI, IDOR, open redirect, JSON API, auth bypass) with CVSS 3.1 scoring, verbatim evidence chains, and before/after remediation code.

**Bug-bounty-quality submissions** — evidence-gated findings (detected → canary → extracted), honest scope disclosure, deduplicated counts, local-lab transparency. Scored **9.1/10 SUBMITTABLE** against a human bounty hunter's report.

**Compliance-ready reports** — OWASP Top 10 mapped, MITRE ATT&CK references, NVD cross-references, disclosure-ready formatting.

## How it works

```
Target → Detection (14 modules) → Escalation (UNION SELECT, full only) → Report (bounty-quality)
```

| Stage | What happens | Constraint |
|-------|-------------|------------|
| **Detection** | 14 modules fire probes: syntax errors, reflection, canary beacons, access control tests | Precision over recall — zero false Criticals |
| **Escalation** | CANARY probe (DB-computed, echo-proof) → UNION SELECT data extraction | `full` permission only, read-only, no writes, no stacked queries |
| **Report** | CVSS 3.1 vector, verbatim evidence (§3.5), business impact, remediation + code | Evidence-gated — no finding without proof |

<details>
<summary><b>Scan flow diagram</b></summary>

![CVE Hunter scan flow](docs/cve-hunter-flow.svg)

</details>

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

## Built with

Python **3.11+** · **stdlib only** (zero external dependencies) · **255 hermetic tests** · Docker-ready

## Project Structure

```
cve_hunter/       # Scanner + report generator
websec_test/      # 14 vuln detection modules
tests/            # 255 hermetic tests
scripts/          # SAST, dependency, compliance CLIs
references/       # OWASP, MITRE ATT&CK, disclosure templates
docs/             # Architecture diagrams
```

## License

MIT — see [LICENSE](LICENSE)
