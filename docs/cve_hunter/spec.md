# spec.md — CVE Hunter (v1)

*Planner output of the three-agent harness. Product level — no implementation
details (those belong in each sprint's contract). Quality bar: 8/10 on every axis.*

## 1. One-paragraph product

CVE Hunter is a daily website vulnerability scanner whose core is an AI agent
working like a bug bounty hunter. Every morning it refreshes its CVE knowledge
from the newest public sources, then hunts each target site in `sites.json`:
reconnoiter what the site runs, match that against known vulnerabilities, triage
what matters, verify what it can (within the site's permission flag), and write a
report with steps. The user's job is to keep the site list and read the daily
Telegram digest.

## 2. Users & jobs-to-be-done

| User | Job |
|---|---|
| Site owner (the user) | Know what is vulnerable on MY sites, every day, without running anything |
| Site owner (the user) | Point the tool at a new site in one line, with an explicit permission level |
| Site owner (the user) | See what changed since yesterday (new / fixed / changed findings) |
| Auditor / teammate (later) | Consume machine-readable results (JSON) without parsing markdown |

## 3. Features (the 16-feature map)

1. **Site list management** — `sites.json`: url, name, permission (`safe`|`full`),
   optional notes; add/remove anytime; invalid entries rejected with a clear error.
2. **Permission gate** — hard rule inside the tool: `safe` sites never receive
   exploit-verification or destructive probes; `full` sites get them; the gate is
   enforced in code, not by agent prompt.
3. **CVE intelligence refresh** — daily pull of NVD API 2.0, OSV.dev, GitHub
   Security Advisories, CISA KEV, Nuclei templates; deduped, normalized, cached
   in SQLite with "as-of" timestamps; a run never scans on stale data older than
   36h without warning.
4. **Recon (safe)** — response headers, robots.txt, common endpoint discovery,
   technology fingerprinting with version detection; low rate; stops on 5xx
   storms.
5. **CVE matching** — match detected tech+versions against the CVE cache;
   produce candidate findings with CVE id, severity (CVSS), KEV flag, affected
   range vs detected version.
6. **Triage** — rank candidates by severity × exploitability × site relevance;
   the agent writes a one-line reason per kept/dropped candidate.
7. **Safe PoC verification** — for kept candidates: build a minimal,
   non-destructive proof (read-only request/response pair) and capture evidence.
8. **Exploit verification (full-permission sites only)** — controlled
   verification attempts within the written-permission scope; always bounded,
   always captured with full steps.
9. **AI hunt loop** — the agent decides the order of steps, which probes to run,
   interprets each result, and decides whether to verify, escalate, or drop;
   every decision logged with its reasoning.
10. **Report writer** — `reports/YYYY-MM-DD/<site>.md`: findings sorted by
    severity, each with summary, steps (reproducible), PoC evidence, severity,
    references, and a "what to do" per finding.
11. **JSON export** — same data machine-readable per site per day
    (`reports/YYYY-MM-DD/<site>.json`), stable schema.
12. **History & diff** — SQLite history; each report states new / fixed /
    unchanged vs the previous run of that site.
13. **Daily digest** — compact Telegram message: per site, count + top-3
    findings + "nothing new" when clean; sent via Hermes.
14. **Scheduling** — daily run at a configured hour (default 06:00 local) +
    on-demand: `cve-hunter scan --site <url>` and `cve-hunter scan-all`.
15. **Resilience** — per-site isolation (one dead site never kills the batch),
    retries with backoff for network hiccups, timeouts everywhere, audit log of
    every request the tool made (for the user to review what touched the site).
16. **First-run experience** — `cve-hunter init` creates config + sample
    `sites.json` + DB; README with the 5 commands anyone needs.

## 4. User stories (representative)

- As the site owner, I add `https://shop.example` as `safe` and tomorrow morning
  I have a report on it — no other setup.
- As the site owner, I flag a staging box `full`; the tool may verify exploits
  there but never on my `safe` production site.
- As the site owner, I read "2 new findings, 1 fixed, 5 unchanged" in Telegram
  in 10 seconds and open the markdown for the two new ones.
- As the auditor, I `jq` the JSON for my pipeline.

## 5. Non-goals (hard)

- No scanning of sites without the user's permission flag.
- No destructive testing: no DoS/load tests, no modification of data, no
  attacks on real users or sessions.
- No web dashboard, no mobile, no multi-tenant.
- No external LLM: every model call is `qwen3.8:27b-256k` on the local Ollama.

## 6. Sprint plan (one feature per sprint, in order)

| # | Feature (the contract object) | Acceptance in one line |
|---|---|---|
| 1 | Site list + permission gate (F1, F2) | `cve-hunter sites add/remove/list` works; a `safe` site cannot trigger an exploit probe (test proves it) |
| 2 | CVE intelligence refresh + cache (F3) | `cve-hunter sync` fills SQLite from ≥3 sources; re-run dedupes; staleness >36h warns |
| 3 | Safe recon (F4) | recon on a target returns headers + fingerprint with versions; audit log shows every request |
| 4 | CVE matching + triage (F5, F6) | given a fingerprint with a known vulnerable version, the tool surfaces that CVE with severity + reason |
| 5 | AI hunt loop (F9) — the agent core | the agent plans/reasons through a hunt; decisions logged; runs ONLY on qwen3.8:27b-256k (local) |
| 6 | Safe PoC verification (F7) | a finding gets a captured read-only PoC with request/response evidence |
| 7 | Full-permission verification (F8) | on a `full` demo target the tool performs a bounded verification; on a `safe` target the same finding is NOT verified (test proves the gate) |
| 8 | Report writer + JSON (F10, F11) | one day folder contains `<site>.md` (steps/PoC/severity/references) and stable-schema `<site>.json` |
| 9 | History & diff (F12) | second run reports new/fixed/unchanged vs the first |
| 10 | Scheduling + digest + first-run (F13, F14, F16) | `cve-hunter init` + `scan-all` + Telegram digest arrive; cron entry documented |
| 11 | **DELIVERY** — integrate CVE Hunter into WebSec Test (F-all) | CVE Hunter lives inside `https://github.com/Heizdoobert/security_scan_tescase_web.git`: wired into the `websec_test` CLI per its conventions, repo's own test suite + cve tests all green, README documents the new feature, committed + pushed to the `Heizdoobert` account |

*Resilience (F15) is a standing requirement enforced from sprint 1 (timeouts,
per-site isolation, audit log) and audited by the Evaluator every sprint — it is
not a sprint of its own, it is the bar.*

## 7. Definition of done (per sprint, hard)

- Evaluator ran the running tool (real browser/HTTP, not code reading) and
  graded all four axes ≥ 8/10.
- Every finding class the sprint claims is backed by a passing check the
  Evaluator re-ran.
- Permission gate re-tested: `safe` vs `full` behavior difference demonstrated.
- Audit log shows no request outside the target's scope.
- Generator did not approve its own work (separate Evaluator context).
