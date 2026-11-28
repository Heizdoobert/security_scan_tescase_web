# BRIEF — CVE Hunter (confirmed 2026-11-28 by user)

## What
A daily website CVE scanner. The core is an **AI agent that hunts like a bug bounty
hunter**: recon → match CVEs to what the site actually runs → triage → verify →
write the report. Runs every day by itself; the user adds/removes target sites
anytime; reads a summary in Telegram.

## Confirmed decisions
- **Targets**: `sites.json` list, user-managed. Every site carries a permission flag:
  - `safe` — passive + non-destructive active only (headers, endpoints, tech
    fingerprint, CVE match by version, safe PoC). Never attempts exploits.
  - `full` — exploit verification attempts allowed. **Only ever for sites the user
    has written permission for** (flag is the user's declaration of that).
- **CVE sources (refreshed every day before scan)**: NVD API 2.0, OSV.dev,
  GitHub Security Advisories, CISA KEV, Nuclei templates. Cached in SQLite.
- **Agent core**: the hunt loop is driven by the LLM (recon planning, probe
  choice, result interpretation, verification decision, report writing).
  **Model rule: ONLY `qwen3.8:27b-256k` via Ollama LAN `http://10.69.0.217:11436/v1`**
  (OpenAI-compatible chat completions). Local only — no external LLM API, ever.
- **Reports**: `reports/YYYY-MM-DD/<site>.md` (findings with steps + PoC + severity
  + references) and matching `.json` (machine-readable). SQLite history for
  day-over-day comparison (new / fixed / changed findings).
- **Runs**: daily cron (default 06:00 local) + manual: `cve-hunter scan --site <url>`.
- **Digest**: daily summary pushed to Telegram via Hermes.
- **Stack**: Python + SQLite. CLI tool. **No web dashboard** (explicitly out).
- **Location**: `/mnt/second_drive/cve-hunter` (git repo).
- **Quality bar**: 8/10 on each axis (product depth, functionality, visual
  design/report quality, code quality) — any axis under 8 fails the sprint and
  loops back.
- **Execution**: three-agent harness flow — Planner → Contract → Generator →
  Evaluator → Thresholds → Loop. All LLM work on qwen3.8:27b-256k. Hermes only
  (no opencode, no claude CLI, no agy).

## Non-goals
Web dashboard, mobile, multi-tenant, scanning sites without the user's permission
flag, destructive tests (DoS, auth bypass of real users, data modification).
