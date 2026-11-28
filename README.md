# WebSec Test

Automated web security testing CLI. Scans targets across 14 modules (auth, injection, config) plus SAST/dependency/compliance scans.

## Quick Start

1. Create and activate a Python 3.10+ virtual environment.
2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Install Playwright browser binaries if they are not already present:

```bash
python -m playwright install
```

4. Run a web scan:

```bash
python -m websec_test.main --target http://localhost:8080/ --all
```

5. Check the result in the terminal summary and in the JSON report written to `./reports/websec_report_<timestamp>.json`.

6. Optionally generate an HTML dashboard:

```bash
python -m websec_test.main --target http://localhost:8080/ --all --dashboard
```

## Common Commands

```bash
python -m websec_test.main --secops /path/to/project
python -m websec_test.main --help    # full flag reference
```

Exit code 1 on failure — CI-ready.

Requires Python 3.10+, mongosh for MongoDB checks.

## CVE Hunter

Daily CVE scan with AI triage and a safe/full permission gate — stdlib-only, delivered as the `cve_hunter` package with its own test suite under `tests/cve_hunter/`.

```bash
cve-hunter init
cve-hunter sites add <url> --name <name> --permission safe|full
cve-hunter scan-all
cve-hunter report <site>
cve-hunter digest
```

Via the websec-test CLI bridge (exit code passes through from CVE Hunter):

```bash
python -m websec_test.main --cve <site>   # scan one site
python -m websec_test.main --cve          # bare --cve = scan-all
```

The digest is delivered to Telegram via Hermes: the agent runs `cve-hunter digest` and forwards the printed text.

Design & QA: the full product spec, the 11 sprint contracts, and the
independent evaluator evidence for every sprint live in
[`docs/cve_hunter/`](docs/cve_hunter/) (`brief.md`, `spec.md`,
`contracts/s1–s11.md`, `qa/s1–s11.md`).

## Other Useful Flags

- `--secops /path/to/project` runs SAST, dependency, and compliance scans on a codebase.
- `--discover` lists discovered endpoints without running tests.
- `--check module/check_name` runs a single check.
- `--output ./reports` changes where JSON and dashboard artifacts are written.
- `--open` opens the dashboard in a browser after it is generated.

## Project Structure

```
websec_test/          # 14 modules (auth, injection, config) + engine + SAST
tests/                # 200+ pytest tests
scripts/              # SAST, dependency, compliance, pentest CLIs
references/           # OWASP, MITRE ATT&CK, disclosure templates
docs/superpowers/     # Design specs & implementation plans
graphify-out/         # Knowledge graph (open graph.html)
```
