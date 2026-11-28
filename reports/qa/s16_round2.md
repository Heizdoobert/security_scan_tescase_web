# A16 — Independent Evaluator, Round 2 (fix-round verification)

- Date: 2026-11-28 (Asia/Bangkok, UTC+07)
- Repo: /mnt/second_drive/cve-hunter @ `8e4065d` (fix commit under review)
- Scope: NARROW — verify the round-1 filed bug (A6 dual-spelling alias) is fixed and nothing regressed. Round-1 evidence `reports/qa/s16.md` (evidence commit eec1ff8) stands for everything else.
- **VERDICT: PASS — fix verified real, no regression. Round-1 filed bug CLOSED.**

## 1. Pre-flight

```
$ git status --short            → (empty, clean tree)
$ git log -5 --oneline
8e4065d A16 fix-round: bounty _named alias oredirect->oredir- (contract dual-spelling), both verbatim A6 lines exit 0
eec1ff8 A16: independent evaluator evidence — PASS 9.5/9.0/9.5/9.5 (...)
e70343e A16: SSRF/LFI/Open-Redirect detection (...)
```
Order correct: 8e4065d on top of eec1ff8 on top of e70343e.

## 2. Code check (commit 8e4065d)

`git show --stat 8e4065d`: exactly 2 files, +83/−0:
- `cve_hunter/bounty.py | 14 ++++++++++++++`
- `tests/test_s16.py    | 69 ++++++++++++++++++++++++++++++++++`

- (a) **Explicit one-way map** — `bounty.py:484-490` (comment `A16 contract dual-spelling alias`):
  `_CHECK_ID_ALIASES = {"oredirect-redirect.php-url": "oredir-redirect.php-url"}` — dict `.get` at the single site, no regex, no substring match, no reverse entry, no other ids. Map spans 2 entries (open + close braces); the only key is `oredirect-redirect.php-url`.
- (b) **Applied only in the named-check branch** — `bounty.py:538` `if check_id:` … `bounty.py:543` `check_id = _CHECK_ID_ALIASES.get(check_id, check_id)` immediately before the `_named()` lookup. **Default top-finding path untouched** — `bounty.py:551-557`: `if not inj: return None` / `inj.sort(key=lambda f: (_SEV_RANK..., -cvss))` / `return inj[0]` where `inj` is the `_inj` (category == "injection") filter; the alias map never appears on that path.
- (c) **Renderers unchanged** — the 14-line bounty.py delta is exactly the map (with comment) + the one-line application + comment; no hunk touches `_md`/`_html`/`run_bounty`/PoC helpers.
- (d) **Only 2 files in diff** (above) — no renderer, no other module, no contract, no frozen test.
- (e) **New regression test** `tests/test_s16.py:808` `test_bounty_oredir_dual_spelling_alias_one_way`: asserts stored batch keeps pinned `oredir-` id (asserts `oredirect-` NOT in stored ids); `_pick` with BOTH spellings returns findings with equal `check_id`/`title`/`severity`; `run_bounty` exit 0 for both with byte-identical .md/.html (wall-clock `utc_now_iso` pinned for determinism) containing `Location: http://evil.example/`, `CWE-601`, `A05`; and ONE-WAY proof: `_pick(..., "oredirect-nonexistent-xyz") is None` and `run_bounty(..., "oredirect-nonexistent-xyz") == 2` — not a wildcard.

## 3. Live verification (repo root, `.venv`, target vulntarget-auth @ 127.0.0.1:8092 up; 8091 untouched)

Verbatim contract lines (contracts/s16.md): A4-stored spelling `--check oredir-redirect.php-url` (:245), A6 line `cve-hunter bounty vulntarget-auth --check oredirect-redirect.php-url` (:274). Both spellings run TWICE each via the `cve-hunter` CLI entry:

| Run | Command | Exit |
|---|---|---|
| A1 | `cve-hunter bounty vulntarget-auth --check oredir-redirect.php-url` | **0** |
| B1 | `cve-hunter bounty vulntarget-auth --check oredirect-redirect.php-url` | **0** |
| A2 | (A1 repeated) | **0** |
| B2 | (B1 repeated) | **0** |

- (a) Needles in every run's .md AND .html: `Location: http://evil.example/` ✓, `CWE-601` ✓, `A05` ✓.
- (a) Credential hygiene: `grep -cE 'alice123|bob123|admin123'` over all 8 artifacts = **0**; combined stdout/stderr of all 4 runs = **0**.
- (b) **Byte-identity across spellings**: `diff A.md B.md` → exit 0 (identical); `diff A.html B.html` → exit 0 (identical); pair 2 (A2 vs B2) → both exit 0 (identical). No differing lines. (For completeness: repeat runs of the SAME spelling within a second differ only in the per-run wall-clock footer line `_Report generated 2026-11-28T15:56:11Z…` → `…15:56:12Z…` — expected run-time metadata, the same line the regression test pins via `monkeypatch.setattr(bounty, "utc_now_iso", ...)` for a deterministic assertion; it is not finding content.)
- (c) Default pick: `python -m cve_hunter bounty vulntarget-auth` → **exit 0**, stdout `BOUNTY vulntarget-auth: check=sqli-admin.php-name severity=Critical …` — an INJECTION check (sqli), default path intact.
- (d) Negative control: `python -m cve_hunter bounty vulntarget-auth --check oredirect-nonexistent-xyz` → **exit 2**, stderr `NO FINDING matching check_id='oredirect-nonexistent-xyz' for vulntarget-auth` — alias is not a prefix wildcard.

## 4. Regression

- `python -m pytest -q` → **`176 passed in 457.01s` — 0 failed** (175→176, exactly the new alias test).
- `git diff HEAD~3..HEAD --name-only` → contracts/s16.md, cve_hunter/{assess,bounty,lfi,oredirect,paramscan,ssrf}.py, reports/qa/s16.md, tasks/plan-a16-serverside.md, tests/test_s16.py — **does NOT include** tests/test_s13.py, tests/test_s14.py, tests/test_s15.py.
- `git diff e70343e..HEAD -- tests/test_s13.py tests/test_s14.py tests/test_s15.py | wc -l` → **0** (frozen files zero-diff).

## 5. Consolidated

Round-1 scores still stand: **9.5 / 9.0 / 9.5 / 9.5**. Filed bug (round-1 s16.md: the verbatim A6 `oredirect-redirect.php-url` line exited 2) is now **CLOSED**: both verbatim A6 spellings exit 0 twice each, byte-identical artifacts, one-way explicit alias (`bounty.py:488`, applied at `bounty.py:543`), default injection-only pick unchanged (`bounty.py:551-557`, live pick `sqli-admin.php-name` Critical), negative control exit 2, 176/176 pass, frozen A13/A14/A15 tests zero-diff, zero credential leakage.

**VERDICT: PASS**
