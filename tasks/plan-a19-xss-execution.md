# A19 — XSS live-execution proof (browser beacon) + sqli-admin business rating

## Context

- Bounty re-score post-A18: **8.0/10** (7.5 → +0.5); 6 as-is, 2 minor-triage, 0 bounce.
- Scorer's 8.5+ gap (verbatim intent): "Prove actual script execution on the two XSS
  findings with a live-payload canary (the same self-contained-canary pattern the SSRF
  report already demonstrates). xss-login 7.5 → 8.5 (live execution, not just an unescaped
  sink); jsonxss 8.0 → 8.5+; batch → 8.5. Secondary cheap win: fix the sqli-admin
  [CRITICAL]-title-vs-8.8-band tension (business rationale, report-7 style)."
- "hunter-lite" is complete (S1–S12 + A13–A18). A19 = first sprint of the "bounty 8.5+" track.

## Design decision (lead, verified by smoke test)

**The scanner is headless — it cannot execute JS.** A real scanner's honest position:
prove the unescaped executable sink (done in A17/A18) + provide a SELF-CONTAINED,
EXECUTABLE-AS-PRINTED browser replay that demonstrates execution. This is the exact
analogy of the SSRF SELF-CONTAINED REPLAY (the scanner detects with its own canary;
the replay block is run as printed by the verifier/triager).

**SMOKE TEST (done by lead, 2026-11-29, targets 8091/8092/8093 up, google-chrome
/usr/bin/google-chrome-stable):** listener on 127.0.0.1:18199 (token path
`/vh-xssbeacon_6d4e2a`) → headless Chrome loaded a local auto-submit HTML form → form
POSTed to `http://127.0.0.1:8091/login.php` with the beacon as `password` → target
reflected the beacon UNESCAPED (DOM dump shows raw `<img src="x" onerror="fetch(...)">`)
→ Chrome executed it → **2 beacon hits with the exact token** on the listener.
Command that worked: `timeout 60 google-chrome --headless=new --no-sandbox --disable-gpu
--virtual-time-budget=8000 --dump-dom 'file://.../vh_xss_exec.html'`.

## Scope (4 deliverables)

### D1 — XSS execution beacon (scanner, injection.py)
- New pinned constants (module-level, next to XSS_MARKER/XSS_HTML_PROBE):
  - `BEACON_PORT = 18199` (deterministic — SSRF `CANARY_PORT = 18099` pattern;
    free-port fallback ONLY for tests/collision, never in rendered output).
  - `BEACON_TOKEN = "vh_xssbeacon_6d4e2a"` (non-secret canary, SSRF-token pattern).
  - `XSS_EXEC_BEACON = "<img src=x onerror=\"fetch('http://127.0.0.1:18199/vh-xssbeacon_6d4e2a')\">"`
    (img+onerror: single tag, survives body AND attribute contexts; fetch = one-shot,
    non-destructive, loopback-only).
- When an XSS finding's ESCAPING CHECK is **unescaped-verbatim** (execution-capable),
  append ONE additive evidence line (order pinned — after the ESCAPING line):
  `EXECUTION REPLAY PAYLOAD: <img src=x onerror="fetch('http://127.0.0.1:18199/vh-xssbeacon_6d4e2a')"> — beacon listener 127.0.0.1:18199; a browser loading the reflected page fires it (replay in section 3.5)`
  (exact wording may be refined by the contract, but: pinned payload, pinned port,
  pinned token, pointer to the replay section — all REQUIRED).
- When ESCAPED: NO execution-replay line (precision over recall).
- **Zero new HTTP probes at detection time** — the beacon fires only in the browser
  during replay. MAX_PROBES pins untouched.

### D2 — JSONXSS execution replay (scanner, jsonapi.py)
- Same pinned constants (import from injection.py or re-declare identically — contract
  decides, but ONE source of truth for port/token is REQUIRED).
- After the `RENDERING CONTEXT:` verbatim line (A18), append ONE additive line for the
  jsonxss finding: `EXECUTION REPLAY PAYLOAD: ... (replay in section 3.6)` — same shape,
  pointer to the jsonxss replay section.
- NOT appended when the rendering context is escaped/unavailable (zero-FP).

### D3 — Report layer (bounty.py)
- New section in the XSS report: `### 3.5 EXECUTION REPLAY (live browser)` — rendered
  ONLY when the finding's evidence carries the execution-replay line.
- New section in the jsonxss report: `### 3.6 EXECUTION REPLAY (live browser)`.
- Content of each block — ONE executable-as-printed bash block (SSRF C3 pattern:
  background launcher + port file + token + timeout), using `google-chrome`:
  1. Beacon listener (python one-liner, background job): bind 127.0.0.1:18199 FIRST
     (free-port fallback only if taken — write the ACTUAL bound port to the port file
     IMMEDIATELY, flushed+fsync'd, SSRF R1-BUG-2 lesson), serve 200 on
     `/<BEACON_TOKEN>`, 404 otherwise, log each hit (method+path+UA) to a hit file,
     close after 40 s. Loopback-only bind (A10: never 0.0.0.0).
  2. xss-login: write a local auto-submit HTML form (action = the live login URL,
     method POST, user_name=victim, password=<beacon payload urlencoded-safe in the
     form value>) to a /tmp path; then
     `google-chrome --headless=new --no-sandbox --disable-gpu --virtual-time-budget=8000 --dump-dom 'file:///tmp/vh_xss_exec.md-login.html'` (exact flags per smoke test).
  3. jsonxss: `curl -s -o /dev/null -X POST <base>/api/comment -H 'Content-Type: application/json' -d '{"body":"<beacon payload>"}'` then
     `google-chrome --headless=new --no-sandbox --disable-gpu --virtual-time-budget=8000 --dump-dom '<base>/api/comment/view?comment=<id>'` — the contract must pin the EXACT store/view request shape used at detection (the A18 render-context probe is the reference; the stored comment id must be deterministically derived or read back — contract decides, must be runnable as printed).
  4. Hit check: `cat <hit file>` — the block's SUCCESS = the token path appears.
- The block must state plainly: "This replay uses a real headless browser; the scanner
  itself is headless and records the unescaped-sink evidence. Execution is
  demonstrated by this replay, exactly as the SSRF canary replay demonstrates the
  server-side fetch."
- Hygiene: no `HTTP/1.1 ?`, no placeholder ports (18199 is real and fixed), single
  Target/Date, section renders identically on re-render (deterministic).

### D4 — sqli-admin business rating (bounty.py `_c1_cvss_line`)
- The rating line gains a BUSINESS-justification clause (report-7 style, like the
  idor-invoices C4 line), while KEEPING all three currently-pinned substrings
  (test_s17.py:640–642 + their html twins):
  - `Scanner rating: CRITICAL`
  - `(A14 batch rating`
  - `the technical base with PR:L is HIGH 8.8`
- Reference shape (contract finalizes): `Scanner rating: CRITICAL (A14 batch rating —
  business case: SQLi on the privileged members table = full credential/PII exposure
  across all accounts; the technical base with PR:L is HIGH 8.8)`
- ZERO test surgery (frozen-safe): all A17 C1 pins keep passing unchanged.
- The idor-invoices C4 line is UNTOUCHED (A17 C4 pin intact).

## Acceptance (A0–A12 — contract finalizes verbatim)

- **A0** — clean tree at handoff; commit absorbs the A19 docs + accept log.
- **A1** — new test file `tests/test_s19.py` green: D1 line present only on
  unescaped-verbatim XSS (absent on escaped + absent on non-XSS), D2 line present only
  after verbatim rendering context, D3 sections present in the right reports (xss 3.5,
  jsonxss 3.6) and ABSENT in the sqli/lfi/ssrf/oredir reports (additive-scope control),
  D4 wording pins, listener unit test (bind 18199, token hit recorded, non-token 404,
  port release), byte-determinism of the new sections (two renders identical modulo
  the generated footer).
- **A2** — full suite green (all prior suites incl. A17 C-pins and A18 pins).
- **A3** — THE marquee: the EXECUTION REPLAY block runs EXECUTABLE AS PRINTED in this
  environment (google-chrome headless) against live 8091 (xss-login) and the jsonxss
  store+view — the beacon listener records the exact token path.
- **A4** — determinism: re-rendered reports byte-identical modulo footer (port+token
  fixed; no free ports in rendered output).
- **A5** — zero-FP control: the SAFE endpoint path (escaped render) → same replay
  mechanics → the beacon is inert text → ZERO hits; and no EXECUTION REPLAY section in
  any non-XSS report.
- **A6** — new-wording pins (the four deliverables' needles, exact).
- **A7** — hygiene (no placeholders, single Target/Date, no `HTTP/1.1 ?`, no `CVSS 0.0`).
- **A8** — budget pins: `injection.MAX_PROBES == 24` and `jsonapi.MAX_PROBES == 34`
  UNTOUCHED; zero new probes at detection (test: probe counter unchanged on XSS run).
- **A9** — determinism re-run (fresh-store protocol if the evaluator wants).
- **A10** — no credential/secret leaks; listener loopback-only; token is a non-secret
  canary.
- **A11** — all A17 C1–C4 + A18 pins intact (NO unfreezing in A19 — D4 is
  additive-clause, not rewrite).
- **A12** — scope: injection.py, jsonapi.py, bounty.py, tests/test_s19.py (+ any test
  pin update ONLY if an additive section collides with a structural pin — must be
  documented), contracts/s19.md, tasks/*, reports/qa/a19_accept.log. No other files.

## Risks / open questions for the contract

1. Chrome flag portability: `--headless=new` vs `--headless` (Chrome version on this
   box verified with `=new`); the block may document both. The contract should pin the
   EXACT verified command.
2. jsonxss stored-comment id: how does the replay as-printed learn the id of the
   beacon comment it stores? Options: (a) the store response returns the id (check the
   target), (b) view-all + grep the beacon. Contract must pin one runnable-as-printed
   approach — VERIFY against the live target during contract review.
3. Listener lifetime/teardown in the replay block (timeout 40 s + `wait`).
4. The xss form auto-submit: the beacon payload contains `&`-sensitive quotes — the
   smoke test used HTML-escaped quotes in the form value and it worked (target echoed
   raw, JS fired). Contract pins the EXACT form template.
