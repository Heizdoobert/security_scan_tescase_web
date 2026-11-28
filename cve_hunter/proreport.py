"""Professional assessment report (S12 "make money good").

Turns the site's combined evidence — CVE/component findings (``findings``),
the "cover more" assessment findings (``assess_runs``: security-config +
detection-only injection), the AI triage verdict, and fingerprints — into a
single professional vulnerability-assessment report suitable for a paying
client:

- Executive summary + overall risk rating + severity distribution
- OWASP Top 10 2021 exposure mapping
- Professional finding blocks (ID, title, severity, CVSS vector, CWE, OWASP,
  description, impact, evidence, remediation, references)
- Methodology + Scope / Rules-of-Engagement (what was and was NOT tested)
- Prioritized remediation roadmap
- Confidentiality footer

Output (both written under ``reports/<day>/``):
- ``<slug>_pro.md``   — the same content in Markdown
- ``<slug>_pro.html`` — a styled, print-ready HTML version (send-to-client)

This is ADDITIVE: it does not modify the pinned S8 ``report`` command or its
output. It reads the same DB tables read-only and writes its own two files.
No tracebacks on any failure path (spec F15).
"""
from __future__ import annotations

import html
import json

from . import db, match, paths, report
from .sites import utc_now_iso

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3,
             "info": 4, "informational": 4}


def _sev_rank(sev: str) -> int:
    return _SEV_RANK.get(str(sev or "").lower(), 9)


def _norm_sev(sev: str) -> str:
    s = str(sev or "").strip().lower()
    if s in ("", "none", "unknown"):
        return "Info"
    return {"critical": "Critical", "high": "High", "medium": "Medium",
            "low": "Low"}.get(s, s.capitalize())


def _overall_risk(findings: list[dict]) -> str:
    """The highest severity among 'found' findings (Critical wins)."""
    found = [f for f in findings if f.get("status", "found") == "found"]
    if not found:
        return "Low"
    best = min((_sev_rank(f["severity"]) for f in found), default=9)
    for name, rank in (("Critical", 0), ("High", 1), ("Medium", 2),
                       ("Low", 3), ("Info", 4)):
        if best == rank:
            return name
    return "Info"


def _distribution(findings: list[dict]) -> dict[str, int]:
    dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        if f.get("status", "found") != "found":
            continue
        dist[_norm_sev(f["severity"])] = dist.get(_norm_sev(f["severity"]), 0) + 1
    return dist


def _owasp_distribution(findings: list[dict]) -> list[tuple[str, int]]:
    counts: dict[str, int] = {}
    for f in findings:
        if f.get("status", "found") != "found":
            continue
        ow = (f.get("owasp") or "").strip()
        if not ow:
            continue
        counts[ow] = counts.get(ow, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


# --------------------------------------------------------------- data load
def _unified_findings(conn, site: dict) -> list[dict]:
    """Merge CVE findings + assessment findings into one professional list."""
    name = site["name"]
    data = report._load(conn, name)
    out: list[dict] = []

    # 1) CVE / component findings (A06: vulnerable & outdated components)
    for f in data["findings"]:
        if f["status"] == "dropped":
            continue
        sev = _norm_sev(f["severity"])
        cvss = f["cvss_score"]
        summary = f.get("summary") or "(no summary available)"
        what = report._what_to_do(f, (f["verification"][2] if f.get("verification") else None))
        out.append({
            "id": f["cve_id"],
            "title": f"{f['cve_id']} — vulnerable/outdated component",
            "severity": sev,
            "cvss_score": cvss,
            "cvss_vector": "",
            "cwe": "",
            "owasp": "A06:2021 Vulnerable and Outdated Components",
            "description": summary,
            "impact": (f"Exposure to the published impacts of {f['cve_id']} "
                       f"on {f['matched_tech'] or 'the stack'} "
                       f"(detected {f['matched_version'] or 'unknown version'})."),
            "evidence": _cve_evidence(f),
            "remediation": what,
            "references": f.get("references") or "",
            "source": "cve",
            "status": "found",
        })

    # 2) assessment findings (config + injection)
    for a in db.latest_assess(conn, name):
        out.append({
            "id": a["check_id"],
            "title": a["title"],
            "severity": _norm_sev(a["severity"]),
            "cvss_score": a.get("cvss_score"),
            "cvss_vector": a.get("cvss_vector") or "",
            "cwe": a.get("cwe") or "",
            "owasp": a.get("owasp") or "",
            "description": a.get("description") or "",
            "impact": a.get("impact") or "",
            "evidence": a.get("evidence") or "",
            "remediation": a.get("remediation") or "",
            "references": a.get("references") or "",
            "source": a.get("category") or "assess",
            "status": a.get("status") or "found",
        })

    out.sort(key=lambda f: (_sev_rank(f["severity"]),
                            -(f["cvss_score"] or 0.0), f["title"]))
    for i, f in enumerate(out, 1):
        f["vid"] = f"VULN-{i:03d}"
    return out


def _cve_evidence(f: dict) -> str:
    parts = []
    if f.get("poc"):
        caps = "; ".join(
            f"{pc} {m} {p} {('ERROR' if s is None else s)}"
            for pc, m, p, s, _b, _sha in f["poc"]
        )
        parts.append(f"PoC captures: {caps}")
    if f.get("verification"):
        parts.append(f"verification: {f['verification'][2]}")
    return " | ".join(parts) if parts else "Fingerprint match (see Component Findings)."


def _exec_summary(site: dict, findings: list[dict], agent) -> str:
    name, url = site["name"], site["url"]
    risk = _overall_risk(findings)
    dist = _distribution(findings)
    found = sum(dist.values())
    critical = dist.get("Critical", 0)
    high = dist.get("High", 0)
    top = [f["title"] for f in findings
           if f.get("status") == "found" and _sev_rank(f["severity"]) <= 1][:3]
    lines = [
        f"This assessment evaluated the web application at **{url}** "
        f"(site: {name}, permission: {site['permission']}) against known "
        "CVE/component advisories, security-configuration baselines, and "
        "detection-only injection probes.",
        "",
        f"**Overall risk rating: {risk.upper()}** — {found} finding(s) "
        f"({critical} critical, {high} high).",
    ]
    if top:
        lines += ["", "Highest-priority issues:" ]
        lines += [f"- {t}" for t in top]
    if agent is not None:
        verdict, confidence, _np, rationale, model = agent
        lines += ["", f"The AI triage agent assessed the component findings "
                     f"as **{verdict}** (confidence {float(confidence):.2f}) "
                     f"using {model}.", f"> {rationale}"]
    lines += ["", "Prioritize remediation of all Critical and High findings; "
                  "the full prioritized roadmap is in Section 8."]
    return "\n".join(lines)


# ------------------------------------------------------------------- MD
def _finding_md(f: dict) -> list[str]:
    sev = f["severity"]
    cvss = f"{f['cvss_score']:.1f}" if f.get("cvss_score") is not None else "n/a"
    lines = [f"### {f['vid']}: {f['title']}", ""]
    lines.append(f"**Severity:** {sev} (CVSS {cvss})  ")
    meta = []
    if f.get("cvss_vector"):
        meta.append(f"CVSS Vector: `{f['cvss_vector']}`")
    if f.get("cwe"):
        meta.append(f"CWE: {f['cwe']}")
    if f.get("owasp"):
        meta.append(f"OWASP: {f['owasp']}")
    meta.append(f"Source: {f['source']}")
    lines.append(" | ".join(meta))
    lines += ["", f"**Description:** {f['description']}", ""]
    if f.get("impact"):
        lines += [f"**Impact:** {f['impact']}", ""]
    if f.get("evidence"):
        lines += [f"**Evidence:** {f['evidence']}", ""]
    lines += [f"**Remediation:** {f['remediation']}", ""]
    if f.get("references"):
        lines += [f"**References:** {f['references']}", ""]
    lines.append("---")
    return lines


def _render_md(site: dict, day: str, generated: str, findings: list[dict],
               agent, fps: list) -> str:
    name, url, permission = site["name"], site["url"], site["permission"]
    risk = _overall_risk(findings)
    dist = _distribution(findings)
    owasp = _owasp_distribution(findings)
    L: list[str] = []
    L += [
        "# Vulnerability Assessment Report",
        "",
        f"**Target:** {name} — {url}",
        f"**Date:** {day}",
        "**Prepared by:** CVE Hunter (automated assessment engine)",
        "**Classification:** CONFIDENTIAL — intended solely for the named target owner",
        "",
        "## 1. Executive Summary",
        "",
        _exec_summary(site, findings, agent),
        "",
        "## 2. Risk Summary",
        "",
        f"**Overall Risk Rating: {risk.upper()}**",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        L.append(f"| {sev} | {dist.get(sev, 0)} |")
    if owasp:
        L += ["", "**OWASP Top 10 (2021) exposure:**", "",
              "| Category | Findings |", "|---|---|"]
        L += [f"| {cat} | {n} |" for cat, n in owasp]
    L += ["", "## 3. Findings", ""]
    found = [f for f in findings if f.get("status") == "found"]
    if not found:
        L += ["No security findings were identified in this assessment.", ""]
    for f in findings:
        if f.get("status") != "found":
            continue
        L += _finding_md(f)
        L += [""]
    L += ["## 4. AI Triage (Agent)", ""]
    if agent is not None:
        verdict, confidence, next_probe, rationale, model = agent
        L += [f"- Verdict: **{verdict}** (confidence {float(confidence):.2f})",
              f"- Next probe: {next_probe}",
              f"- Rationale: {rationale}",
              f"- Model: {model}", ""]
    else:
        L += ["- (no agent run recorded)", ""]
    if fps:
        L += ["## 5. Component Fingerprint", ""]
        for tech, version, _e in fps:
            L.append(f"- {tech}: {version or 'unknown'}")
        L.append("")
    L += [
        "## 6. Methodology",
        "",
        "- **Reconnaissance & fingerprinting:** passive/active safe probes to "
        "identify technology and versions.",
        "- **CVE / component matching:** detected versions matched against a "
        "curated CVE cache (NVD-style advisories + KEV).",
        "- **Security-configuration baseline:** HTTP security headers, cookie "
        "flags, CORS, information disclosure, error handling, TLS.",
        "- **Injection detection (full permission only):** detection-only "
        "probes for SQLi, reflected XSS, and OS command injection. "
        "**No exploitation, data extraction, or state change was performed.**",
        "- **AI triage:** a local reasoning model assessed the component "
        "findings for applicability and confidence.",
        "",
        "## 7. Scope & Rules of Engagement",
        "",
        f"- Permission level: **{permission}** "
        "(safe = passive only; full = bounded active detection).",
        "- In scope: the single target URL above and its HTTP responses.",
        "- **Out of scope / NOT performed:** full exploitation, data "
        "exfiltration, post-exploitation (pivot/C2/lateral movement), "
        "social engineering, DoS, and physical attacks.",
        "",
        "## 8. Remediation Roadmap (prioritized)",
        "",
    ]
    pri = [f for f in found if _sev_rank(f["severity"]) <= 3]
    if not pri:
        L.append("- No remediation required; re-scan periodically.")
    for f in pri:
        L.append(f"- **[{f['severity']}]** {f['vid']} {f['title']} — {f['remediation']}")
    L += [
        "",
        "---",
        f"*Generated by CVE Hunter at {generated}. This report is confidential "
        "and intended solely for the named target owner. Findings are "
        "detection-level and should be confirmed by a qualified security "
        "professional before remediation priority decisions.*",
    ]
    return "\n".join(L) + "\n"


# ------------------------------------------------------------------ HTML
_CSS = """
:root{--ink:#1a1f2b;--mut:#5b6473;--line:#e4e8ef;--bg:#f6f8fb;--card:#fff;
--crit:#c0392b;--high:#d35400;--med:#b8860b;--low:#2471a3;--info:#5b6473;
--ok:#1e7e34;}
*{box-sizing:border-box}
body{font:15px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;
color:var(--ink);margin:0;background:var(--bg);}
.wrap{max-width:860px;margin:0 auto;padding:32px 28px 64px;}
header.rep{border-bottom:3px solid var(--ink);padding-bottom:18px;margin-bottom:26px;}
h1{font-size:26px;margin:0 0 6px;letter-spacing:.2px}
.meta{color:var(--mut);font-size:13.5px;display:flex;flex-wrap:wrap;gap:6px 18px}
.tag{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;
font-weight:600;letter-spacing:.4px}
.risk{font-size:13px;font-weight:700;padding:4px 12px;border-radius:6px;color:#fff}
h2{font-size:18px;margin:30px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
table{border-collapse:collapse;width:100%;margin:10px 0}
th,td{border:1px solid var(--line);padding:7px 11px;text-align:left;font-size:14px}
th{background:#eef2f7;font-weight:600}
.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--info);
border-radius:8px;padding:16px 18px;margin:14px 0;box-shadow:0 1px 2px rgba(16,24,40,.04)}
.finding.critical{border-left-color:var(--crit)}
.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--med)}
.finding.low{border-left-color:var(--low)}
.finding .fh{display:flex;justify-content:space-between;align-items:center;gap:10px}
.finding h3{font-size:16px;margin:0}
.kv{margin:9px 0;font-size:14px}
.kv b{color:var(--mut);font-weight:600;display:inline-block;min-width:118px}
code{background:#eef2f7;padding:1px 6px;border-radius:4px;font-size:12.5px}
.badge{font-size:12px;font-weight:700;padding:2px 10px;border-radius:5px;color:#fff}
.foot{margin-top:34px;padding-top:16px;border-top:1px solid var(--line);
color:var(--mut);font-size:12.5px}
ul{margin:6px 0;padding-left:20px}
li{margin:3px 0}
blockquote{margin:8px 0;padding:8px 14px;border-left:3px solid var(--line);
color:var(--mut);background:#f2f5f9;font-size:13.5px}
@media print{body{background:#fff}.wrap{padding:0}
.finding{break-inside:avoid;box-shadow:none}}
"""

_SEVCOLOR = {"Critical": "var(--crit)", "High": "var(--high)",
             "Medium": "var(--med)", "Low": "var(--low)", "Info": "var(--info)"}


def _e(s) -> str:
    return html.escape(str(s if s is not None else ""))


def _render_html(site: dict, day: str, generated: str, findings: list[dict],
                 agent, fps: list) -> str:
    name, url, permission = site["name"], site["url"], site["permission"]
    risk = _overall_risk(findings)
    dist = _distribution(findings)
    owasp = _owasp_distribution(findings)
    found = [f for f in findings if f.get("status") == "found"]

    def badge(sev: str) -> str:
        c = _SEVCOLOR.get(_norm_sev(sev), "var(--info)")
        return f'<span class="badge" style="background:{c}">{_e(_norm_sev(sev))}</span>'

    h: list[str] = []
    h.append("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
    h.append(f"<meta name='viewport' content='width=device-width,initial-scale=1'>")
    h.append(f"<title>Vulnerability Assessment — {_e(name)}</title>")
    h.append(f"<style>{_CSS}</style></head><body><div class='wrap'>")

    # header
    rc = {"Critical": "var(--crit)", "High": "var(--high)", "Medium": "var(--med)",
          "Low": "var(--low)", "Info": "var(--info)"}.get(risk, "var(--info)")
    h.append("<header class='rep'>")
    h.append("<h1>Vulnerability Assessment Report</h1>")
    h.append(f"<div class='meta'><span>Target: <b>{_e(name)}</b> ({_e(url)})</span>"
             f"<span>Date: {_e(day)}</span>"
             f"<span>Prepared by: CVE Hunter</span>"
             f"<span>Classification: CONFIDENTIAL</span></div>")
    h.append(f"<div style='margin-top:12px'><span class='risk' "
             f"style='background:{rc}'>Overall Risk: {risk.upper()}</span> "
             f"&nbsp; <span class='tag'>Findings: {len(found)}</span> "
             f"<span class='tag'>Permission: {_e(permission)}</span></div>")
    h.append("</header>")

    # 1 exec summary
    h.append("<h2>1. Executive Summary</h2>")
    h.append(_exec_summary_html(site, findings, agent))

    # 2 risk summary
    h.append("<h2>2. Risk Summary</h2>")
    h.append("<table><tr><th>Severity</th><th>Count</th></tr>")
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        h.append(f"<tr><td>{sev}</td><td>{dist.get(sev, 0)}</td></tr>")
    h.append("</table>")
    if owasp:
        h.append("<p><b>OWASP Top 10 (2021) exposure:</b></p>")
        h.append("<table><tr><th>Category</th><th>Findings</th></tr>")
        for cat, n in owasp:
            h.append(f"<tr><td>{_e(cat)}</td><td>{n}</td></tr>")
        h.append("</table>")

    # 3 findings
    h.append("<h2>3. Findings</h2>")
    if not found:
        h.append("<p>No security findings were identified in this assessment.</p>")
    for f in found:
        sev = _norm_sev(f["severity"])
        cls = sev.lower()
        cvss = f"{f['cvss_score']:.1f}" if f.get("cvss_score") is not None else "n/a"
        h.append(f"<div class='finding {cls}'>")
        h.append("<div class='fh'><h3>{}</h3>{}</div>".format(
            _e(f["vid"] + " " + f["title"]), badge(sev)))
        meta = []
        if f.get("cvss_vector"):
            meta.append(f"CVSS Vector: <code>{_e(f['cvss_vector'])}</code>")
        if f.get("cwe"):
            meta.append(f"CWE: {_e(f['cwe'])}")
        if f.get("owasp"):
            meta.append(f"OWASP: {_e(f['owasp'])}")
        meta.append(f"Source: {_e(f['source'])}")
        h.append("<div class='kv'><b>Severity</b>{} (CVSS {})</div>".format(sev, cvss))
        h.append("<div class='kv'><b>Classification</b>{}</div>".format(
            " &nbsp;·&nbsp; ".join(meta)))
        if f.get("description"):
            h.append("<div class='kv'><b>Description</b>{}</div>".format(_e(f["description"])))
        if f.get("impact"):
            h.append("<div class='kv'><b>Impact</b>{}</div>".format(_e(f["impact"])))
        if f.get("evidence"):
            h.append("<div class='kv'><b>Evidence</b><code>{}</code></div>".format(
                _e(f["evidence"])))
        if f.get("remediation"):
            h.append("<div class='kv'><b>Remediation</b>{}</div>".format(_e(f["remediation"])))
        if f.get("references"):
            h.append("<div class='kv'><b>References</b>{}</div>".format(_e(f["references"])))
        h.append("</div>")

    # 4 agent
    h.append("<h2>4. AI Triage (Agent)</h2>")
    if agent is not None:
        verdict, confidence, next_probe, rationale, model = agent
        h.append(f"<ul><li>Verdict: <b>{_e(verdict)}</b> "
                 f"(confidence {float(confidence):.2f})</li>"
                 f"<li>Next probe: {_e(next_probe)}</li>"
                 f"<li>Model: {_e(model)}</li></ul>")
        h.append(f"<blockquote>{_e(rationale)}</blockquote>")
    else:
        h.append("<p>(no agent run recorded)</p>")

    # 5 fingerprint
    if fps:
        h.append("<h2>5. Component Fingerprint</h2><ul>")
        for tech, version, _evid in fps:
            h.append(f"<li>{_e(tech)}: {_e(version or 'unknown')}</li>")
        h.append("</ul>")

    # 6 methodology
    h.append("<h2>6. Methodology</h2><ul>")
    for m in (
        "Reconnaissance & fingerprinting (safe probes).",
        "CVE / component matching against a curated advisory cache.",
        "Security-configuration baseline (headers, cookies, CORS, disclosure, TLS).",
        "Detection-only injection probes (SQLi/XSS/cmd-inj) — full permission only. "
        "<b>No exploitation or state change.</b>",
        "AI triage of component findings (local reasoning model).",
    ):
        h.append(f"<li>{m}</li>")
    h.append("</ul>")

    # 7 scope
    h.append("<h2>7. Scope &amp; Rules of Engagement</h2><ul>")
    h.append(f"<li>Permission level: <b>{_e(permission)}</b>.</li>")
    h.append(f"<li>In scope: the target URL {_e(url)} and its HTTP responses.</li>")
    h.append("<li><b>Out of scope / NOT performed:</b> exploitation, data "
             "exfiltration, post-exploitation, social engineering, DoS.</li>")
    h.append("</ul>")

    # 8 roadmap
    h.append("<h2>8. Remediation Roadmap (prioritized)</h2>")
    pri = [f for f in found if _sev_rank(f["severity"]) <= 3]
    if not pri:
        h.append("<p>No remediation required; re-scan periodically.</p>")
    else:
        h.append("<ul>")
        for f in pri:
            h.append(f"<li><b>[{_e(_norm_sev(f['severity']))}]</b> "
                     f"{_e(f['vid'])} {_e(f['title'])} — {_e(f['remediation'])}</li>")
        h.append("</ul>")

    h.append("<div class='foot'>Generated by CVE Hunter at {}. This report is "
             "confidential and intended solely for the named target owner. "
             "Findings are detection-level and should be confirmed by a "
             "qualified security professional before remediation priority "
             "decisions.</div>".format(_e(generated)))
    h.append("</div></body></html>")
    return "".join(h)


def _exec_summary_html(site: dict, findings: list[dict], agent) -> str:
    risk = _overall_risk(findings)
    dist = _distribution(findings)
    found = sum(dist.values())
    top = [f["title"] for f in findings
           if f.get("status") == "found" and _sev_rank(f["severity"]) <= 1][:3]
    h = [f"<p>This assessment evaluated the web application at <b>{_e(site['url'])}</b> "
         f"against known CVE/component advisories, security-configuration baselines, "
         f"and detection-only injection probes.</p>"]
    h.append(f"<p><b>Overall risk rating: {risk.upper()}</b> — {found} finding(s) "
             f"({dist.get('Critical',0)} critical, {dist.get('High',0)} high).</p>")
    if top:
        h.append("<p><b>Highest-priority issues:</b></p><ul>")
        h += [f"<li>{_e(t)}</li>" for t in top]
        h.append("</ul>")
    if agent is not None:
        verdict, confidence, _np, rationale, model = agent
        h.append(f"<p>The AI triage agent assessed the component findings as "
                 f"<b>{_e(verdict)}</b> (confidence {float(confidence):.2f}) using "
                 f"{_e(model)}.</p>")
        h.append(f"<blockquote>{_e(rationale)}</blockquote>")
    h.append("<p>Prioritize remediation of all Critical and High findings; the full "
             "prioritized roadmap is in Section 8.</p>")
    return "".join(h)


# --------------------------------------------------------------------- run
def run_proreport(site: dict) -> int:
    """Write the professional report (``<slug>_pro.md`` + ``<slug>_pro.html``).

    Read-only w.r.t. all state tables; writes exactly the two output files and
    one ``audit_log`` row (``action='proreport'``). Exit 0 written, 1 no
    fingerprints. No tracebacks (F15).
    """
    name = str(site.get("name") or "")
    conn = db.connect()
    try:
        data = report._load(conn, name)
        if not data["fps"]:
            print(f"NO FINGERPRINTS for {name}", flush=True)
            db.log_action("proreport", target=name, result="no_fingerprints",
                          detail="fingerprints=0")
            return 1
        findings = _unified_findings(conn, site)
        agent = data["agent"]
        fps = data["fps"]
        day = report.today()
        generated = utc_now_iso()
        slug = report.slugify(name)
        out_dir = paths.home_dir() / "reports" / day
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{slug}_pro.md").write_text(
            _render_md(site, day, generated, findings, agent, fps), encoding="utf-8")
        (out_dir / f"{slug}_pro.html").write_text(
            _render_html(site, day, generated, findings, agent, fps), encoding="utf-8")
        print(f"PROREPORT {name}: day={day} md={slug}_pro.md html={slug}_pro.html",
              flush=True)
        db.log_action("proreport", target=name, result="written",
                      detail=f"day={day} slug={slug} findings={len(findings)}")
        return 0
    finally:
        conn.close()


__all__ = ["run_proreport"]
