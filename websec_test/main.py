"""CLI entry point for Web Security Test tool."""
import argparse
import sys
import time

from websec_test.client.session import SessionClient
from websec_test.results.collector import ResultCollector
from websec_test.results.models import TestStatus
from websec_test.results.reporter import Reporter
from websec_test.engine import Sequence, ModuleAdapter, Blackboard, CheckTreeBuilder
from websec_test.cve_bridge import run_cve

# Module registry — dynamically discovered from websec_test/modules/
from websec_test.engine.loader import discover_modules
from websec_test.discovery.crawler import PlaywrightCrawler

ALL_MODULES, MODULE_FACTORIES, SHORT_NAME_MAP = discover_modules()
ALL_MODULES = sorted(set(ALL_MODULES) | set(SHORT_NAME_MAP.keys()))


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Web Security Testing CLI — automated security checks for web applications",
        epilog="Manage local case files with websec-test case --help."
    )
    parser.add_argument("--target", help="Target URL (e.g. http://localhost:8080/app)")
    parser.add_argument("--auth", help="Credentials in user:pass format for authenticated tests")
    parser.add_argument("--modules", nargs="+", choices=ALL_MODULES,
                        help="Specific modules to run (default: all)")
    parser.add_argument("--scope", choices=["quick", "full", "api"],
                        help="Quick (headers/cookies/ssl), full (all), or API-focused modules")
    parser.add_argument("--all", action="store_true", help="Run all test modules")
    parser.add_argument("--output", default="./reports", help="Output directory for JSON reports")
    parser.add_argument("--timeout", type=int, default=10, help="Per-request timeout in seconds")
    parser.add_argument("--check", help="Run a single check (format: module/check_name, "
                        "e.g. configuration.headers/check_strict_transport_security)")
    parser.add_argument("--discover", action="store_true",
                        help="Run discovery only — show endpoints and checks without testing")
    parser.add_argument("-v", "--verbose", action="store_true", help="Increase output verbosity")
    parser.add_argument("--secops", nargs="?", const=".", default=None,
                        help="Run SAST/dependency/compliance scan on a project directory")
    parser.add_argument("--cve", nargs="?", const="scan-all",
                        default=None, help="Run CVE Hunter: --cve <site> (one site) or bare "
                        "--cve (scan-all)")
    parser.add_argument("--dashboard", action="store_true",
                        help="Generate HTML dashboard report")
    parser.add_argument("--open", action="store_true",
                        help="Open HTML dashboard in browser (implies --dashboard)")
    args = parser.parse_args(argv)
    if args.all:
        args.modules = ALL_MODULES
    if args.scope == "quick":
        args.modules = [m for m in ALL_MODULES if m.startswith(("configuration.", "injection.sqli"))]
    elif args.scope == "api":
        args.modules = [m for m in ALL_MODULES if m.startswith(("authentication.", "injection."))]
    elif args.scope == "full":
        args.modules = ALL_MODULES
    return args





def run(args):
    """Execute the security test suite."""
    target = args.target.rstrip("/")

    # Validate target reachability
    print(f"\n[*] Testing target: {target}")
    try:
        import requests
        resp = requests.get(target, timeout=args.timeout)
        print(f"[+] Target reachable (HTTP {resp.status_code})")
    except requests.RequestException as e:
        print(f"[!] Target unreachable: {e}")
        sys.exit(1)

    # Initialize client
    client = SessionClient(target, timeout=args.timeout)

    # Run selected modules via Behavior Tree engine
    collector = ResultCollector()
    modules_to_run = args.modules or ALL_MODULES
    start = time.time()

    # Build module registry from discovered factories
    modules_to_run = [SHORT_NAME_MAP.get(m, m) for m in modules_to_run]

    def _make_module(name: str) -> object:
        cls = MODULE_FACTORIES[name]
        if name == "auth":
            return cls(credentials=args.auth, target=target)
        return cls()

    module_map = {
        name: _make_module(name)
        for name in modules_to_run
        if name in MODULE_FACTORIES
    }

    # Build and execute Behavior Tree
    blackboard = Blackboard(client=client, target=target)

    # Global Discovery
    print("[*] Running Global Discovery...")
    crawler = PlaywrightCrawler(target)
    discovered_endpoints = crawler.crawl()
    print(f"[+] Discovered {len(discovered_endpoints)} endpoints/forms.")

    if args.discover:
        for ep in discovered_endpoints:
            print(f"  {ep.method} {ep.url}")
        sys.exit(0)

    if args.check:
        if "/" not in args.check:
            print("[!] --check must be in format: module/check_name "
                  "(e.g. configuration.headers/check_strict_transport_security)")
            sys.exit(1)
        module_name, check_name = args.check.split("/", 1)
        module_name = SHORT_NAME_MAP.get(module_name, module_name)
        if module_name not in MODULE_FACTORIES:
            print(f"[!] Unknown module: {module_name}")
            sys.exit(1)
        cls = MODULE_FACTORIES[module_name]
        mod = cls(credentials=args.auth, target=target) if module_name == "auth" else cls()
        endpoints = discovered_endpoints
        results = mod.test(client, target, endpoints)
        matching = [r for r in (results or []) if r.test_name == check_name]
        if not matching:
            print(f"[!] No result for check '{check_name}' in module '{module_name}'")
            sys.exit(1)
        for r in matching:
            blackboard.add_result(r)
        print(f"[*] Running single check: {args.check}")

    else:
        children = []
        for name, mod in module_map.items():
            eps = discovered_endpoints
            check_methods = [m for m in dir(mod) if m.startswith("check_")]
            if check_methods:
                children.append(CheckTreeBuilder.build(mod, name, eps))
            else:
                children.append(ModuleAdapter(name, mod))
        root = Sequence("scan", children=children)
        root.tick(blackboard)

    for r in blackboard.results:
        collector.add(r)

    duration = time.time() - start

    # Report
    reporter = Reporter(collector, target=target, duration=duration)
    reporter.to_terminal()

    json_path = reporter.to_json(args.output)
    print(f"\n[*] JSON report saved to: {json_path}")

    if args.dashboard or args.open:
        dash_path = reporter.to_dashboard(args.output, open_browser=args.open)
        print(f"[*] Dashboard saved to: {dash_path}")

    # Exit code: non-zero if any FAIL or ERROR
    fail_count = collector.by_status.get(TestStatus.FAIL, 0)
    error_count = collector.by_status.get(TestStatus.ERROR, 0)
    sys.exit(1 if (fail_count + error_count) > 0 else 0)


def run_secops(project_path: str):
    """Run the Senior SecOps toolkit: SAST scan + dependency assessment + compliance check."""
    from websec_test.security.scanner import SecurityScanner
    from websec_test.security.assessor import VulnerabilityAssessor
    from websec_test.security.checker import ComplianceChecker
    import os.path

    resolved = os.path.abspath(project_path)
    print(f"\n{'='*60}")
    print(f"  Senior SecOps Toolkit — {resolved}")
    print(f"{'='*60}")

    # ── Phase 1: SAST scan ──
    print(f"\n{'='*60}")
    print("  Phase 1: SAST Security Scan")
    print(f"{'='*60}")
    scanner = SecurityScanner(resolved, min_severity="high")
    findings = scanner.scan()
    if not findings:
        print("  [PASS] No high-severity findings")
    else:
        for f in findings:
            print(f"  [{f.severity.upper()}] {f.file_path}:{f.line_number}")
            print(f"         {f.category}: {f.evidence[:100]}")
    print(f"  Summary: {len(findings)} findings"
          f"  (critical={sum(1 for x in findings if x.severity=='critical')},"
          f" high={sum(1 for x in findings if x.severity=='high')})")
    scan_code = SecurityScanner.exit_code(findings)

    # ── Phase 2: Dependency assessment ──
    print(f"\n{'='*60}")
    print("  Phase 2: Dependency Vulnerability Assessment")
    print(f"{'='*60}")
    assessor = VulnerabilityAssessor(resolved, min_severity="high")
    dep_result = assessor.assess()
    if dep_result.count == 0:
        print("  [PASS] No vulnerabilities detected")
    else:
        for v in dep_result.vulnerabilities:
            print(f"  [{v.cve_id}] {v.package} {v.installed_version} (CVSS {v.cvss_score})")
            print(f"         {v.description}")
    print(f"  Risk score: {dep_result.risk_score:.1f}/100"
          f"  |  {dep_result.count} total"
          f"  (critical={dep_result.critical_count}, high={dep_result.high_count})")
    dep_code = VulnerabilityAssessor.exit_code(dep_result)

    # ── Phase 3: Compliance check ──
    print(f"\n{'='*60}")
    print("  Phase 3: Compliance Framework Check")
    print(f"{'='*60}")
    checker = ComplianceChecker(resolved)
    comp_result = checker.check()
    for fw in comp_result.frameworks:
        status = "PASS" if fw.score_pct >= 90 else ("WARN" if fw.score_pct >= 50 else "FAIL")
        print(f"  [{status}] {fw.framework.upper()}: {fw.score_pct:.0f}%"
              f" ({fw.passed_count}/{fw.total} controls passed)")
        for c in fw.controls:
            if not c.passed:
                print(f"         FAIL: {c.control_id} — {c.name}")
    print(f"  Overall: {comp_result.overall_score:.0f}%"
          f"  |  Worst: {comp_result.worst_framework}")
    comp_code = ComplianceChecker.exit_code(comp_result)

    # ── Final verdict ───────────────────────────────────────────────
    exit_codes = [scan_code, dep_code, comp_code]
    final_code = max(exit_codes)
    labels = {0: "PASS", 1: "WARN", 2: "FAIL"}
    print(f"\n{'='*60}")
    print(f"  Final verdict: {labels[final_code]}"
          f"  |  SAST: {labels[scan_code]}"
          f"  |  Deps: {labels[dep_code]}"
          f"  |  Compliance: {labels[comp_code]}")
    print(f"{'='*60}\n")
    sys.exit(final_code)


def main():
    if sys.argv[1:2] == ["case"]:
        from websec_test.case_cli import run_case
        return run_case(sys.argv[2:])
    args = parse_args()
    if args.secops is not None:
        run_secops(args.secops)
    elif args.cve is not None:
        run_cve(args.cve)
    elif args.target:
        run(args)
    else:
        print("[!] Specify --target <URL> for web testing or --secops [dir] for SAST scan")
        sys.exit(1)


if __name__ == "__main__":
    main()
