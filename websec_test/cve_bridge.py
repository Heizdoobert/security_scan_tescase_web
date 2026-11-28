"""CVE Hunter bridge — runs the cve_hunter pipeline from the websec_test CLI."""
import sys

def run_cve(ref: str) -> None:
    from cve_hunter.cli import main as cve_main
    argv = ["scan-all"] if ref == "scan-all" else ["scan", "--site", ref]
    sys.exit(cve_main(argv))
