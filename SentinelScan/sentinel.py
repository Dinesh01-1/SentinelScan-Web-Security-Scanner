#!/usr/bin/env python3
import argparse
from pathlib import Path

from sentinelscan.scanner import scan
from sentinelscan.reporter import write_reports

BANNER = r"""
╔══════════════════════════════════════╗
║          SENTINELSCAN v1.0           ║
║      Web Security Assessment Tool    ║
╚══════════════════════════════════════╝
"""

def main():
    parser = argparse.ArgumentParser(
        description="SentinelScan - passive web security assessment tool"
    )
    parser.add_argument("--url", required=True, help="Authorized target URL")
    parser.add_argument(
        "--output", default="reports",
        help="Directory for generated reports"
    )
    args = parser.parse_args()

    print(BANNER)
    print(f"Target: {args.url}")
    print("\n[*] Sending a single authorized HTTP request and performing passive checks...")

    try:
        response, findings, summary = scan(args.url)
    except Exception as exc:
        print(f"\n[!] Scan failed: {exc}")
        raise SystemExit(1)

    print(f"[+] HTTP {response.status_code}")
    print(f"[+] Final URL: {response.url}")
    print("\nSecurity Findings")
    print("-----------------")

    for finding in findings:
        marker = "!" if finding.severity != "INFO" else "-"
        print(f"[{marker}] {finding.severity:<8} {finding.name}")

    print("\nRisk Summary")
    print("------------")
    for severity, count in summary["counts"].items():
        print(f"{severity:<8}: {count}")
    print(f"Overall : {summary['rating']} ({summary['score']}/10)")

    json_path, html_path = write_reports(
        args.output, args.url, findings, summary
    )
    print(f"\n[+] JSON report: {Path(json_path)}")
    print(f"[+] HTML report: {Path(html_path)}")

if __name__ == "__main__":
    main()
