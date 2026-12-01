"""CLI entrypoint for DPDP Act Compliance Scanner."""

from __future__ import annotations

import argparse
from pathlib import Path

from .orchestrator import scan_target
from .report_generator import generate_json_report, generate_pdf_report


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="dpdp-scan",
        description="PRIVESCAN | Intelligent Data Privacy & PII Scanner (DPDP Act 2023)",
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=str(Path(__file__).resolve().parent.parent / "sample_startup_repo"),
        help="Local folder path OR public GitHub repo URL (https://github.com/owner/repo)",
    )
    parser.add_argument("--json-out", help="Optional path to write JSON audit report")
    parser.add_argument("--pdf-out", help="Optional path to write PDF audit report")
    args = parser.parse_args()

    report = scan_target(args.target)
    s = report.summary()

    print("=" * 64)
    print("PRIVESCAN | Intelligent Data Privacy & PII Scanner")
    print("=" * 64)
    print(f"Target           : {s['target_path']}")
    print(f"Compliance Score : {s['compliance_score']}/100 (Risk: {s['risk_level']})")
    print(f"Assets Scanned   : {s['files_scanned']} files, {s['databases_scanned']} DBs, {s['logs_scanned']} logs")
    print(f"PII Findings     : {s['total_pii_findings']} -> {s['pii_breakdown']}")
    print(f"Leak / Egress    : {s['total_leak_findings']}")
    print(f"Consent Gaps     : {s['consent_gaps_failed']} failed")
    print(f"Retention Gaps   : {s['retention_gaps_failed']} failed")
    print("=" * 64)

    if args.json_out:
        generate_json_report(report, args.json_out)
        print(f"JSON report written to: {args.json_out}")
    if args.pdf_out:
        generate_pdf_report(report, args.pdf_out)
        print(f"PDF report written to : {args.pdf_out}")


if __name__ == "__main__":
    main()
