"""
DevSecOps Pipeline Security Scanner — Entry Point
==================================================

Usage:
    python scan.py --data ../dataset --output report.md

Loads scan targets, runs all security scanners, aggregates findings,
and generates a prioritised report.
"""

import argparse
import os

from devsecops import (
    load_scan_targets,
    run_scanners,
    aggregate_findings,
    generate_report,
)


def main():
    parser = argparse.ArgumentParser(
        description="DevSecOps Pipeline Security Scanner",
    )
    parser.add_argument(
        "--data",
        default=os.path.join(os.path.dirname(__file__), "..", "dataset"),
        help="Path to the dataset directory containing CSVs",
    )
    parser.add_argument(
        "--output",
        default="security_report.md",
        help="Output path for the generated report",
    )
    args = parser.parse_args()

    data_dir = os.path.abspath(args.data)

    print("Loading scan data...")
    targets, vulns, deps = load_scan_targets(
        targets_path=os.path.join(data_dir, "scan_targets.csv"),
        vulns_path=os.path.join(data_dir, "vulnerabilities.csv"),
        deps_path=os.path.join(data_dir, "dependencies.csv"),
    )
    print(f"  Loaded {len(targets)} targets, {len(vulns)} vulns, {len(deps)} deps")

    print("Running scanners...")
    raw_findings = run_scanners(targets, vulns, deps)
    print(f"  Found {len(raw_findings)} raw findings")

    print("Aggregating findings...")
    findings = aggregate_findings(raw_findings)
    print(f"  {len(findings)} findings after aggregation")

    print("Generating report...")
    report_path = generate_report(findings, args.output)
    print(f"  Report written to {report_path}")

    print("Done.")


if __name__ == "__main__":
    main()
