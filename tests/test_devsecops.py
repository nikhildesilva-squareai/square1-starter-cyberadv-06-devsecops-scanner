"""Tests for the DevSecOps Pipeline Security Scanner."""

import csv
import os
import tempfile

from devsecops.loader import load_scan_targets
from devsecops.scanners import run_scanners
from devsecops.aggregator import aggregate_findings


# ---- helpers ---------------------------------------------------------------

def _write_csv(path, fieldnames, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def _make_tiny_dataset(tmp_dir):
    """Create minimal CSVs for unit testing."""
    targets_path = os.path.join(tmp_dir, "scan_targets.csv")
    vulns_path = os.path.join(tmp_dir, "vulnerabilities.csv")
    deps_path = os.path.join(tmp_dir, "dependencies.csv")

    _write_csv(targets_path,
               ["target_id", "file_path", "file_type", "repo_name",
                "last_commit_date", "line_count"],
               [
                   {"target_id": "TGT-0001", "file_path": "src/config.py",
                    "file_type": "python", "repo_name": "auth-service",
                    "last_commit_date": "2025-06-01", "line_count": "80"},
               ])

    _write_csv(vulns_path,
               ["vuln_id", "target_id", "line_number", "vuln_type",
                "severity", "cwe_id", "code_snippet", "description",
                "remediation"],
               [
                   {"vuln_id": "VULN-0001", "target_id": "TGT-0001",
                    "line_number": "12", "vuln_type": "hardcoded_secret",
                    "severity": "critical", "cwe_id": "CWE-798",
                    "code_snippet": 'API_KEY = "FAKE_KEY_sq1_test123"',
                    "description": "Hardcoded API key",
                    "remediation": "Move to env var"},
               ])

    _write_csv(deps_path,
               ["dep_id", "repo_name", "package_name", "current_version",
                "latest_version", "has_known_cve", "cve_id", "cvss_score"],
               [
                   {"dep_id": "DEP-0001", "repo_name": "auth-service",
                    "package_name": "requests", "current_version": "2.18.0",
                    "latest_version": "2.32.3", "has_known_cve": "true",
                    "cve_id": "CVE-2025-30142", "cvss_score": "7.5"},
               ])

    return targets_path, vulns_path, deps_path


# ---- tests -----------------------------------------------------------------

def test_load_scan_targets_returns_data():
    """Loader should return non-empty results for each CSV."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        t_path, v_path, d_path = _make_tiny_dataset(tmp_dir)

        targets, vulns, deps = load_scan_targets(t_path, v_path, d_path)

        assert len(targets) > 0, "targets must not be empty"
        assert len(vulns) > 0, "vulns must not be empty"
        assert len(deps) > 0, "deps must not be empty"


def test_scanners_detect_hardcoded_secret():
    """Scanner should detect at least one hardcoded-secret finding."""
    with tempfile.TemporaryDirectory() as tmp_dir:
        t_path, v_path, d_path = _make_tiny_dataset(tmp_dir)

        targets, vulns, deps = load_scan_targets(t_path, v_path, d_path)
        findings = run_scanners(targets, vulns, deps)

        secret_findings = [
            f for f in findings if f.get("vuln_type") == "hardcoded_secret"
        ]
        assert len(secret_findings) >= 1, (
            "Scanner must detect the planted hardcoded secret"
        )


def test_findings_map_to_cwe():
    """Every aggregated finding must include a 'cwe_id' key."""
    sample_findings = [
        {
            "target_id": "TGT-0001",
            "vuln_type": "hardcoded_secret",
            "severity": "critical",
            "code_snippet": 'API_KEY = "FAKE_KEY_sq1_test123"',
            "description": "Hardcoded API key",
        },
        {
            "target_id": "TGT-0001",
            "vuln_type": "sql_injection",
            "severity": "critical",
            "code_snippet": 'query = f"SELECT * FROM users WHERE id={uid}"',
            "description": "SQL injection",
        },
    ]

    aggregated = aggregate_findings(sample_findings)

    for finding in aggregated:
        assert "cwe_id" in finding, (
            f"Finding missing 'cwe_id': {finding}"
        )
        assert finding["cwe_id"].startswith("CWE-"), (
            f"Invalid CWE format: {finding['cwe_id']}"
        )
