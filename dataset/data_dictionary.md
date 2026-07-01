# Data Dictionary — P06 DevSecOps Pipeline Security Scanner

All data is **synthetic and Square 1-owned**. Generated for educational use only.

---

## scan_targets.csv

Represents files across multiple repositories that a DevSecOps scanner would analyse in a CI/CD pipeline.

| Column             | Type    | Description                                                        |
|--------------------|---------|--------------------------------------------------------------------|
| `target_id`        | string  | Unique identifier (TGT-XXXX)                                      |
| `file_path`        | string  | Relative file path within the repository                           |
| `file_type`        | string  | Language/format: python, javascript, yaml, dockerfile, terraform, json, env |
| `repo_name`        | string  | Repository the file belongs to                                     |
| `last_commit_date` | date    | Date of most recent commit touching this file (YYYY-MM-DD)         |
| `line_count`       | integer | Total lines in the file                                            |

---

## vulnerabilities.csv

Security findings planted across scan targets. Each row maps to a specific CWE (Common Weakness Enumeration) — correctly mapping findings to CWEs is a core challenge of this project.

| Column         | Type    | Description                                                        |
|----------------|---------|--------------------------------------------------------------------|
| `vuln_id`      | string  | Unique identifier (VULN-XXXX)                                     |
| `target_id`    | string  | Foreign key to scan_targets.csv                                    |
| `line_number`  | integer | Line number where the vulnerability appears                        |
| `vuln_type`    | string  | Category: hardcoded_secret, insecure_dependency, dockerfile_root, iac_public_access, sql_injection, xss, path_traversal, insecure_crypto, missing_auth, debug_enabled |
| `severity`     | string  | Risk level: critical, high, medium, low                            |
| `cwe_id`       | string  | CWE reference (e.g. CWE-798, CWE-89)                              |
| `code_snippet` | string  | The vulnerable code fragment                                       |
| `description`  | string  | Human-readable explanation of the weakness                         |
| `remediation`  | string  | Recommended fix                                                    |

---

## dependencies.csv

Third-party packages used across repositories, with version and known-CVE metadata.

| Column            | Type    | Description                                                    |
|-------------------|---------|----------------------------------------------------------------|
| `dep_id`          | string  | Unique identifier (DEP-XXXX)                                  |
| `repo_name`       | string  | Repository using this dependency                               |
| `package_name`    | string  | Package/library name                                           |
| `current_version` | string  | Version currently in use                                       |
| `latest_version`  | string  | Most recent available version                                  |
| `has_known_cve`   | boolean | Whether the current version has a known CVE (true/false)       |
| `cve_id`          | string  | CVE identifier if applicable (fictional — CVE-2025-XXXXX)      |
| `cvss_score`      | float   | CVSS severity score (4.0–9.8) if a CVE exists; blank otherwise |

---

## Notes

- **CWE mapping** is intentionally a first-class challenge: students must correctly associate each vulnerability type with its CWE identifier and understand the taxonomy.
- CVE identifiers in dependencies.csv are **fictional** (CVE-2025-XXXXX format) — they do not correspond to real advisories.
- Hardcoded secrets use obviously fake patterns (`FAKE_KEY_sq1_*`, `password_placeholder_*`) and are not real credentials.
