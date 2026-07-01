"""Multi-scanner engine — secrets, SAST, dependency, and IaC scanning."""


def run_scanners(
    targets: list,
    vulns: list,
    deps: list,
) -> list[dict]:
    """Run all scanner modules against the loaded data.

    Scanners to implement:
    - Secrets scanner: detect hardcoded credentials and tokens.
    - SAST scanner: SQL injection, XSS, path traversal, insecure crypto,
      missing auth, debug flags.
    - Dependency scanner: flag packages with known CVEs.
    - IaC scanner: Dockerfile and Terraform misconfigurations.

    Parameters
    ----------
    targets : list
        Loaded scan targets.
    vulns : list
        Known vulnerability records.
    deps : list
        Dependency records.

    Returns
    -------
    list[dict]
        Raw findings from all scanners. Each finding should include at
        minimum: target_id, vuln_type, severity, code_snippet, and
        description.
    """
    raise NotImplementedError("Implement run_scanners")
