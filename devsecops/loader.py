"""Data loader — ingest scan targets, vulnerabilities, and dependencies."""


def load_scan_targets(
    targets_path: str,
    vulns_path: str,
    deps_path: str,
) -> tuple:
    """Load and parse the three dataset CSVs.

    Parameters
    ----------
    targets_path : str
        Path to scan_targets.csv.
    vulns_path : str
        Path to vulnerabilities.csv.
    deps_path : str
        Path to dependencies.csv.

    Returns
    -------
    tuple
        (targets, vulnerabilities, dependencies) as structured data
        (e.g. lists of dicts or pydantic models).
    """
    raise NotImplementedError("Implement load_scan_targets")
