"""Findings aggregator — deduplicate, enrich, and rank."""


def aggregate_findings(raw_findings: list[dict]) -> list[dict]:
    """Aggregate raw scanner output into a prioritised findings list.

    Responsibilities:
    - Deduplicate findings that overlap across scanners.
    - Enrich each finding with its CWE identifier.
    - Rank findings by severity (critical > high > medium > low).

    Parameters
    ----------
    raw_findings : list[dict]
        Raw findings from run_scanners().

    Returns
    -------
    list[dict]
        Deduplicated, CWE-enriched findings sorted by severity.
        Each finding must include a 'cwe_id' key.
    """
    raise NotImplementedError("Implement aggregate_findings")
