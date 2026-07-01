"""Report generator — structured security report with remediation."""


def generate_report(findings: list[dict], output_path: str) -> str:
    """Generate a structured security report from aggregated findings.

    The report should include:
    - Executive summary with finding counts by severity.
    - Detailed findings with target info, code snippets, line numbers,
      CWE references, and remediation guidance.
    - Format: SARIF-like JSON or Markdown (student's choice).

    Parameters
    ----------
    findings : list[dict]
        Aggregated findings from aggregate_findings().
    output_path : str
        File path to write the report to.

    Returns
    -------
    str
        The file path of the generated report.
    """
    raise NotImplementedError("Implement generate_report")
