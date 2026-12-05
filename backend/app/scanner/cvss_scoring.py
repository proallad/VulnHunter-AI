
from typing import Optional


def calculate_cvss31(
    vector: str,
    verified: bool,
) -> Optional[dict]:

    if not verified:
        return None

    if not vector.startswith("CVSS:3.1/"):
        raise ValueError(
            "Expected a complete CVSS v3.1 vector"
        )

    try:
        from cvss import CVSS3

    except ImportError as exc:
        raise RuntimeError(
            "Install dependency: pip install cvss"
        ) from exc

    metric = CVSS3(vector)

    score = float(
        metric.scores()[0]
    )

    if score == 0:
        severity = "NONE"
    elif score < 4:
        severity = "LOW"
    elif score < 7:
        severity = "MEDIUM"
    elif score < 9:
        severity = "HIGH"
    else:
        severity = "CRITICAL"

    return {
        "cvss_version": "3.1",
        "cvss_vector": vector,
        "cvss_score": score,
        "cvss_severity": severity,
    }
