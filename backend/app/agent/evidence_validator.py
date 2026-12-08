
import re

from .structured_workflow import (
    run_structured_analysis,
)


SUPPORTED_HEADERS = {
    "content-security-policy": (
        "content security policy",
        "csp",
    ),
    "strict-transport-security": (
        "strict transport security",
        "hsts",
    ),
    "x-content-type-options": (
        "x content type options",
        "content type options",
        "mime sniffing",
        "mime type protection",
        "nosniff",
    ),
}


def normalize_text(value):
    """Normalize reference titles for matching."""

    return re.sub(
        r"[^a-z0-9]+",
        " ",
        str(value).lower(),
    ).strip()


def reference_matches_header(header, document):
    """Check basic topical relevance of a reference."""

    title = " " + normalize_text(
        document.get("title", "")
    ) + " "

    aliases = SUPPORTED_HEADERS.get(header, ())

    return any(
        f" {alias} " in title
        for alias in aliases
    )


def validate_evidence_consistency(
    scheme,
    headers,
    complete,
    result,
):
    """Independently check structured assessment evidence."""

    issues = []

    def outcome(status, checked_headers=None):

        return {
            "validation_status": status,
            "checked_headers": checked_headers or [],
            "issues": issues,
            "exploitability": "NOT_ESTABLISHED",
            "review_status": "PENDING_HUMAN_REVIEW",
            "semantic_correctness_verified": False,
        }

    if complete is not True:

        issues.append("Evidence is incomplete")

        return outcome("NOT_EVALUATED")

    if result.get("structure_status") != "VALID":

        issues.append(
            "No valid structured assessment available"
        )

        return outcome("NOT_EVALUATED")

    if not isinstance(scheme, str) or (
        scheme.lower() != "https"
    ):

        issues.append(
            "Independent validation currently supports HTTPS"
        )

        return outcome("NEEDS_REVIEW")

    if not isinstance(headers, dict):

        issues.append("Invalid header evidence")

        return outcome("NEEDS_REVIEW")

    normalized_headers = {}

    for name, value in headers.items():

        if not isinstance(name, str):
            issues.append("Invalid header name")
            continue

        name = name.lower().strip()

        if name not in SUPPORTED_HEADERS:
            continue

        if name in normalized_headers:

            issues.append(
                f"Duplicate header evidence: {name}"
            )

        if not isinstance(value, str):

            issues.append(
                f"Invalid header value: {name}"
            )

            continue

        normalized_headers[name] = value

    expected_observations = {}

    for header in SUPPORTED_HEADERS:

        if header not in normalized_headers:

            expected_observations[header] = "MISSING"

        elif not normalized_headers[header].strip():

            expected_observations[header] = "EMPTY"

    actual_observations = {
        item["header"]: item["status"]
        for item in result.get("observations", [])
        if item["status"] in ("MISSING", "EMPTY")
    }

    if actual_observations != expected_observations:

        issues.append(
            "Observations conflict with original evidence"
        )

    documents = {
        item["id"]: item
        for item in result.get("knowledge", [])
    }

    structured = result.get("structured_analysis")

    if not isinstance(structured, dict):

        issues.append(
            "Structured assessment is unavailable"
        )

        return outcome("NEEDS_REVIEW")

    assessments = structured.get("assessments", [])

    checked_headers = []

    for assessment in assessments:

        header = assessment.get("header")

        if header not in expected_observations:

            issues.append(
                f"Unsupported assessment: {header}"
            )

            continue

        if header in checked_headers:

            issues.append(
                f"Duplicate assessment: {header}"
            )

            continue

        checked_headers.append(header)

        references = assessment.get(
            "reference_ids", []
        )

        if not references:

            issues.append(
                f"No references supplied: {header}"
            )

            continue

        relevant_reference_found = False

        for reference_id in references:

            document = documents.get(reference_id)

            if document is None:

                issues.append(
                    f"Unknown reference: {reference_id}"
                )

                continue

            if reference_matches_header(
                header,
                document,
            ):

                relevant_reference_found = True

        if not relevant_reference_found:

            issues.append(
                f"No topical reference found: {header}"
            )

    if set(checked_headers) != set(
        expected_observations
    ):

        issues.append(
            "Assessment coverage is incomplete"
        )

    status = (
        "NEEDS_REVIEW"
        if issues
        else "CONSISTENT_FOR_REVIEW"
    )

    return outcome(status, checked_headers)


def run_verified_analysis(
    scheme,
    headers,
    complete,
    **kwargs,
):
    """Run structured analysis and independent checks."""

    result = run_structured_analysis(
        scheme,
        headers,
        complete,
        **kwargs,
    )

    result["evidence_validation"] = (
        validate_evidence_consistency(
            scheme,
            headers,
            complete,
            result,
        )
    )

    result["review_status"] = (
        "PENDING_HUMAN_REVIEW"
    )

    return result
