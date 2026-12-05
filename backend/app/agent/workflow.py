
from typing import TypedDict
from langgraph.graph import StateGraph, START, END


class ResearchState(TypedDict, total=False):
    scheme: str
    headers: dict[str, str]
    complete: bool
    observations: list[dict[str, str]]
    review_status: str


def validate_evidence(state: ResearchState) -> dict:
    """Validate imported HTTP response evidence."""

    scheme = state.get("scheme")
    headers = state.get("headers")
    complete = state.get("complete")

    if scheme not in ("http", "https"):
        raise ValueError("Invalid HTTP scheme")

    if not isinstance(headers, dict):
        raise ValueError("Headers must be a dictionary")

    if not isinstance(complete, bool):
        raise ValueError("Evidence completeness must be boolean")

    if not all(
        isinstance(k, str) and isinstance(v, str)
        for k, v in headers.items()
    ):
        raise ValueError("Invalid header format")

    normalized = {
        key.strip().lower(): value.strip()
        for key, value in headers.items()
    }

    return {"headers": normalized}


def baseline_analysis(state: ResearchState) -> dict:
    """Deterministic baseline for header observations."""

    headers = state["headers"]
    observations = []

    checks = [
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
    ]

    for header in checks:

        if (
            header == "strict-transport-security"
            and state["scheme"] != "https"
        ):
            status = "NOT_APPLICABLE"

        elif header in headers:
            status = (
                "PRESENT" if headers[header]
                else "EMPTY"
            )

        elif not state["complete"]:
            status = "INSUFFICIENT_EVIDENCE"

        else:
            status = "MISSING"

        observations.append({
            "header": header,
            "status": status,
            "assessment": "HEADER_OBSERVATION_ONLY",
        })

    return {"observations": observations}


def request_review(state: ResearchState) -> dict:
    """Require human assessment before final reporting."""

    return {
        "review_status": "PENDING_HUMAN_REVIEW"
    }


builder = StateGraph(ResearchState)

builder.add_node("validate_evidence", validate_evidence)
builder.add_node("baseline_analysis", baseline_analysis)
builder.add_node("request_review", request_review)

builder.add_edge(START, "validate_evidence")
builder.add_edge("validate_evidence", "baseline_analysis")
builder.add_edge("baseline_analysis", "request_review")
builder.add_edge("request_review", END)

research_graph = builder.compile()
