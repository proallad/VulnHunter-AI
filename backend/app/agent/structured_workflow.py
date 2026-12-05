
import json
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
)

from .rag_workflow import run_rag_analysis
from .retrieval import retrieve_knowledge
from .llm_client import generate_analysis


class HeaderAssessment(BaseModel):
    """Structured assessment of a header observation."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        str_strip_whitespace=True,
    )

    header: Literal[
        "content-security-policy",
        "strict-transport-security",
        "x-content-type-options",
    ]

    assessment: str = Field(
        min_length=10,
        max_length=1500,
    )

    evidence_sufficiency: Literal[
        "LIMITED",
        "INSUFFICIENT",
    ]

    remediation: str = Field(
        min_length=10,
        max_length=1500,
    )

    reference_ids: list[str] = Field(
        min_length=1,
        max_length=6,
    )


class StructuredAssessment(BaseModel):
    """Validated AI-generated security assessment."""

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        str_strip_whitespace=True,
    )

    summary: str = Field(
        min_length=10,
        max_length=2000,
    )

    assessments: list[HeaderAssessment] = Field(
        min_length=1,
        max_length=3,
    )

    limitations: list[str] = Field(
        min_length=1,
        max_length=6,
    )


def validate_structured_output(
    raw_output,
    observations,
    knowledge,
):
    """Validate schema and supplied evidence identifiers."""

    if not isinstance(raw_output, str):
        raise ValueError("Invalid output type")

    if len(raw_output) > 20000:
        raise ValueError("Output exceeds size limit")

    parsed = StructuredAssessment.model_validate_json(
        raw_output
    )

    allowed_headers = {
        item["header"]
        for item in observations
        if item["status"] in ("MISSING", "EMPTY")
    }

    allowed_references = {
        item["id"]
        for item in knowledge
    }

    seen_headers = set()

    for assessment in parsed.assessments:

        if assessment.header not in allowed_headers:
            raise ValueError(
                "Unsupported header assessment"
            )

        if assessment.header in seen_headers:
            raise ValueError(
                "Duplicate header assessment"
            )

        seen_headers.add(assessment.header)

        if not set(
            assessment.reference_ids
        ).issubset(allowed_references):
            raise ValueError(
                "Unsupported knowledge reference"
            )

    if seen_headers != allowed_headers:
        raise ValueError(
            "Incomplete assessment coverage"
        )

    return parsed.model_dump()


def run_structured_analysis(
    scheme,
    headers,
    complete,
    *,
    retriever=retrieve_knowledge,
    generator=generate_analysis,
):
    """Generate and validate structured RAG output."""

    schema = json.dumps(
        StructuredAssessment.model_json_schema()
    )

    def structured_generator(prompt):

        structured_prompt = (
            prompt
            + "\n\nOUTPUT REQUIREMENTS:\n"
            + "Return exactly one valid JSON object.\n"
            + "Do not include markdown or code fences.\n"
            + "Assess every MISSING or EMPTY header.\n"
            + "Use only supplied knowledge IDs.\n"
            + "Do not claim confirmed vulnerabilities.\n"
            + "Do not invent evidence or references.\n"
            + "Use this JSON schema:\n"
            + schema
        )

        return generator(structured_prompt)

    result = run_rag_analysis(
        scheme,
        headers,
        complete,
        retriever=retriever,
        generator=structured_generator,
    )

    raw_output = result.pop("analysis", None)

    result["structured_analysis"] = None
    result["structure_status"] = "NOT_GENERATED"
    result["structure_error"] = None

    # Review status is controlled by the application.
    result["review_status"] = (
        "PENDING_HUMAN_REVIEW"
    )

    if result["llm_status"] != "SUCCESS":
        return result

    try:
        structured = validate_structured_output(
            raw_output,
            result["observations"],
            result["knowledge"],
        )

    except ValidationError:
        result["structure_status"] = "INVALID"
        result["structure_error"] = (
            "Model output failed schema validation"
        )
        return result

    except ValueError as exc:
        result["structure_status"] = "INVALID"
        result["structure_error"] = str(exc)
        return result

    result["structured_analysis"] = structured
    result["structure_status"] = "VALID"

    return result
