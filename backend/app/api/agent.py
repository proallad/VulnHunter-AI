
import logging
import time

from collections import deque
from contextlib import contextmanager
from threading import Lock, BoundedSemaphore
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)

from app.core.deps import get_current_user
from app.agent.evidence_validator import (
    run_verified_analysis,
)
from app.agent.structured_workflow import (
    StructuredAssessment,
)


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/agent",
    tags=["AI Agent"],
)


ALLOWED_HEADERS = {
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
}


class AgentAnalysisRequest(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        strict=True,
    )

    scheme: Literal["https"]

    headers: dict[str, str] = Field(
        default_factory=dict,
        max_length=3,
    )

    complete: bool = False

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, headers):

        normalized = {}

        for name, value in headers.items():

            name = name.lower().strip()

            if name not in ALLOWED_HEADERS:
                raise ValueError(
                    "Unsupported security header"
                )

            if name in normalized:
                raise ValueError(
                    "Duplicate security header"
                )

            if len(value) > 4096:
                raise ValueError(
                    "Header value exceeds size limit"
                )

            if "\r" in value or "\n" in value:
                raise ValueError(
                    "Invalid header value"
                )

            normalized[name] = value

        return normalized


class AgentAnalysisResponse(BaseModel):

    observations: list[dict[str, Any]]

    knowledge: list[dict[str, Any]]

    llm_status: str

    decision_reason: str | None = None

    model: str | None = None

    usage: dict[str, Any] = Field(
        default_factory=dict
    )

    structured_analysis: (
        StructuredAssessment | None
    ) = None

    structure_status: str

    structure_error: str | None = None

    evidence_validation: dict[str, Any]

    review_status: Literal[
        "PENDING_HUMAN_REVIEW"
    ]


# Local MVP request protection.

RATE_WINDOW = 60
USER_LIMIT = 3
GLOBAL_LIMIT = 10

_request_history = deque()
_request_lock = Lock()
_concurrency_limit = BoundedSemaphore(2)


@contextmanager
def reserve_request(user_id):

    if not _concurrency_limit.acquire(
        blocking=False
    ):

        raise HTTPException(
            status_code=429,
            detail="Agent is busy. Try again later.",
        )

    try:

        with _request_lock:

            now = time.monotonic()

            while (
                _request_history
                and now - _request_history[0][0]
                >= RATE_WINDOW
            ):

                _request_history.popleft()

            user_requests = sum(
                1
                for _, owner in _request_history
                if owner == user_id
            )

            if (
                user_requests >= USER_LIMIT
                or len(_request_history)
                >= GLOBAL_LIMIT
            ):

                raise HTTPException(
                    status_code=429,
                    detail="Agent request limit exceeded.",
                    headers={
                        "Retry-After": "60"
                    },
                )

            _request_history.append(
                (now, user_id)
            )

        yield

    finally:

        _concurrency_limit.release()


@router.post(
    "/analyze",
    response_model=AgentAnalysisResponse,
    summary="Analyze supplied security evidence",
)
def analyze_evidence(
    request: AgentAnalysisRequest,
    user=Depends(get_current_user),
):

    with reserve_request(str(user.id)):

        try:

            result = run_verified_analysis(
                request.scheme,
                request.headers,
                request.complete,
            )

            response = (
                AgentAnalysisResponse.model_validate(
                    result
                )
            )

        except Exception as exc:

            logger.error(
                "Agent analysis failed: %s",
                type(exc).__name__,
            )

            raise HTTPException(
                status_code=500,
                detail="Agent analysis failed.",
            ) from None

    logger.info(
        "Agent analysis completed: "
        "user_id=%s llm_status=%s",
        user.id,
        response.llm_status,
    )

    return response
