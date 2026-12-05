
import json
import unittest
from unittest.mock import Mock

from app.agent.structured_workflow import (
    run_structured_analysis,
)

from app.agent.llm_client import LLMError


class TestStructuredWorkflow(unittest.TestCase):

    def setUp(self):

        self.headers = {
            "Strict-Transport-Security": (
                "max-age=31536000"
            ),
            "X-Content-Type-Options": "nosniff",
        }

        self.retriever = Mock(
            return_value=[
                {
                    "id": "KB-TEST",
                    "title": "Content Security Policy",
                    "content": (
                        "Missing CSP does not establish "
                        "an exploitable XSS vulnerability."
                    ),
                    "source": (
                        "https://example.com/reference"
                    ),
                    "relevance_score": 0.8,
                }
            ]
        )

        self.payload = {
            "summary": (
                "A CSP header observation requires "
                "further security review."
            ),
            "assessments": [
                {
                    "header": "content-security-policy",
                    "assessment": (
                        "The missing CSP header alone "
                        "does not confirm exploitation."
                    ),
                    "evidence_sufficiency": "LIMITED",
                    "remediation": (
                        "Review and configure an "
                        "appropriate CSP policy."
                    ),
                    "reference_ids": ["KB-TEST"],
                }
            ],
            "limitations": [
                "No exploitation was established."
            ],
        }

        self.generator = Mock()

    def analyze(self, raw=None, complete=True):

        if raw is None:
            raw = json.dumps(self.payload)

        self.generator.return_value = {
            "status": "SUCCESS",
            "model": "mock-model",
            "analysis": raw,
            "usage": {
                "total_tokens": 100,
            },
        }

        return run_structured_analysis(
            "https",
            self.headers,
            complete,
            retriever=self.retriever,
            generator=self.generator,
        )

    def test_valid_structured_output(self):

        result = self.analyze()

        self.assertEqual(
            result["structure_status"],
            "VALID",
        )

        self.assertIsNotNone(
            result["structured_analysis"]
        )

        self.assertEqual(
            result["review_status"],
            "PENDING_HUMAN_REVIEW",
        )

    def test_invalid_json(self):

        result = self.analyze(
            raw="Not valid JSON"
        )

        self.assertEqual(
            result["structure_status"],
            "INVALID",
        )

        self.assertIsNone(
            result["structured_analysis"]
        )

    def test_extra_field_rejected(self):

        self.payload["confirmed"] = True

        result = self.analyze()

        self.assertEqual(
            result["structure_status"],
            "INVALID",
        )

    def test_unknown_reference_rejected(self):

        self.payload["assessments"][0][
            "reference_ids"
        ] = ["UNKNOWN-ID"]

        result = self.analyze()

        self.assertEqual(
            result["structure_status"],
            "INVALID",
        )

    def test_unsupported_header_rejected(self):

        self.payload["assessments"][0][
            "header"
        ] = "strict-transport-security"

        result = self.analyze()

        self.assertEqual(
            result["structure_status"],
            "INVALID",
        )

    def test_duplicate_header_rejected(self):

        self.payload["assessments"].append(
            self.payload["assessments"][0].copy()
        )

        result = self.analyze()

        self.assertEqual(
            result["structure_status"],
            "INVALID",
        )

    def test_incomplete_evidence(self):

        result = self.analyze(
            complete=False
        )

        self.assertEqual(
            result["llm_status"],
            "SKIPPED",
        )

        self.assertEqual(
            result["structure_status"],
            "NOT_GENERATED",
        )

        self.generator.assert_not_called()

    def test_llm_failure(self):

        self.generator.side_effect = LLMError(
            "Test provider failure"
        )

        result = self.analyze()

        self.assertEqual(
            result["llm_status"],
            "LLM_ERROR",
        )

        self.assertIsNone(
            result["structured_analysis"]
        )


if __name__ == "__main__":
    unittest.main()
