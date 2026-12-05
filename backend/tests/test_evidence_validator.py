
import unittest
from unittest.mock import patch

from app.agent.evidence_validator import (
    validate_evidence_consistency,
    run_verified_analysis,
)


class TestEvidenceValidator(unittest.TestCase):

    def setUp(self):

        self.headers = {
            "Strict-Transport-Security": (
                "max-age=31536000"
            ),
            "X-Content-Type-Options": "nosniff",
        }

        self.result = {
            "structure_status": "VALID",
            "observations": [
                {
                    "header": "content-security-policy",
                    "status": "MISSING",
                }
            ],
            "knowledge": [
                {
                    "id": "KB-TEST",
                    "title": "Content Security Policy",
                    "content": (
                        "Missing CSP alone does not "
                        "establish exploitable XSS."
                    ),
                }
            ],
            "structured_analysis": {
                "summary": (
                    "CSP header requires further review."
                ),
                "assessments": [
                    {
                        "header": "content-security-policy",
                        "assessment": (
                            "A missing CSP header was observed."
                        ),
                        "reference_ids": ["KB-TEST"],
                    }
                ],
            },
        }

    def validate(self, complete=True, scheme="https"):

        return validate_evidence_consistency(
            scheme,
            self.headers,
            complete,
            self.result,
        )

    def test_consistent_evidence(self):

        result = self.validate()

        self.assertEqual(
            result["validation_status"],
            "CONSISTENT_FOR_REVIEW",
        )

        self.assertEqual(result["issues"], [])

        self.assertEqual(
            result["exploitability"],
            "NOT_ESTABLISHED",
        )

        self.assertFalse(
            result["semantic_correctness_verified"]
        )

    def test_conflicting_evidence(self):

        self.headers["Content-Security-Policy"] = (
            "default-src 'self'"
        )

        result = self.validate()

        self.assertEqual(
            result["validation_status"],
            "NEEDS_REVIEW",
        )

    def test_unknown_reference(self):

        self.result["structured_analysis"][
            "assessments"
        ][0]["reference_ids"] = ["UNKNOWN-ID"]

        result = self.validate()

        self.assertEqual(
            result["validation_status"],
            "NEEDS_REVIEW",
        )

    def test_irrelevant_reference(self):

        self.result["knowledge"][0]["title"] = (
            "Unrelated Network Configuration"
        )

        result = self.validate()

        self.assertEqual(
            result["validation_status"],
            "NEEDS_REVIEW",
        )

    def test_incomplete_assessment_coverage(self):

        self.result["structured_analysis"][
            "assessments"
        ] = []

        result = self.validate()

        self.assertEqual(
            result["validation_status"],
            "NEEDS_REVIEW",
        )

    def test_incomplete_evidence(self):

        result = self.validate(complete=False)

        self.assertEqual(
            result["validation_status"],
            "NOT_EVALUATED",
        )

    def test_invalid_structure(self):

        self.result["structure_status"] = "INVALID"

        result = self.validate()

        self.assertEqual(
            result["validation_status"],
            "NOT_EVALUATED",
        )

    def test_integrated_workflow(self):

        with patch(
            "app.agent.evidence_validator."
            "run_structured_analysis",
            return_value=self.result,
        ):

            result = run_verified_analysis(
                "https",
                self.headers,
                True,
            )

        self.assertEqual(
            result["evidence_validation"][
                "validation_status"
            ],
            "CONSISTENT_FOR_REVIEW",
        )

        self.assertEqual(
            result["review_status"],
            "PENDING_HUMAN_REVIEW",
        )


if __name__ == "__main__":
    unittest.main()
