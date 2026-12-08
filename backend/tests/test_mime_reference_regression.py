import unittest

from app.agent.evidence_validator import (
    reference_matches_header,
    validate_evidence_consistency,
)


class MIMEReferenceRegressionTests(unittest.TestCase):
    def test_curated_mime_title_matches(self):
        self.assertTrue(reference_matches_header(
            "x-content-type-options", {"title": "MIME Type Protection"}
        ))

    def test_unrelated_reference_is_rejected(self):
        self.assertFalse(reference_matches_header(
            "x-content-type-options", {"title": "Content Security Policy"}
        ))
        self.assertFalse(reference_matches_header(
            "content-security-policy", {"title": "MIME Type Protection"}
        ))

    def test_valid_mime_observation_stays_pending_review(self):
        headers = {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=31536000",
        }
        result = {
            "structure_status": "VALID",
            "observations": [
                {"header": "x-content-type-options", "status": "MISSING"},
            ],
            "knowledge": [{"id": "KB-003", "title": "MIME Type Protection"}],
            "structured_analysis": {"assessments": [{
                "header": "x-content-type-options", "reference_ids": ["KB-003"]
            }]},
        }
        checked = validate_evidence_consistency("https", headers, True, result)
        self.assertEqual(checked["validation_status"], "CONSISTENT_FOR_REVIEW")
        self.assertEqual(checked["exploitability"], "NOT_ESTABLISHED")
        self.assertEqual(checked["review_status"], "PENDING_HUMAN_REVIEW")
        self.assertFalse(checked["semantic_correctness_verified"])
        result["structured_analysis"]["assessments"][0]["reference_ids"] = ["UNKNOWN"]
        rejected = validate_evidence_consistency("https", headers, True, result)
        self.assertEqual(rejected["validation_status"], "NEEDS_REVIEW")
        incomplete = validate_evidence_consistency("https", headers, False, result)
        self.assertEqual(incomplete["validation_status"], "NOT_EVALUATED")


if __name__ == "__main__":
    unittest.main()
