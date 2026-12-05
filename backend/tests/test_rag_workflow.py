
import unittest
from unittest.mock import Mock

from app.agent.rag_workflow import run_rag_analysis
from app.agent.llm_client import LLMError


class TestRAGWorkflow(unittest.TestCase):

    def setUp(self):

        self.retriever = Mock(
            return_value=[
                {
                    "id": "KB-TEST",
                    "title": "Content Security Policy",
                    "content": (
                        "Missing CSP alone does not "
                        "confirm exploitable XSS."
                    ),
                    "source": "https://example.com/reference",
                    "relevance_score": 0.8,
                }
            ]
        )

        self.generator = Mock(
            return_value={
                "status": "SUCCESS",
                "model": "mock-model",
                "analysis": (
                    "A header observation requires "
                    "human verification. [KB-TEST]"
                ),
                "usage": {
                    "total_tokens": 100
                },
            }
        )

    def analyze(self, headers, complete=True, scheme="https"):

        return run_rag_analysis(
            scheme,
            headers,
            complete,
            retriever=self.retriever,
            generator=self.generator,
        )

    def test_successful_rag_analysis(self):

        result = self.analyze({})

        self.assertEqual(
            result["llm_status"], "SUCCESS"
        )

        self.assertEqual(
            result["review_status"],
            "PENDING_HUMAN_REVIEW"
        )

        self.assertTrue(result["knowledge"])
        self.assertTrue(result["analysis"])

        self.generator.assert_called_once()

        prompt = self.generator.call_args.args[0]

        self.assertIn("KB-TEST", prompt)
        self.assertIn("content-security-policy", prompt)

    def test_incomplete_evidence_skips_llm(self):

        result = self.analyze(
            {}, complete=False
        )

        self.assertEqual(
            result["llm_status"], "SKIPPED"
        )

        self.retriever.assert_not_called()
        self.generator.assert_not_called()

    def test_present_headers_skip_llm(self):

        headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
        }

        result = self.analyze(headers)

        self.assertEqual(
            result["llm_status"], "SKIPPED"
        )

        self.generator.assert_not_called()

    def test_no_knowledge_skips_llm(self):

        self.retriever.return_value = []

        result = self.analyze({})

        self.assertEqual(
            result["llm_status"], "SKIPPED"
        )

        self.generator.assert_not_called()

    def test_retrieval_failure(self):

        self.retriever.side_effect = OSError(
            "Test knowledge error"
        )

        result = self.analyze({})

        self.assertEqual(
            result["llm_status"],
            "RETRIEVAL_ERROR"
        )

        self.generator.assert_not_called()

    def test_llm_failure_requires_review(self):

        self.generator.side_effect = LLMError(
            "Test provider failure"
        )

        result = self.analyze({})

        self.assertEqual(
            result["llm_status"], "LLM_ERROR"
        )

        self.assertEqual(
            result["review_status"],
            "PENDING_HUMAN_REVIEW"
        )

        self.assertIsNone(result["analysis"])

    def test_sensitive_headers_not_forwarded(self):

        self.analyze({
            "Authorization": "Bearer dummy-secret",
            "Set-Cookie": "session=dummy-private-session",
        })

        prompt = self.generator.call_args.args[0]

        self.assertNotIn("dummy-secret", prompt)
        self.assertNotIn("dummy-private-session", prompt)

    def test_invalid_scheme(self):

        with self.assertRaises(ValueError):
            self.analyze({}, scheme="ftp")

        self.generator.assert_not_called()


if __name__ == "__main__":
    unittest.main()
