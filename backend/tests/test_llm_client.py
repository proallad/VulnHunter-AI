
import json
import unittest

import httpx

from app.agent.llm_client import (
    generate_analysis,
    LLMError,
)


class TestLLMClient(unittest.TestCase):

    def test_successful_response(self):

        def handler(request):

            payload = json.loads(request.content)

            self.assertEqual(
                payload["model"],
                "openrouter/free"
            )

            self.assertEqual(
                request.headers["Authorization"],
                "Bearer unit-test-key"
            )

            return httpx.Response(
                200,
                json={
                    "model": "mock-test-model",
                    "choices": [
                        {
                            "finish_reason": "stop",
                            "message": {
                                "content": (
                                    "Missing CSP is an "
                                    "observation, not proof "
                                    "of exploitable XSS."
                                )
                            },
                        }
                    ],
                    "usage": {
                        "total_tokens": 50
                    },
                },
            )

        result = generate_analysis(
            "Explain missing CSP",
            api_key="unit-test-key",
            transport=httpx.MockTransport(handler),
        )

        self.assertEqual(
            result["status"], "SUCCESS"
        )

        self.assertEqual(
            result["model"], "mock-test-model"
        )

        self.assertEqual(
            result["review_status"],
            "PENDING_HUMAN_REVIEW"
        )

    def test_missing_api_key(self):

        with self.assertRaises(LLMError):
            generate_analysis(
                "Explain CSP",
                api_key=""
            )

    def test_rate_limit_error(self):

        def handler(request):
            return httpx.Response(429)

        with self.assertRaisesRegex(
            LLMError, "429"
        ):
            generate_analysis(
                "Explain CSP",
                api_key="unit-test-key",
                transport=httpx.MockTransport(handler),
            )

    def test_invalid_response(self):

        def handler(request):
            return httpx.Response(
                200,
                json={"choices": []},
            )

        with self.assertRaises(LLMError):
            generate_analysis(
                "Explain CSP",
                api_key="unit-test-key",
                transport=httpx.MockTransport(handler),
            )

    def test_timeout(self):

        def handler(request):
            raise httpx.ReadTimeout(
                "Test timeout",
                request=request,
            )

        with self.assertRaisesRegex(
            LLMError, "timed out"
        ):
            generate_analysis(
                "Explain CSP",
                api_key="unit-test-key",
                transport=httpx.MockTransport(handler),
            )


if __name__ == "__main__":
    unittest.main()
