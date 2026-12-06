
import unittest

from types import SimpleNamespace
from unittest.mock import patch

from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from app.api.agent import (
    router,
    _request_history,
)

from app.core.deps import get_current_user


class TestAgentAPI(unittest.TestCase):

    def setUp(self):

        _request_history.clear()

        self.app = FastAPI()
        self.app.include_router(router)

        self.app.dependency_overrides[
            get_current_user
        ] = lambda: SimpleNamespace(id=1)

        self.client = TestClient(self.app)

        self.payload = {
            "scheme": "https",
            "headers": {},
            "complete": False,
        }

    def tearDown(self):

        self.app.dependency_overrides.clear()
        self.client.close()
        _request_history.clear()

    def analyze(self, payload=None):

        return self.client.post(
            "/api/agent/analyze",
            json=(
                self.payload
                if payload is None
                else payload
            ),
        )

    def test_incomplete_evidence(self):

        response = self.analyze()

        self.assertEqual(
            response.status_code, 200
        )

        result = response.json()

        self.assertEqual(
            result["llm_status"],
            "SKIPPED",
        )

        self.assertEqual(
            result["review_status"],
            "PENDING_HUMAN_REVIEW",
        )

    def test_invalid_scheme(self):

        self.payload["scheme"] = "ftp"

        response = self.analyze()

        self.assertEqual(
            response.status_code, 422
        )

    def test_unsupported_header(self):

        self.payload["headers"] = {
            "Authorization": "dummy-token"
        }

        response = self.analyze()

        self.assertEqual(
            response.status_code, 422
        )

    def test_invalid_complete_type(self):

        self.payload["complete"] = "true"

        response = self.analyze()

        self.assertEqual(
            response.status_code, 422
        )

    def test_extra_field_rejected(self):

        self.payload["unknown"] = True

        response = self.analyze()

        self.assertEqual(
            response.status_code, 422
        )

    def test_authentication_denied(self):

        def reject_user():

            raise HTTPException(
                status_code=401,
                detail="Authentication required",
            )

        self.app.dependency_overrides[
            get_current_user
        ] = reject_user

        response = self.analyze()

        self.assertEqual(
            response.status_code, 401
        )

    def test_rate_limit(self):

        for _ in range(3):

            response = self.analyze()

            self.assertEqual(
                response.status_code, 200
            )

        response = self.analyze()

        self.assertEqual(
            response.status_code, 429
        )

    def test_internal_error_handling(self):

        with patch(
            "app.api.agent.run_verified_analysis",
            side_effect=RuntimeError(
                "Internal test error"
            ),
        ):

            response = self.analyze()

        self.assertEqual(
            response.status_code, 500
        )

        self.assertEqual(
            response.json()["detail"],
            "Agent analysis failed.",
        )


if __name__ == "__main__":
    unittest.main()
