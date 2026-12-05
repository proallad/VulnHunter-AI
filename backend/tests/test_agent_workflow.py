
import unittest

from app.agent.workflow import research_graph


class TestResearchWorkflow(unittest.TestCase):

    def analyze(self, scheme, headers, complete=True):
        result = research_graph.invoke({
            "scheme": scheme,
            "headers": headers,
            "complete": complete,
        })

        observations = {
            item["header"]: item["status"]
            for item in result["observations"]
        }

        return result, observations

    def test_present_header(self):
        _, findings = self.analyze(
            "https",
            {"Content-Security-Policy": "default-src 'self'"}
        )

        self.assertEqual(
            findings["content-security-policy"],
            "PRESENT"
        )

    def test_missing_header(self):
        _, findings = self.analyze("https", {})

        self.assertEqual(
            findings["content-security-policy"],
            "MISSING"
        )

    def test_incomplete_evidence(self):
        _, findings = self.analyze(
            "https", {}, complete=False
        )

        self.assertEqual(
            findings["content-security-policy"],
            "INSUFFICIENT_EVIDENCE"
        )

    def test_hsts_not_applicable(self):
        _, findings = self.analyze("http", {})

        self.assertEqual(
            findings["strict-transport-security"],
            "NOT_APPLICABLE"
        )

    def test_human_review_required(self):
        result, _ = self.analyze("https", {})

        self.assertEqual(
            result["review_status"],
            "PENDING_HUMAN_REVIEW"
        )

    def test_invalid_scheme(self):
        with self.assertRaises(ValueError):
            self.analyze("ftp", {})


if __name__ == "__main__":
    unittest.main()
