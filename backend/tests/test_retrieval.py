
import unittest

from app.agent.retrieval import (
    load_knowledge_base,
    retrieve_knowledge,
)


class TestKnowledgeRetrieval(unittest.TestCase):

    def test_knowledge_base_loading(self):
        documents = load_knowledge_base()
        self.assertEqual(len(documents), 3)

    def test_csp_retrieval(self):
        results = retrieve_knowledge(
            "Content Security Policy CSP",
            top_k=1
        )

        self.assertEqual(results[0]["id"], "KB-001")

    def test_hsts_retrieval(self):
        results = retrieve_knowledge(
            "HSTS strict transport security",
            top_k=1
        )

        self.assertEqual(results[0]["id"], "KB-002")

    def test_mime_retrieval(self):
        results = retrieve_knowledge(
            "nosniff MIME type",
            top_k=1
        )

        self.assertEqual(results[0]["id"], "KB-003")

    def test_empty_query(self):
        self.assertEqual(
            retrieve_knowledge(""), []
        )

    def test_unrelated_query(self):
        self.assertEqual(
            retrieve_knowledge("banana telescope"),
            []
        )


if __name__ == "__main__":
    unittest.main()
