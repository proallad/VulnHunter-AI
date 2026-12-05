
import json
import math
import re

from collections import Counter
from pathlib import Path


KNOWLEDGE_PATH = (
    Path(__file__).parent / "knowledge_base.json"
)


def load_knowledge_base():
    """Load local security reference documents."""

    with KNOWLEDGE_PATH.open(
        "r", encoding="utf-8"
    ) as file:
        return json.load(file)


def tokenize(text):
    """Normalize text into searchable tokens."""

    return re.findall(
        r"[a-z0-9]+", text.lower()
    )


def cosine_similarity(vector_a, vector_b):
    """Calculate similarity between two vectors."""

    common = set(vector_a) & set(vector_b)

    dot_product = sum(
        vector_a[word] * vector_b[word]
        for word in common
    )

    norm_a = math.sqrt(
        sum(value ** 2 for value in vector_a.values())
    )

    norm_b = math.sqrt(
        sum(value ** 2 for value in vector_b.values())
    )

    if norm_a == 0 or norm_b == 0:
        return 0.0

    return dot_product / (norm_a * norm_b)


def retrieve_knowledge(query, top_k=3):
    """Retrieve relevant security knowledge using
    TF-IDF vectors and cosine similarity.
    """

    if not isinstance(query, str):
        raise ValueError("Query must be a string")

    if top_k < 1:
        raise ValueError("top_k must be positive")

    query_tokens = tokenize(query)

    if not query_tokens:
        return []

    documents = load_knowledge_base()

    document_tokens = [
        tokenize(
            doc["title"] + " "
            + doc["keywords"] + " "
            + doc["content"]
        )
        for doc in documents
    ]

    document_frequency = Counter()

    for tokens in document_tokens:
        document_frequency.update(set(tokens))

    total_documents = len(documents)

    def vectorize(tokens):
        frequencies = Counter(tokens)

        return {
            word: count * (
                math.log(
                    (1 + total_documents) /
                    (1 + document_frequency[word])
                ) + 1
            )
            for word, count in frequencies.items()
            if word in document_frequency
        }

    query_vector = vectorize(query_tokens)

    results = []

    for document, tokens in zip(
        documents, document_tokens
    ):
        document_vector = vectorize(tokens)

        score = cosine_similarity(
            query_vector,
            document_vector
        )

        if score > 0:
            results.append({
                **document,
                "relevance_score": round(score, 6)
            })

    results.sort(
        key=lambda item: (
            -item["relevance_score"],
            item["id"]
        )
    )

    return results[:top_k]
