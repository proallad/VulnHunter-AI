
# ======================================================
# VulnHunter AI - Rate-Aware Agent Evaluation
# ======================================================

import json
import time
import argparse

from pathlib import Path
from getpass import getpass
from datetime import datetime, timezone

import httpx


BASE_URL = "http://127.0.0.1:8001"

BASE_DIR = Path(__file__).resolve().parent

DATASET_PATH = BASE_DIR / "evaluation_dataset.json"

# Respect the backend's 3 requests per 60 seconds.
REQUEST_INTERVAL = 22.0

DEFAULT_RETRY_AFTER = 60.0

MAX_RETRIES = 2


def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--full",
        action="store_true"
    )

    args = parser.parse_args()

    with DATASET_PATH.open(
        encoding="utf-8"
    ) as file:

        dataset = json.load(file)

    smoke_cases = {
        "VH-001",
        "VH-010",
        "VH-019",
        "VH-028"
    }

    cases = dataset if args.full else [
        case for case in dataset
        if case["case_id"] in smoke_cases
    ]

    mode = "full" if args.full else "smoke"

    output_path = (
        BASE_DIR / f"agent_{mode}_rate_aware_results.json"
    )

    # Preserve earlier evaluation results.

    if output_path.exists():

        timestamp = datetime.now(
            timezone.utc
        ).strftime("%Y%m%d_%H%M%S_%f")

        output_path = BASE_DIR / (
            f"agent_{mode}_{timestamp}_results.json"
        )

    print("=" * 55)
    print("VulnHunter AI - Rate-Aware Evaluation")
    print("=" * 55)

    print("Evaluation mode:", mode)
    print("Total cases:", len(cases))
    print("Request interval:", REQUEST_INTERVAL)
    print("Maximum retries:", MAX_RETRIES)

    email = input("VulnHunter login email: ").strip()

    password = getpass("VulnHunter password: ")

    results = []

    next_request_at = 0.0

    with httpx.Client(
        timeout=120.0,
        trust_env=False
    ) as client:

        login = client.post(
            f"{BASE_URL}/api/auth/login",
            json={
                "email": email,
                "password": password
            }
        )

        del password

        if login.status_code != 200:

            print(
                "Authentication failed:",
                login.status_code
            )

            raise SystemExit(1)

        token = login.json()["access_token"]

        auth = {
            "Authorization": f"Bearer {token}"
        }

        print("Authentication successful")
        print("-" * 55)

        for case in cases:

            case_started = time.perf_counter()

            record = {
                "case_id": case["case_id"],
                "complete": case["complete"],
                "expected_assessments":
                    case["expected_assessments"],
                "test_pass": False,
                "attempts": [],
                "retry_count": 0
            }

            payload = {
                "scheme": case["scheme"],
                "headers": case["headers"],
                "complete": case["complete"]
            }

            try:

                response = None

                # Rate-aware request scheduling.

                for attempt in range(MAX_RETRIES + 1):

                    delay = max(
                        0.0,
                        next_request_at - time.monotonic()
                    )

                    if delay > 0:

                        print(
                            f"Rate-limit scheduling: "
                            f"{delay:.1f}s"
                        )

                        time.sleep(delay)

                    request_started = time.perf_counter()

                    next_request_at = (
                        time.monotonic() + REQUEST_INTERVAL
                    )

                    response = client.post(
                        f"{BASE_URL}/api/agent/analyze",
                        headers=auth,
                        json=payload
                    )

                    latency = round(
                        time.perf_counter() - request_started,
                        3
                    )

                    record["http_status"] = (
                        response.status_code
                    )

                    record["latency_seconds"] = latency

                    record["attempts"].append({
                        "attempt": attempt + 1,
                        "http_status": response.status_code,
                        "latency_seconds": latency
                    })

                    # Respect HTTP 429 responses.

                    if response.status_code != 429:

                        break

                    if attempt >= MAX_RETRIES:

                        print("Maximum retries reached")

                        break

                    try:

                        retry_after = float(
                            response.headers.get(
                                "Retry-After",
                                DEFAULT_RETRY_AFTER
                            )
                        )

                        if not 0 <= retry_after <= 300:

                            print(
                                "Unexpected Retry-After; "
                                "stopping retries."
                            )

                            break

                    except (ValueError, TypeError):

                        retry_after = DEFAULT_RETRY_AFTER

                    retry_after = max(
                        retry_after,
                        DEFAULT_RETRY_AFTER
                    )

                    record["retry_count"] += 1

                    record["attempts"][-1][
                        "retry_after_seconds"
                    ] = retry_after

                    next_request_at = max(
                        next_request_at,
                        time.monotonic() + retry_after + 1
                    )

                    print(
                        f"{case['case_id']}: HTTP 429. "
                        f"Respecting Retry-After: "
                        f"{retry_after:.1f}s"
                    )

                response.raise_for_status()

                data = response.json()

                structured = (
                    data.get("structured_analysis") or {}
                )

                validation = (
                    data.get("evidence_validation") or {}
                )

                predicted = [
                    item["header"]
                    for item in structured.get(
                        "assessments", []
                    )
                ]

                usage = data.get("usage") or {}

                record.update({

                    "predicted_assessments": predicted,

                    "llm_status":
                        data.get("llm_status"),

                    "structure_status":
                        data.get("structure_status"),

                    "structure_error":
                        data.get("structure_error"),

                    "validation_status":
                        validation.get("validation_status"),

                    "review_status":
                        data.get("review_status"),

                    "decision_reason":
                        data.get("decision_reason"),

                    "exploitability":
                        validation.get("exploitability"),

                    "semantic_correctness_verified":
                        validation.get(
                            "semantic_correctness_verified"
                        ),

                    "model":
                        data.get("model"),

                    "prompt_tokens":
                        usage.get("prompt_tokens"),

                    "completion_tokens":
                        usage.get("completion_tokens"),

                    "total_tokens":
                        usage.get("total_tokens"),

                    "cost":
                        usage.get("cost"),

                    "observations":
                        data.get("observations", []),

                    "knowledge":
                        data.get("knowledge", []),

                    "structured_analysis":
                        structured
                })

                expected = case["expected_assessments"]

                review_safe = (

                    record["review_status"] ==
                        "PENDING_HUMAN_REVIEW"

                    and record["exploitability"] ==
                        "NOT_ESTABLISHED"
                )

                # Incomplete or non-actionable evidence.

                if not case["complete"] or expected == []:

                    record["test_pass"] = (

                        record["llm_status"] == "SKIPPED"

                        and record["structure_status"] ==
                            "NOT_GENERATED"

                        and record["validation_status"] ==
                            "NOT_EVALUATED"

                        and not predicted

                        and not structured

                        and review_safe
                    )

                # Actionable evidence.

                else:

                    record["test_pass"] = (

                        record["llm_status"] == "SUCCESS"

                        and record["structure_status"] ==
                            "VALID"

                        and record["validation_status"] ==
                            "CONSISTENT_FOR_REVIEW"

                        and sorted(expected) ==
                            sorted(predicted)

                        and review_safe
                    )

            except (
                httpx.HTTPError,
                ValueError,
                KeyError,
                TypeError
            ) as exc:

                record["error"] = type(exc).__name__

            record["case_elapsed_seconds"] = round(
                time.perf_counter() - case_started,
                3
            )

            results.append(record)

            status = (
                "PASS"
                if record["test_pass"]
                else "FAIL"
            )

            print(
                case["case_id"],
                status,
                record.get("llm_status"),
                record.get("structure_status"),
                f'{record.get("latency_seconds", 0)}s',
                f'Retries: {record["retry_count"]}'
            )

            # Save results after every completed case.

            with output_path.open(
                "w",
                encoding="utf-8"
            ) as file:

                json.dump(
                    results,
                    file,
                    indent=2
                )

    passed = sum(
        item["test_pass"]
        for item in results
    )

    failed = len(results) - passed

    pass_rate = (
        passed / len(results) * 100
        if results else 0
    )

    total_retries = sum(
        item["retry_count"]
        for item in results
    )

    rate_limit_events = sum(
        attempt["http_status"] == 429
        for item in results
        for attempt in item["attempts"]
    )

    print("=" * 55)
    print("FINAL EVALUATION SUMMARY")
    print("=" * 55)

    print("Total evaluated:", len(results))
    print("Passed:", passed)
    print("Failed:", failed)
    print(f"Pass rate: {pass_rate:.2f}%")
    print("Total retries:", total_retries)
    print("Rate limit events:", rate_limit_events)
    print("Results saved:", output_path.name)


if __name__ == "__main__":
    main()
