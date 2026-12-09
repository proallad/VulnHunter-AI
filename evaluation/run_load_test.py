import http.client
import time
import json
import math
import statistics
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

def request_health(_):
    start = time.perf_counter()
    conn = http.client.HTTPConnection(
        "127.0.0.1", 8001, timeout=10
    )
    status = None
    error = None
    success = False

    try:
        conn.request("GET", "/health")
        response = conn.getresponse()
        status = response.status
        data = json.loads(response.read())
        success = (
            status == 200
            and data.get("status") == "ok"
            and data.get("service") == "vulnhunter-api"
        )
    except Exception as exc:
        error = type(exc).__name__
    finally:
        conn.close()

    return {
        "success": success,
        "http_status": status,
        "latency_ms": (time.perf_counter() - start) * 1000,
        "error": error
    }

def run_test(concurrency, total=30):
    start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(request_health, range(total)))

    duration = time.perf_counter() - start
    latencies = sorted(r["latency_ms"] for r in results)
    passed = sum(r["success"] for r in results)

    return {
        "concurrency": concurrency,
        "total_requests": total,
        "passed": passed,
        "failed": total - passed,
        "success_rate_percent": round(passed / total * 100, 2),
        "error_rate_percent": round((total - passed) / total * 100, 2),
        "average_latency_ms": round(statistics.mean(latencies), 2),
        "p95_latency_ms": round(
            latencies[math.ceil(0.95 * total) - 1], 2
        ),
        "max_latency_ms": round(max(latencies), 2),
        "throughput_rps": round(total / duration, 2),
        "duration_seconds": round(duration, 3),
        "requests": results
    }

print("=== VULNHUNTER AI LOAD TEST ===")

results = []

for concurrency in [1, 5, 10]:
    result = run_test(concurrency)
    results.append(result)

    print(f"\nConcurrency: {concurrency}")

    for key, value in result.items():
        if key != "requests":
            print(f"{key}: {value}")

report = {
    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    "endpoint": "http://127.0.0.1:8001/health",
    "scope": "Local health endpoint only",
    "total_requests": 90,
    "total_passed": sum(r["passed"] for r in results),
    "total_failed": sum(r["failed"] for r in results),
    "scenarios": results
}

path = Path(__file__).parent / (
    "load_test_results_" +
    datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S") +
    ".json"
)

path.write_text(json.dumps(report, indent=2), encoding="utf-8")

print("\n=== FINAL SUMMARY ===")
print("Total requests:", report["total_requests"])
print("Total passed:", report["total_passed"])
print("Total failed:", report["total_failed"])
print("Report saved:", path)
