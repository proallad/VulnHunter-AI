"""Local/CI smoke: synthetic evidence only, no external scanning or LLM call."""
import json
import os
import secrets
import urllib.error
import urllib.request

BASE = os.environ.get("SMOKE_BASE_URL", "http://127.0.0.1:5501")

def request(path, data=None, token=None):
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(BASE + path, data=None if data is None else json.dumps(data).encode(), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()

def expect(status, allowed, label):
    if status not in allowed:
        raise AssertionError(f"{label}: HTTP {status}; expected {allowed}")

def main():
    status, body = request("/health")
    expect(status, (200,), "Proxied health")
    assert json.loads(body)["status"] == "ok"
    for path in ("/", "/ai-agent.html", "/assets/api.js"):
        status, body = request(path)
        expect(status, (200,), path)
        if path.endswith("api.js"):
            assert "window.location.origin" in body, "API client origin was not rewritten"
    payload = {"scheme": "https", "headers": {"content-security-policy": "default-src 'self'", "strict-transport-security": "max-age=31536000", "x-content-type-options": "nosniff"}, "complete": True}
    status, _ = request("/api/agent/analyze", payload)
    expect(status, (401, 403), "Unauthenticated agent request")
    email = "ci-" + secrets.token_hex(6) + "@example.com"
    password = secrets.token_urlsafe(24)
    status, _ = request("/api/auth/register", {"name": "CI Test", "email": email, "password": password})
    expect(status, (200, 201), "Registration")
    status, body = request("/api/auth/login", {"email": email, "password": password})
    expect(status, (200,), "Login")
    token = json.loads(body)["access_token"]
    status, _ = request("/api/auth/me", token=token)
    expect(status, (200,), "Authenticated user")
    for complete in (True, False):
        payload["complete"] = complete
        status, body = request("/api/agent/analyze", payload, token)
        expect(status, (200,), "Agent skip flow")
        result = json.loads(body)
        assert result["llm_status"] == "SKIPPED", "Unexpected LLM status"
        assert result["structure_status"] == "NOT_GENERATED"
        assert result["review_status"] == "PENDING_HUMAN_REVIEW"
        assert result["evidence_validation"]["exploitability"] == "NOT_ESTABLISHED"
    print("PASS: frontend, proxy, health, registration, login, authorization and two safe agent skip cases")

if __name__ == "__main__":
    main()
