import httpx
from typing import Dict, List

SECURITY_HEADERS = {
    "content-security-policy": {
        "title": "Missing Content-Security-Policy",
        "severity": "HIGH",
        "owasp": "A02:2025",
        "recommendation": "Add a Content-Security-Policy header with default-src 'self'.",
    },
    "strict-transport-security": {
        "title": "Missing Strict-Transport-Security",
        "severity": "MEDIUM",
        "owasp": "A02:2025",
        "recommendation": "Add Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "x-content-type-options": {
        "title": "Missing X-Content-Type-Options",
        "severity": "LOW",
        "owasp": "A02:2025",
        "recommendation": "Add X-Content-Type-Options: nosniff",
    },
    "x-frame-options": {
        "title": "Missing X-Frame-Options",
        "severity": "MEDIUM",
        "owasp": "A02:2025",
        "recommendation": "Add X-Frame-Options: DENY or SAMEORIGIN",
    },
    "referrer-policy": {
        "title": "Missing Referrer-Policy",
        "severity": "LOW",
        "owasp": "A02:2025",
        "recommendation": "Add Referrer-Policy: strict-origin-when-cross-origin",
    },
}


async def analyze_headers(url: str) -> Dict:
    """
    Fetch the URL and analyze security headers.
    Returns a dict with headers, findings, score, and risk_level.
    """
    findings: List[Dict] = []

    try:
        async with httpx.AsyncClient(
            timeout=10,
            follow_redirects=True,
            max_redirects=3,
            headers={"User-Agent": "ThreatGuardAI/1.0 (Security Scanner)"},
        ) as client:
            response = await client.get(url)
            headers = {k.lower(): v for k, v in response.headers.items()}

            # Check each security header
            for header_key, meta in SECURITY_HEADERS.items():
                if header_key not in headers:
                    findings.append({
                        "title": meta["title"],
                        "category": "Security Misconfiguration",
                        "owasp_category": meta["owasp"],
                        "severity": meta["severity"],
                        "status": "OBSERVED",
                        "confidence": 0.96,
                        "evidence": f"Header '{header_key}' was not observed in the response.",
                        "recommendation": meta["recommendation"],
                    })

            # Check HTTPS
            if not url.startswith("https://"):
                findings.append({
                    "title": "No HTTPS",
                    "category": "Transport Security",
                    "owasp_category": "A04:2025",
                    "severity": "HIGH",
                    "status": "OBSERVED",
                    "confidence": 1.0,
                    "evidence": "The site responded over plain HTTP.",
                    "recommendation": "Enable HTTPS with a valid TLS certificate.",
                })

            # Calculate score
            penalty = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}
            score = 100
            for f in findings:
                score -= penalty.get(f["severity"], 0)
            score = max(0, min(100, score))

            # Determine risk level
            if score >= 80:
                level = "Low"
            elif score >= 60:
                level = "Medium"
            else:
                level = "High"

            return {
                "headers": headers,
                "findings": findings,
                "score": score,
                "risk_level": level,
            }

    except httpx.TimeoutException:
        return {
            "headers": {}, "findings": [], "score": 0,
            "risk_level": "Unknown",
            "error": "Request timed out while connecting to target",
        }
    except httpx.ConnectError as e:
        return {
            "headers": {}, "findings": [], "score": 0,
            "risk_level": "Unknown",
            "error": f"Could not connect to target: {e}",
        }
    except Exception as e:
        return {
            "headers": {}, "findings": [], "score": 0,
            "risk_level": "Unknown",
            "error": str(e),
        }