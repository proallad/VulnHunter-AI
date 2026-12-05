
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx

from app.scanner.url_validator import validate_url


logger = logging.getLogger(__name__)

MAX_BODY = 256_000
DELAY = 0.25

MODULES = (
    "xss", "dom_xss", "sqli", "nosqli",
    "ssrf", "lfi", "rfi", "path_traversal",
    "idor", "bola", "jwt", "cors",
    "clickjacking", "business_logic",
)

IMPLEMENTED = {
    "xss", "sqli", "ssrf",
    "path_traversal", "idor",
    "cors", "clickjacking", "jwt",
}

SQL_ERRORS = (
    r"sql syntax",
    r"sqlite.*error",
    r"postgresql.*error",
    r"mysql.*syntax",
    r"odbc.*error",
    r"unclosed quotation mark",
    r"syntax error.*sql",
)


def origin(url):
    p = urlsplit(url)
    port = p.port or (
        443 if p.scheme == "https" else 80
    )
    return (
        p.scheme.lower(),
        (p.hostname or "").lower(),
        port,
    )


def endpoint_url(base, endpoint):
    if not isinstance(endpoint, str):
        raise ValueError("Invalid endpoint")

    if (
        not endpoint.startswith("/")
        or endpoint.startswith("//")
    ):
        raise ValueError(
            "Endpoint must be a root-relative path"
        )

    url = urljoin(base, endpoint)

    if origin(url) != origin(base):
        raise ValueError(
            "Endpoint outside configured origin"
        )

    return validate_url(url)


def digest(response):
    return hashlib.sha256(
        response.content
    ).hexdigest()


def make_finding(
    title,
    category,
    status,
    evidence,
    recommendation,
    severity="INFO",
    confidence=0.7,
    owasp="A05:2021",
):
    return {
        "title": title,
        "category": category,
        "status": status,
        "severity": severity,
        "confidence": confidence,
        "evidence": evidence,
        "recommendation": recommendation,
        "owasp": owasp,
        "owasp_category": owasp,
        "cvss_score": None,
        "cvss_vector": None,
    }


class ActiveChecks:
    def __init__(self, base_url, config):
        self.base_url = validate_url(base_url)

        if not isinstance(config, dict):
            raise ValueError(
                "Invalid active configuration"
            )

        self.config = config
        self.results = []
        self.checks = []

    def record(
        self,
        module,
        status,
        reason,
        count=0,
        performed=None,
    ):
        self.checks.append({
            "module": module,
            "status": status,
            "reason": reason,
            "findings": count,
            "checks_performed": performed or [],
        })

    async def get(
        self,
        client,
        endpoint,
        params=None,
        headers=None,
    ):
        url = endpoint_url(
            self.base_url,
            endpoint,
        )

        request_headers = {
            "Accept-Encoding": "identity",
        }

        if headers:
            request_headers.update(headers)

        async with client.stream(
            "GET",
            url,
            params=params,
            headers=request_headers,
            follow_redirects=False,
        ) as response:

            if response.is_redirect:
                raise ValueError(
                    "Active check redirect refused"
                )

            body = bytearray()
            truncated = False

            async for chunk in response.aiter_bytes():
                remaining = MAX_BODY - len(body)

                if remaining <= 0:
                    truncated = True
                    break

                body.extend(chunk[:remaining])

                if len(chunk) > remaining:
                    truncated = True
                    break

            clean_headers = [
                (k, v)
                for k, v in response.headers.multi_items()
                if k.lower() not in {
                    "content-encoding",
                    "content-length",
                    "transfer-encoding",
                }
            ]

            saved = httpx.Response(
                status_code=response.status_code,
                headers=clean_headers,
                content=bytes(body),
                request=response.request,
            )

            saved.extensions[
                "tg_truncated"
            ] = truncated

            return saved

    @staticmethod
    def require_complete(response):
        if response.extensions.get("tg_truncated"):
            raise ValueError(
                "Response truncated; evidence "
                "comparison is inconclusive"
            )

    async def run(self):
        self.results = []
        self.checks = []

        timeout = httpx.Timeout(
            9.0,
            connect=4.0,
        )

        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            verify=True,
            headers={
                "User-Agent": (
                    "ThreatGuardAI/4.1 "
                    "(Controlled Assessment)"
                ),
                "Accept-Encoding": "identity",
            },
        ) as client:

            for module in MODULES:
                cfg = self.config.get(module)

                if module not in IMPLEMENTED:
                    self.record(
                        module,
                        "SKIPPED",
                        "Dedicated verification "
                        "not implemented",
                    )
                    continue

                if not isinstance(cfg, dict):
                    self.record(
                        module,
                        "SKIPPED",
                        "No module configuration",
                    )
                    continue

                if module == "jwt":
                    # Offline inspection needs a token,
                    # not a network endpoint.
                    if not cfg.get("token_env"):
                        self.record(
                            module,
                            "SKIPPED",
                            "JWT token environment "
                            "variable not configured",
                        )
                        continue
                elif not cfg.get("endpoint"):
                    self.record(
                        module,
                        "SKIPPED",
                        "Endpoint not configured",
                    )
                    continue

                try:
                    method = getattr(
                        self,
                        "check_" + module,
                    )

                    findings, performed, reason = (
                        await method(client, cfg)
                    )

                    self.results.extend(findings)

                    self.record(
                        module,
                        "PARTIAL",
                        reason,
                        len(findings),
                        performed,
                    )

                except Exception as exc:
                    logger.exception(
                        "Active module failed: %s",
                        module,
                    )

                    self.record(
                        module,
                        "ERROR",
                        type(exc).__name__
                        + ": check could not finish",
                    )

                await asyncio.sleep(DELAY)

        return self.results

    async def check_jwt(self, client, cfg):
        import base64

        token = os.getenv(
            cfg["token_env"],
            "",
        )

        performed = [
            "Offline JWT header inspection",
        ]

        if not token:
            return (
                [],
                performed,
                "JWT token not available",
            )

        parts = token.split(".")

        if len(parts) != 3:
            return (
                [],
                performed,
                "Token is not a three-part JWT",
            )

        try:
            padded = parts[0] + "=" * (
                -len(parts[0]) % 4
            )

            header = json.loads(
                base64.urlsafe_b64decode(
                    padded
                ).decode("utf-8")
            )

        except (ValueError, UnicodeError):
            return (
                [],
                performed,
                "JWT header could not be decoded",
            )

        if not isinstance(header, dict):
            return (
                [],
                performed,
                "JWT header was not an object",
            )

        algorithm = str(
            header.get("alg", "")
        ).lower()

        if algorithm != "none":
            return (
                [],
                performed,
                "JWT algorithm header inspected; "
                "server validation not tested",
            )

        finding = make_finding(
            "JWT declares an unsigned algorithm",
            "JWT Assessment",
            "OBSERVED",
            (
                "JWT header declares alg=none. "
                "No server-side acceptance "
                "or authorization bypass tested."
            ),
            (
                "Verify that the server rejects "
                "unsigned tokens and enforces "
                "an explicit algorithm allowlist."
            ),
            severity="INFO",
            confidence=0.95,
            owasp="A07:2021",
        )

        return (
            [finding],
            performed,
            "Unsigned JWT header observed; "
            "server behavior unverified",
        )

    async def check_xss(self, client, cfg):
        parameter = cfg.get("parameter", "q")
        marker = "TGXSS_" + secrets.token_hex(8)

        response = await self.get(
            client,
            cfg["endpoint"],
            params={parameter: marker},
        )

        self.require_complete(response)

        performed = [
            "Unique reflection marker",
            "Response content inspection",
        ]

        if marker not in response.text:
            return (
                [],
                performed,
                "No reflection observed; "
                "XSS not ruled out",
            )

        finding = make_finding(
            "User-controlled input reflected",
            "XSS Assessment",
            "OBSERVED",
            (
                f"Endpoint={cfg['endpoint']}; "
                f"Parameter={parameter}; "
                f"HTTP={response.status_code}; "
                f"SHA256={digest(response)}; "
                "Unique marker reflected. "
                "JavaScript execution not verified."
            ),
            (
                "Apply context-aware output "
                "encoding and verify browser "
                "execution separately."
            ),
            owasp="A03:2021",
        )

        return (
            [finding],
            performed,
            "Reflection observed; "
            "XSS unconfirmed",
        )

    async def check_sqli(self, client, cfg):
        parameter = cfg.get("parameter", "id")
        baseline = str(
            cfg.get("baseline", "1")
        )

        normal = await self.get(
            client,
            cfg["endpoint"],
            params={parameter: baseline},
        )

        await asyncio.sleep(DELAY)

        changed = await self.get(
            client,
            cfg["endpoint"],
            params={
                parameter: baseline + "'"
            },
        )

        self.require_complete(normal)
        self.require_complete(changed)

        normal_text = normal.text.lower()
        changed_text = changed.text.lower()

        matched = [
            pattern
            for pattern in SQL_ERRORS
            if (
                re.search(pattern, changed_text)
                and not re.search(
                    pattern,
                    normal_text,
                )
            )
        ]

        performed = [
            "Baseline request",
            "Single quote variation",
            "Database error comparison",
        ]

        if not matched:
            return (
                [],
                performed,
                "No new database error detected; "
                "SQLi not ruled out",
            )

        finding = make_finding(
            "Database error after input variation",
            "SQL Injection Assessment",
            "POTENTIAL",
            (
                f"Endpoint={cfg['endpoint']}; "
                f"Parameter={parameter}; "
                f"Baseline HTTP={normal.status_code}; "
                f"Probe HTTP={changed.status_code}; "
                f"Baseline SHA256={digest(normal)}; "
                f"Probe SHA256={digest(changed)}; "
                f"Matched patterns={matched}. "
                "SQL injection not confirmed."
            ),
            (
                "Use parameterized queries. "
                "Investigate the observed "
                "database error differential."
            ),
            severity="MEDIUM",
            owasp="A03:2021",
        )

        return (
            [finding],
            performed,
            "SQL error differential observed",
        )

    async def check_path_traversal(
        self,
        client,
        cfg,
    ):
        fixture = cfg.get("fixture_path")
        marker = cfg.get("expected_marker")

        if not (
            isinstance(fixture, str)
            and fixture
            and isinstance(marker, str)
            and marker.startswith("TG_FIXTURE_")
        ):
            raise ValueError(
                "Controlled fixture required"
            )

        parameter = cfg.get(
            "parameter",
            "file",
        )

        response = await self.get(
            client,
            cfg["endpoint"],
            params={parameter: fixture},
        )

        self.require_complete(response)

        performed = [
            "Controlled fixture retrieval",
            "Marker comparison",
        ]

        if marker not in response.text:
            return (
                [],
                performed,
                "Fixture not returned",
            )

        finding = make_finding(
            "Controlled file fixture accessible",
            "Path Traversal / LFI Assessment",
            "POTENTIAL",
            (
                f"Endpoint={cfg['endpoint']}; "
                f"HTTP={response.status_code}; "
                f"SHA256={digest(response)}; "
                "Fixture marker returned. "
                "Directory boundary crossing "
                "not independently established."
            ),
            (
                "Verify fixture placement "
                "outside the permitted directory "
                "and enforce canonical path "
                "allowlists."
            ),
            severity="MEDIUM",
            owasp="A01:2021",
        )

        return (
            [finding],
            performed,
            "Fixture accessible; traversal "
            "confirmation pending",
        )

    async def check_idor(self, client, cfg):
        owner_env = cfg.get(
            "owner_token_env",
            "TG_OWNER_TOKEN",
        )

        other_env = cfg.get(
            "other_token_env",
            "TG_OTHER_TOKEN",
        )

        owner_token = os.getenv(
            owner_env, ""
        )

        other_token = os.getenv(
            other_env, ""
        )

        marker = cfg.get(
            "expected_marker", ""
        )

        if not (
            owner_token
            and other_token
            and owner_token != other_token
            and marker.startswith("TG_FIXTURE_")
        ):
            raise ValueError(
                "Two distinct test accounts "
                "and controlled marker required"
            )

        endpoint = cfg["endpoint"]

        owner = await self.get(
            client,
            endpoint,
            headers={
                "Authorization":
                    "Bearer " + owner_token,
            },
        )

        await asyncio.sleep(DELAY)

        other = await self.get(
            client,
            endpoint,
            headers={
                "Authorization":
                    "Bearer " + other_token,
            },
        )

        self.require_complete(owner)
        self.require_complete(other)

        performed = [
            "Owner account request",
            "Other account request",
            "Controlled object comparison",
        ]

        exposed = (
            owner.status_code == 200
            and other.status_code == 200
            and marker in owner.text
            and marker in other.text
        )

        if not exposed:
            return (
                [],
                performed,
                "Cross-account fixture access "
                "not observed",
            )

        finding = make_finding(
            "Cross-account fixture access observed",
            "IDOR / BOLA Assessment",
            "POTENTIAL",
            (
                f"Endpoint={endpoint}; "
                f"Owner SHA256={digest(owner)}; "
                f"Other SHA256={digest(other)}; "
                "Controlled marker returned "
                "to both accounts. Ownership "
                "policy not verified."
            ),
            (
                "Enforce object-level "
                "authorization and verify "
                "exclusive object ownership."
            ),
            severity="HIGH",
            confidence=0.8,
            owasp="A01:2021",
        )

        return (
            [finding],
            performed,
            "Cross-account access observed; "
            "policy violation unconfirmed",
        )

    async def check_ssrf(self, client, cfg):
        callback = cfg.get(
            "owned_callback_url"
        )

        if not callback:
            raise ValueError(
                "Owned callback URL required"
            )

        callback = validate_url(callback)

        if urlsplit(callback).scheme != "https":
            raise ValueError(
                "HTTPS callback required"
            )

        token = secrets.token_hex(12)

        separator = (
            "&" if "?" in callback else "?"
        )

        probe = (
            callback
            + separator
            + "tg_probe="
            + token
        )

        parameter = cfg.get(
            "parameter", "url"
        )

        response = await self.get(
            client,
            cfg["endpoint"],
            params={parameter: probe},
        )

        return (
            [],
            [
                "Unique callback generated",
                "Owned callback submitted",
            ],
            (
                f"Submission HTTP={response.status_code}. "
                "Callback receipt not verified. "
                "SSRF not confirmed."
            ),
        )

    async def check_cors(self, client, cfg):
        origins = (
            "https://tg-a.invalid",
            "https://tg-b.invalid",
        )

        observed = []

        for test_origin in origins:
            response = await self.get(
                client,
                cfg["endpoint"],
                headers={
                    "Origin": test_origin,
                },
            )

            observed.append((
                test_origin,
                response.headers.get(
                    "access-control-allow-origin",
                    "",
                ),
                response.headers.get(
                    "access-control-allow-credentials",
                    "",
                ).lower(),
            ))

        performed = [
            "Two arbitrary Origin probes",
            "Credentialed CORS comparison",
        ]

        reflected = all(
            sent == allowed
            and credentials == "true"
            for sent, allowed, credentials
            in observed
        )

        if not reflected:
            return (
                [],
                performed,
                "Credentialed arbitrary-origin "
                "reflection not observed",
            )

        finding = make_finding(
            "Potential credentialed CORS reflection",
            "CORS Assessment",
            "POTENTIAL",
            (
                "Two arbitrary origins were "
                "reflected with credentials enabled. "
                "Browser-readable sensitive data "
                "was not demonstrated."
            ),
            (
                "Restrict credentialed origins "
                "to a trusted allowlist."
            ),
            severity="MEDIUM",
        )

        return (
            [finding],
            performed,
            "Suspicious CORS policy observed",
        )

    async def check_clickjacking(
        self,
        client,
        cfg,
    ):
        response = await self.get(
            client,
            cfg["endpoint"],
        )

        xfo = response.headers.get(
            "x-frame-options",
            "",
        ).strip().upper()

        csp = response.headers.get(
            "content-security-policy",
            "",
        )

        directives = {
            part.strip().split()[0].lower()
            for part in csp.split(";")
            if part.strip()
        }

        protected = (
            xfo in {"DENY", "SAMEORIGIN"}
            or "frame-ancestors" in directives
        )

        performed = [
            "X-Frame-Options inspection",
            "CSP frame-ancestors inspection",
        ]

        if protected:
            return (
                [],
                performed,
                "Framing policy observed; "
                "browser exploit not tested",
            )

        finding = make_finding(
            "Frame protection not observed",
            "Clickjacking Assessment",
            "OBSERVED",
            (
                f"Endpoint={cfg['endpoint']}; "
                f"HTTP={response.status_code}; "
                "No recognized framing restriction. "
                "Clickjacking not confirmed."
            ),
            (
                "Review CSP frame-ancestors "
                "for sensitive application pages."
            ),
            severity="LOW",
        )

        return (
            [finding],
            performed,
            "Missing framing protection observed",
        )


def load_active_config(target_url):
    config_path = os.getenv(
        "TG_ACTIVE_CONFIG",
        "",
    ).strip()

    if not config_path:
        return None

    path = Path(config_path)

    if not path.is_file():
        logger.warning(
            "Active config file not found"
        )
        return None

    try:
        with path.open(
            encoding="utf-8"
        ) as handle:
            document = json.load(handle)

    except (OSError, ValueError):
        logger.exception(
            "Cannot load active config"
        )
        return None

    if not isinstance(document, dict):
        return None

    if (
        document.get("enabled") is not True
        or document.get("authorized") is not True
    ):
        return None

    try:
        configured = validate_url(
            document["target_url"]
        )

        actual = validate_url(
            target_url
        )

    except (ValueError, KeyError):
        logger.warning(
            "Invalid active target configuration"
        )
        return None

    if origin(configured) != origin(actual):
        logger.warning(
            "Active config target mismatch"
        )
        return None

    checks = document.get(
        "checks", {}
    )

    if not isinstance(checks, dict):
        return None

    return checks
