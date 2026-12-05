
from __future__ import annotations

import hashlib
from urllib.parse import urlsplit

import httpx

from app.scanner.url_validator import validate_url
from app.scanner.security_result import (
    SecurityAssessment,
    SecurityFinding,
    ModuleExecution,
)


ALL_MODULES = (
    "xss",
    "dom_xss",
    "sqli",
    "nosqli",
    "ssrf",
    "lfi",
    "rfi",
    "path_traversal",
    "idor",
    "bola",
    "jwt",
    "cors",
    "clickjacking",
    "business_logic",
)

DEFAULT_REASON = (
    "Dedicated verifier not executed. "
    "No security conclusion can be drawn."
)


class RealSecurityEngine:

    def __init__(self, target_url: str):
        self.target_url = validate_url(target_url)
        self.assessment = SecurityAssessment(
            target_url=self.target_url
        )
        self.executed = set()

    def _finding(
        self,
        module: str,
        title: str,
        severity: str,
        evidence: dict,
        recommendation: str,
        status: str = "OBSERVED",
        confidence: float = 0.9,
    ):
        self.assessment.add_finding(
            SecurityFinding(
                module=module,
                title=title,
                severity=severity,
                status=status,
                confidence=confidence,
                evidence=evidence,
                recommendation=recommendation,
            )
        )

    def _module(
        self,
        name: str,
        status: str,
        checks: list[str],
        reason: str = "",
        finding_count: int = 0,
    ):
        self.executed.add(name)
        self.assessment.add_module(
            ModuleExecution(
                module=name,
                status=status,
                checks_performed=checks,
                reason=reason,
                finding_count=finding_count,
            )
        )

    async def _fetch(
        self,
        client: httpx.AsyncClient,
        headers: dict | None = None,
    ):
        # Do not follow redirects automatically.
        return await client.get(
            self.target_url,
            headers=headers or {},
            follow_redirects=False,
        )

    def _check_clickjacking(
        self,
        response: httpx.Response,
    ):
        before = len(self.assessment.findings)

        xfo = response.headers.get(
            "x-frame-options", ""
        ).strip().upper()

        csp = response.headers.get(
            "content-security-policy", ""
        )

        directives = {
            part.strip().split()[0].lower(): (
                part.strip().split()[1:]
            )
            for part in csp.split(";")
            if part.strip()
        }

        frame_ancestors = directives.get(
            "frame-ancestors"
        )

        has_xfo = xfo in (
            "DENY",
            "SAMEORIGIN",
        )

        # Header-only check: not a browser exploit proof.
        if not has_xfo and frame_ancestors is None:
            self._finding(
                module="clickjacking",
                title="Framing protection not observed",
                severity="LOW",
                evidence={
                    "url": self.target_url,
                    "x_frame_options": xfo or None,
                    "frame_ancestors": None,
                    "http_status": response.status_code,
                },
                recommendation=(
                    "Evaluate whether this page needs "
                    "framing protection. Apply CSP "
                    "frame-ancestors where appropriate."
                ),
            )

        self._module(
            "clickjacking",
            "PARTIAL",
            ["X-Frame-Options", "CSP frame-ancestors"],
            "Response policy checked; interactive "
            "clickjacking was not verified.",
            len(self.assessment.findings) - before,
        )

    def _check_headers(
        self,
        response: httpx.Response,
    ):
        before = len(self.assessment.findings)
        headers = response.headers

        if not headers.get("content-security-policy"):
            self._finding(
                "http_headers",
                "Content Security Policy not observed",
                "INFO",
                {
                    "url": self.target_url,
                    "http_status": response.status_code,
                    "header": "Content-Security-Policy",
                },
                "Review and deploy a suitable CSP.",
            )

        if (
            urlsplit(self.target_url).scheme == "https"
            and not headers.get(
                "strict-transport-security"
            )
        ):
            self._finding(
                "http_headers",
                "HSTS header not observed",
                "LOW",
                {
                    "url": self.target_url,
                    "http_status": response.status_code,
                    "header": "Strict-Transport-Security",
                },
                "Review HTTPS enforcement and HSTS.",
            )

        self._module(
            "http_headers",
            "COMPLETED",
            ["CSP presence", "HSTS presence"],
            "Header observations only; not proof "
            "of an exploitable vulnerability.",
            len(self.assessment.findings) - before,
        )

    def _check_cookies(
        self,
        response: httpx.Response,
    ):
        before = len(self.assessment.findings)

        cookie_headers = response.headers.get_list(
            "set-cookie"
        )

        for raw_cookie in cookie_headers:
            parts = [
                item.strip()
                for item in raw_cookie.split(";")
            ]

            if not parts:
                continue

            name = parts[0].split("=", 1)[0]

            attributes = {
                item.split("=", 1)[0].lower()
                for item in parts[1:]
            }

            missing = []

            if (
                urlsplit(self.target_url).scheme
                == "https"
                and "secure" not in attributes
            ):
                missing.append("Secure")

            if "httponly" not in attributes:
                missing.append("HttpOnly")

            if "samesite" not in attributes:
                missing.append("SameSite")

            if missing:
                self._finding(
                    "cookies",
                    "Cookie security attributes missing",
                    "INFO",
                    {
                        "cookie_name": name,
                        "missing_attributes": missing,
                        "http_status": response.status_code,
                    },
                    "Review cookie purpose and set "
                    "appropriate security attributes.",
                )

        self._module(
            "cookies",
            "COMPLETED",
            ["Set-Cookie attribute inspection"],
            "Only cookies set in this response "
            "were inspected.",
            len(self.assessment.findings) - before,
        )

    async def _check_cors(
        self,
        client: httpx.AsyncClient,
    ):
        before = len(self.assessment.findings)

        origin = (
            "https://threatguard-test.invalid"
        )

        response = await self._fetch(
            client,
            headers={
                "Origin": origin,
            },
        )

        acao = response.headers.get(
            "access-control-allow-origin", ""
        ).strip()

        acac = response.headers.get(
            "access-control-allow-credentials", ""
        ).strip().lower()

        if acao == origin and acac == "true":
            self._finding(
                "cors",
                "Arbitrary origin reflected with credentials",
                "MEDIUM",
                {
                    "url": self.target_url,
                    "request_origin": origin,
                    "allow_origin": acao,
                    "allow_credentials": acac,
                    "http_status": response.status_code,
                    "response_sha256": hashlib.sha256(
                        response.content
                    ).hexdigest(),
                },
                "Restrict credentialed CORS access "
                "to explicitly trusted origins.",
                status="POTENTIAL",
                confidence=0.85,
            )

        self._module(
            "cors",
            "PARTIAL",
            ["Origin response-header comparison"],
            "CORS behavior observed. Browser-readable "
            "sensitive data was not verified.",
            len(self.assessment.findings) - before,
        )

    async def scan(self) -> dict:
        timeout = httpx.Timeout(
            connect=5.0,
            read=10.0,
            write=5.0,
            pool=5.0,
        )

        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            trust_env=False,
            headers={
                "User-Agent": (
                    "ThreatGuardAI-Assessment/1.0"
                ),
            },
        ) as client:

            try:
                response = await self._fetch(client)

            except httpx.HTTPError as exc:
                for module in (
                    "clickjacking",
                    "cors",
                ):
                    self._module(
                        module,
                        "ERROR",
                        [],
                        f"HTTP request failed: "
                        f"{type(exc).__name__}",
                    )

                return self._finish()

            self._check_headers(response)
            self._check_cookies(response)
            self._check_clickjacking(response)

            try:
                await self._check_cors(client)

            except httpx.HTTPError as exc:
                self._module(
                    "cors",
                    "ERROR",
                    [],
                    f"CORS request failed: "
                    f"{type(exc).__name__}",
                )

        return self._finish()

    def _finish(self) -> dict:
        for module in ALL_MODULES:
            if module not in self.executed:
                self._module(
                    module,
                    "SKIPPED",
                    [],
                    DEFAULT_REASON,
                )

        return self.assessment.to_dict()
