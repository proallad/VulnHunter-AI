from __future__ import annotations

import asyncio
import logging
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import (
    parse_qsl,
    urljoin,
    urlsplit,
)

import httpx

from app.scanner.url_validator import validate_url
from app.scanner.active_checks import (
    ActiveChecks,
    load_active_config,
    MODULES,
)

logger = logging.getLogger(__name__)

MAX_PAGES = 12
MAX_BODY = 256_000
MAX_SCRIPTS = 12
ACTIVE_TIMEOUT = 90

TIMEOUT = httpx.Timeout(
    12.0,
    connect=5.0,
)


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()

        self.links = []
        self.scripts = []
        self.forms = []
        self.current_form = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)

        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])

        if tag == "script" and attrs.get("src"):
            self.scripts.append(attrs["src"])

        if tag == "form":
            self.current_form = {
                "action": attrs.get("action", ""),
                "method": attrs.get(
                    "method", "GET"
                ).upper(),
                "inputs": [],
            }

            self.forms.append(self.current_form)

        if (
            tag in ("input", "textarea", "select")
            and self.current_form is not None
            and attrs.get("name")
        ):
            self.current_form["inputs"].append(
                attrs["name"]
            )

    def handle_endtag(self, tag):
        if tag == "form":
            self.current_form = None


class DeepScanner:
    def __init__(
        self,
        target_url,
        auth_token=None,
        user2_token=None,
        oob_callback=None,
        ai_client=None,
    ):
        self.target_url = validate_url(target_url)

        # Retained for compatibility with existing API.
        # Secrets are not automatically injected into
        # discovered endpoints.
        self.auth_token = auth_token
        self.user2_token = user2_token
        self.oob_callback = oob_callback
        self.ai_client = ai_client

        self.errors = []
        self.module_results = []
        self.partial_findings = []

        self.inventory = {
            "pages": [],
            "forms": [],
            "parameters": [],
            "scripts": [],
        }

    @staticmethod
    def origin(url):
        parsed = urlsplit(url)

        return (
            parsed.scheme.lower(),
            (parsed.hostname or "").lower(),
            parsed.port or (
                443 if parsed.scheme == "https"
                else 80
            ),
        )

    def allowed(self, url):
        try:
            return (
                self.origin(url)
                == self.origin(self.target_url)
            )
        except ValueError:
            return False

    @staticmethod
    def finding(
        title,
        category,
        evidence,
        recommendation,
        severity="INFO",
        status="OBSERVED",
        confidence=0.7,
        owasp="A05:2021",
    ):
        return {
            "title": title,
            "category": category,
            "evidence": evidence,
            "recommendation": recommendation,
            "severity": severity,
            "status": status,
            "confidence": confidence,
            "owasp": owasp,
            "owasp_category": owasp,
            "cvss_score": None,
            "cvss_vector": None,
        }

    def record(
        self,
        module,
        status,
        reason,
        findings=0,
        checks=None,
    ):
        self.module_results.append({
            "module": module,
            "status": status,
            "reason": reason,
            "findings": findings,
            "checks_performed": checks or [],
        })

    async def fetch(self, client, url, headers=None):
        url = validate_url(url)

        if not self.allowed(url):
            raise ValueError(
                "Request outside authorized origin"
            )

        request_headers = {
            "Accept-Encoding": "identity",
        }

        if headers:
            request_headers.update(headers)

        async with client.stream(
            "GET",
            url,
            headers=request_headers,
            follow_redirects=False,
        ) as response:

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
                (key, value)
                for key, value
                in response.headers.multi_items()
                if key.lower() not in {
                    "content-length",
                    "content-encoding",
                    "transfer-encoding",
                }
            ]

            saved = httpx.Response(
                status_code=response.status_code,
                headers=clean_headers,
                content=bytes(body),
                request=response.request,
            )

            saved.extensions["tg_truncated"] = truncated

            return saved

    async def discover(self, client):
        queue = deque([self.target_url])
        visited = set()

        pages = []
        forms = []
        parameters = set()
        scripts = set()

        while queue and len(visited) < MAX_PAGES:
            url = queue.popleft()

            if url in visited or not self.allowed(url):
                continue

            visited.add(url)

            try:
                response = await self.fetch(
                    client, url
                )
            except Exception as exc:
                self.errors.append(
                    "Discovery failed: "
                    + type(exc).__name__
                )
                continue

            pages.append({
                "url": url,
                "status": response.status_code,
                "content_type": response.headers.get(
                    "content-type", ""
                ),
                "truncated": response.extensions.get(
                    "tg_truncated", False
                ),
            })

            for key, _ in parse_qsl(
                urlsplit(url).query,
                keep_blank_values=True,
            ):
                parameters.add((url, key))

            if "html" not in response.headers.get(
                "content-type", ""
            ).lower():
                continue

            parser = PageParser()

            try:
                parser.feed(response.text)
            except Exception:
                continue

            for href in parser.links:
                next_url = urljoin(url, href)

                if (
                    self.allowed(next_url)
                    and next_url not in visited
                ):
                    queue.append(next_url)

            for script in parser.scripts:
                script_url = urljoin(url, script)

                if self.allowed(script_url):
                    scripts.add(script_url)

            for form in parser.forms:
                action = urljoin(
                    url,
                    form["action"] or url,
                )

                if not self.allowed(action):
                    continue

                forms.append({
                    "url": action,
                    "method": form["method"],
                    "inputs": form["inputs"],
                })

                for name in form["inputs"]:
                    parameters.add((action, name))

        self.inventory = {
            "pages": pages,
            "forms": forms,
            "parameters": [
                {"url": url, "name": name}
                for url, name in sorted(parameters)
            ],
            "scripts": sorted(scripts),
        }

        self.record(
            "endpoint_discovery",
            "COMPLETED" if pages else "ERROR",
            f"Discovered {len(pages)} pages.",
            checks=["Bounded same-origin crawl"],
        )

    def check_headers(self, response):
        findings = []
        headers = response.headers

        if not headers.get(
            "content-security-policy"
        ):
            findings.append(self.finding(
                "Content Security Policy missing",
                "HTTP Configuration",
                "CSP header not observed.",
                "Implement a restrictive CSP.",
                severity="LOW",
            ))

        if (
            urlsplit(str(response.url)).scheme
            != "https"
        ):
            findings.append(self.finding(
                "Unencrypted HTTP connection",
                "Transport Security",
                "Target uses HTTP.",
                "Enable HTTPS and redirect HTTP.",
                severity="MEDIUM",
            ))

        self.record(
            "http_configuration",
            "COMPLETED",
            "HTTP response headers inspected.",
            len(findings),
            ["CSP", "Transport scheme"],
        )

        return findings

    async def check_cors(self, client):
        findings = []

        origins = (
            "https://tg-a.invalid",
            "https://tg-b.invalid",
        )

        results = []

        for origin in origins:
            response = await self.fetch(
                client,
                self.target_url,
                headers={"Origin": origin},
            )

            results.append({
                "sent": origin,
                "allowed": response.headers.get(
                    "access-control-allow-origin", ""
                ),
                "credentials": response.headers.get(
                    "access-control-allow-credentials",
                    "",
                ).lower(),
            })

        suspicious = all(
            item["sent"] == item["allowed"]
            and item["credentials"] == "true"
            for item in results
        )

        if suspicious:
            findings.append(self.finding(
                "Credentialed arbitrary-origin CORS",
                "CORS",
                (
                    "Two distinct arbitrary origins "
                    "were reflected with credentials "
                    "enabled. Sensitive data exposure "
                    "was not verified."
                ),
                (
                    "Allow only trusted origins and "
                    "review credentialed cross-origin "
                    "access."
                ),
                severity="MEDIUM",
                status="POTENTIAL",
                owasp="A05:2021",
            ))

        self.record(
            "cors",
            "PARTIAL",
            "CORS response policy inspected.",
            len(findings),
            ["Two Origin header variations"],
        )

        return findings

    async def inspect_javascript(self, client):
        findings = []

        sink_patterns = {
            "innerHTML": r"\.innerHTML\s*=",
            "document.write": r"document\.write\s*\(",
            "eval": r"\beval\s*\(",
            "insertAdjacentHTML":
                r"\.insertAdjacentHTML\s*\(",
        }

        sources = (
            r"location\.(?:hash|search|href)",
            r"document\.URL",
            r"document\.referrer",
        )

        inspected = 0

        for url in self.inventory["scripts"][:MAX_SCRIPTS]:
            try:
                response = await self.fetch(
                    client, url
                )
            except Exception as exc:
                self.errors.append(
                    "JavaScript inspection: "
                    + type(exc).__name__
                )
                continue

            if response.extensions.get("tg_truncated"):
                continue

            script = response.text
            inspected += 1

            sinks = [
                name
                for name, pattern in sink_patterns.items()
                if re.search(pattern, script)
            ]

            source_found = any(
                re.search(pattern, script)
                for pattern in sources
            )

            if sinks and source_found:
                findings.append(self.finding(
                    "Potential DOM XSS source and sink",
                    "DOM XSS",
                    (
                        f"Script={url}; "
                        f"Sources and sinks observed; "
                        f"Sinks={', '.join(sinks)}. "
                        "No dataflow or browser "
                        "execution confirmed."
                    ),
                    (
                        "Trace untrusted values to "
                        "DOM sinks; use safe text APIs "
                        "and browser-based verification."
                    ),
                    severity="MEDIUM",
                    status="POTENTIAL",
                    owasp="A03:2021",
                ))

        self.record(
            "dom_xss",
            "PARTIAL" if inspected else "SKIPPED",
            f"Inspected {inspected} JavaScript files.",
            len(findings),
            ["Static source/sink inspection"]
            if inspected else [],
        )

        return findings

    async def check_clickjacking(self, client):
        response = await self.fetch(
            client,
            self.target_url,
        )

        xfo = response.headers.get(
            "x-frame-options", ""
        ).upper()

        csp = response.headers.get(
            "content-security-policy", ""
        ).lower()

        protected = (
            xfo in {"DENY", "SAMEORIGIN"}
            or "frame-ancestors" in csp
        )

        findings = []

        if not protected:
            findings.append(self.finding(
                "Frame protection not observed",
                "Clickjacking",
                (
                    "No recognized X-Frame-Options "
                    "or CSP frame-ancestors restriction "
                    "was observed. Exploit not verified."
                ),
                (
                    "Set CSP frame-ancestors for "
                    "sensitive application pages."
                ),
                severity="LOW",
            ))

        self.record(
            "clickjacking",
            "PARTIAL",
            "Frame protection headers inspected.",
            len(findings),
            [
                "X-Frame-Options",
                "CSP frame-ancestors",
            ],
        )

        return findings

    async def scan_all(self):
        self.errors = []
        self.module_results = []
        self.partial_findings = []

        findings = self.partial_findings

        async with httpx.AsyncClient(
            timeout=TIMEOUT,
            trust_env=False,
            verify=True,
            follow_redirects=False,
            limits=httpx.Limits(
                max_connections=3,
                max_keepalive_connections=2,
            ),
        ) as client:

            try:
                response = await self.fetch(
                    client, self.target_url
                )
                findings.extend(
                    self.check_headers(response)
                )
            except Exception as exc:
                self.errors.append(
                    "Baseline: "
                    + type(exc).__name__
                )

            try:
                await self.discover(client)
            except Exception as exc:
                self.errors.append(
                    "Discovery: "
                    + type(exc).__name__
                )

            for name, method in (
                ("cors", self.check_cors),
                ("dom_xss", self.inspect_javascript),
                ("clickjacking", self.check_clickjacking),
            ):
                try:
                    findings.extend(
                        await method(client)
                    )
                except Exception as exc:
                    self.errors.append(
                        f"{name}: {type(exc).__name__}"
                    )
                    self.record(
                        name,
                        "ERROR",
                        "Passive check failed.",
                    )

        # Controlled active checks are intentionally
        # configured separately and are never enabled
        # just because the target was discovered.
        config = load_active_config(
            self.target_url
        )

        if config is not None:
            active = ActiveChecks(
                self.target_url,
                config,
            )

            try:
                active_findings = await asyncio.wait_for(
                    active.run(),
                    timeout=ACTIVE_TIMEOUT,
                )

                findings.extend(active_findings)

            except asyncio.TimeoutError:
                self.errors.append(
                    "Active checks timed out"
                )

            except Exception as exc:
                self.errors.append(
                    "Active checks: "
                    + type(exc).__name__
                )

            self.module_results.extend(
                active.checks
            )

        recorded = {
            item["module"]
            for item in self.module_results
        }

        for module in MODULES:
            if module not in recorded:
                self.record(
                    module,
                    "SKIPPED",
                    (
                        "No configured verification "
                        "was executed."
                    ),
                )

        # Never turn an observation into
        # a confirmed exploit automatically.
        for finding in findings:
            if finding.get("status") == "CONFIRMED":
                finding["status"] = "POTENTIAL"

        return findings