
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit


# Include all modules actually emitted by DeepScanner
# and ActiveChecks.
MODULES = (
    "endpoint_discovery",
    "http_configuration",
    "xss",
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
    "dom_xss",
    "clickjacking",
    "business_logic",
)

VALID_STATUSES = {
    "COMPLETED",
    "PARTIAL",
    "SKIPPED",
    "ERROR",
}

VALID_FINDING_STATUSES = {
    "CONFIRMED",
    "POTENTIAL",
    "OBSERVED",
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}


def safe(value, limit=2000):
    """Convert a value into bounded, printable text."""
    if value is None:
        return ""

    text = str(value).strip()
    text = "".join(
        char if char.isprintable() or char == "\n"
        else " "
        for char in text
    )
    return text[:limit]


def md_inline(value, limit=2000):
    """Escape untrusted content used in Markdown lines."""
    text = safe(value, limit)
    text = " ".join(text.split())

    for char in ("\\", "`", "*", "_", "[", "]",
                 "<", ">", "|"):
        text = text.replace(char, "\\" + char)

    return text


def md_block(value, limit=5000):
    """
    Display untrusted evidence as an indented code block
    to prevent it from becoming report headings or links.
    """
    text = safe(value, limit)

    if not text:
        return "    No evidence supplied."

    return "\n".join(
        "    " + line
        for line in text.splitlines()
    )


def normalize_status(value):
    status = safe(value, 30).upper()

    if status not in VALID_STATUSES:
        return "ERROR"

    return status


def normalize_modules(module_results):
    """
    Preserve the response contract expected by scans.py:

    [
        {
            "module": str,
            "status": str,
            "reason": str,
            "checks": list[str]
        }
    ]
    """
    if not isinstance(module_results, list):
        module_results = []

    grouped = {}

    for item in module_results:
        if not isinstance(item, dict):
            continue

        name = safe(
            item.get("module"),
            100,
        ).lower()

        if name not in MODULES:
            continue

        grouped.setdefault(name, []).append(item)

    output = []

    for module in MODULES:
        entries = grouped.get(module, [])

        if not entries:
            output.append({
                "module": module,
                "status": "SKIPPED",
                "reason": "No execution evidence.",
                "checks": [],
            })
            continue

        statuses = {
            normalize_status(item.get("status"))
            for item in entries
        }

        if "ERROR" in statuses:
            status = "ERROR"

        elif "PARTIAL" in statuses:
            status = "PARTIAL"

        elif (
            "COMPLETED" in statuses
            and "SKIPPED" in statuses
        ):
            status = "PARTIAL"

        elif "COMPLETED" in statuses:
            status = "COMPLETED"

        else:
            status = "SKIPPED"

        reasons = []
        checks = []

        for item in entries:
            reason = safe(
                item.get("reason"),
                300,
            )

            if reason:
                reasons.append(reason)

            performed = item.get(
                "checks_performed",
                [],
            )

            if isinstance(performed, (list, tuple)):
                for check in performed:
                    check_text = safe(check, 150)

                    if check_text:
                        checks.append(check_text)

        output.append({
            "module": module,
            "status": status,
            "reason": "; ".join(
                dict.fromkeys(reasons)
            )[:1200],
            "checks": list(
                dict.fromkeys(checks)
            ),
        })

    return output


def build_evidence_report(
    target_url,
    findings,
    module_results,
    errors=None,
    inventory=None,
):
    """
    Build an evidence-based Markdown assessment report.

    Compatible with the existing scans.py API.

    This function does not verify vulnerabilities.
    It reports findings and execution status supplied
    by the scanner.
    """

    if not isinstance(findings, list):
        findings = []

    if not isinstance(errors, list):
        errors = []

    if not isinstance(inventory, dict):
        inventory = {}

    modules = normalize_modules(module_results)

    valid_findings = [
        item
        for item in findings
        if isinstance(item, dict)
    ]

    counts = Counter()

    for finding in valid_findings:
        status = safe(
            finding.get("status", "POTENTIAL"),
            30,
        ).upper()

        if status not in VALID_FINDING_STATUSES:
            status = "POTENTIAL"

        counts[status] += 1

    coverage = Counter(
        module["status"]
        for module in modules
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y-%m-%d %H:%M UTC")

    target_text = safe(target_url, 2000)

    try:
        host = (
            urlsplit(target_text).hostname
            or "Unknown"
        )
    except ValueError:
        host = "Unknown"

    lines = [
        "# ThreatGuard AI",
        "",
        "## Automated Web Security Assessment Report",
        "",
        f"**Target:** {md_inline(target_text)}",
        f"**Host:** {md_inline(host)}",
        f"**Assessment Date:** {timestamp}",
        "**Assessment Type:** Automated security assessment",
        "**Classification:** Technical assessment",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        (
            "This report summarizes security observations "
            "and available evidence collected by ThreatGuard AI."
        ),
        "",
        (
            "The assessment may include bounded HTTP discovery, "
            "passive checks, static inspection and explicitly "
            "configured active verification."
        ),
        "",
        "### Finding Summary",
        "",
        f"- Confirmed findings: {counts['CONFIRMED']}",
        f"- Potential findings: {counts['POTENTIAL']}",
        f"- Observed issues: {counts['OBSERVED']}",
        "",
        "### Module Coverage",
        "",
        f"- Total modules: {len(modules)}",
        f"- Completed: {coverage['COMPLETED']}",
        f"- Partially tested: {coverage['PARTIAL']}",
        f"- Skipped: {coverage['SKIPPED']}",
        f"- Errors: {coverage['ERROR']}",
        "",
        (
            "**Important:** No finding does not mean "
            "that a target is vulnerability-free."
        ),
        "",
        (
            "A module marked COMPLETED indicates that "
            "its recorded checks completed, not that "
            "the vulnerability class was exhaustively tested."
        ),
        "",
        "---",
        "",
        "## 2. Scope and Methodology",
        "",
        (
            "The following methods describe capabilities "
            "of the scanner, not necessarily tests executed "
            "during this particular assessment:"
        ),
        "",
        "- Bounded same-origin HTTP discovery",
        "- HTTP response header inspection",
        "- Static JavaScript source/sink inspection",
        "- CORS response policy inspection",
        "- Clickjacking header inspection",
        "- Controlled parameter variation when configured",
        "- Authenticated fixture comparison when configured",
        "",
        (
            "The Module Coverage section below records "
            "which checks were actually executed."
        ),
        "",
        (
            "Target ownership, bug bounty scope and "
            "testing authorization are not independently "
            "verified by this reporting function."
        ),
        "",
        "---",
        "",
        "## 3. Asset Discovery",
        "",
    ]

    for key, label in (
        ("pages", "Discovered pages"),
        ("forms", "Discovered forms"),
        ("parameters", "Parameters"),
        ("scripts", "JavaScript files"),
    ):
        items = inventory.get(key, [])

        count = (
            len(items)
            if isinstance(items, list)
            else 0
        )

        lines.append(f"- {label}: {count}")

    lines.extend([
        "",
        "---",
        "",
        "## 4. Vulnerability Module Coverage",
        "",
        "| Module | Status | Execution Evidence |",
        "|---|---|---|",
    ])

    for module in modules:
        checks = ", ".join(
            module["checks"]
        )

        if not checks:
            checks = (
                module["reason"]
                or "No execution evidence."
            )

        lines.append(
            f"| {md_inline(module['module'], 100)} "
            f"| {md_inline(module['status'], 30)} "
            f"| {md_inline(checks, 220)} |"
        )

    lines.extend([
        "",
        (
            "**Coverage note:** PARTIAL means limited "
            "testing. SKIPPED means the check did not run. "
            "ERROR means execution failed."
        ),
        "",
        "---",
        "",
        "## 5. Technical Findings",
        "",
    ])

    sorted_findings = sorted(
        valid_findings,
        key=lambda item: SEVERITY_ORDER.get(
            safe(
                item.get("severity", "INFO"),
                30,
            ).upper(),
            5,
        ),
    )

    if not sorted_findings:
        lines.extend([
            "No findings were returned by the scanner.",
            "",
            (
                "This result does not establish that "
                "the website is secure. Review module "
                "coverage and execution errors."
            ),
            "",
        ])

    for index, item in enumerate(
        sorted_findings,
        start=1,
    ):
        title = md_inline(
            item.get(
                "title",
                "Security observation",
            ),
            255,
        )

        severity = safe(
            item.get("severity", "INFO"),
            30,
        ).upper()

        if severity not in SEVERITY_ORDER:
            severity = "INFO"

        status = safe(
            item.get("status", "POTENTIAL"),
            30,
        ).upper()

        if status not in VALID_FINDING_STATUSES:
            status = "POTENTIAL"

        category = md_inline(
            item.get("category", "Unknown"),
            150,
        )

        owasp = md_inline(
            item.get(
                "owasp",
                item.get(
                    "owasp_category",
                    "Not mapped",
                ),
            ),
            100,
        )

        evidence = item.get("evidence")

        recommendation = md_inline(
            item.get("recommendation")
            or "Review the affected component.",
            3000,
        )

        lines.extend([
            f"### Finding {index}: {title}",
            "",
            f"**Severity:** {severity}",
            "",
            f"**Verification Status:** {status}",
            "",
            f"**Category:** {category}",
            "",
            f"**OWASP:** {owasp}",
            "",
            "**Technical Evidence:**",
            "",
            md_block(evidence, 5000),
            "",
            "**Recommended Remediation:**",
            "",
            recommendation,
            "",
            "**CVSS:** Not scored",
            "",
        ])

        if status != "CONFIRMED":
            lines.extend([
                "**Additional Verification Required:** Yes",
                "",
                (
                    "This observation does not independently "
                    "demonstrate successful exploitation."
                ),
                "",
            ])
        else:
            lines.extend([
                (
                    "**Evidence note:** Confirmed status "
                    "was supplied by the scanner. Review "
                    "the underlying verification evidence."
                ),
                "",
            ])

    lines.extend([
        "---",
        "",
        "## 6. Execution Errors",
        "",
    ])

    if errors:
        for error in errors[:30]:
            lines.append(
                "- " + md_inline(error, 300)
            )
    else:
        lines.append(
            "No execution errors were recorded."
        )

    lines.extend([
        "",
        "---",
        "",
        "## 7. Remediation Priorities",
        "",
        (
            "Prioritize findings according to verified "
            "impact, affected assets, exploitability "
            "and available evidence."
        ),
        "",
        (
            "Potential findings should be validated "
            "before being treated as confirmed "
            "vulnerabilities."
        ),
        "",
        (
            "After remediation, perform targeted "
            "retesting within the authorized scope."
        ),
        "",
        "---",
        "",
        "## 8. Assessment Limitations",
        "",
        (
            "- Automated testing cannot guarantee "
            "complete vulnerability coverage."
        ),
        (
            "- Missing headers are configuration "
            "observations, not automatic proof "
            "of exploitation."
        ),
        (
            "- Static JavaScript source/sink matches "
            "do not establish executable DOM XSS."
        ),
        (
            "- CORS observations do not independently "
            "prove sensitive data exposure."
        ),
        (
            "- Authentication and authorization flaws "
            "may require controlled test accounts."
        ),
        (
            "- Active checks may be unavailable, "
            "unconfigured, skipped or incomplete."
        ),
        (
            "- Scanner coverage is limited to "
            "the recorded requests and resources."
        ),
        (
            "- CVSS requires sufficient impact "
            "and exploitability evidence."
        ),
        (
            "- AI-generated explanations are not "
            "independent proof of vulnerabilities."
        ),
        "",
        "---",
        "",
        "## 9. Conclusion",
        "",
        (
            "ThreatGuard AI has produced an automated "
            "assessment of the target using the "
            "recorded scanner execution results."
        ),
        "",
        (
            "Review technical findings, execution "
            "coverage and limitations before drawing "
            "security conclusions or preparing "
            "a vulnerability disclosure."
        ),
        "",
        (
            "Where permitted, follow up with controlled "
            "manual verification and targeted retesting."
        ),
    ])

    return "\n".join(lines)
