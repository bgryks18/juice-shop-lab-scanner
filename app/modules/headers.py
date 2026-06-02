"""Security response header and cookie checks."""

from __future__ import annotations

from urllib.parse import urlparse

from app.engine.http_client import HttpClient
from app.modules.checks_catalog import HEADER_MISSING_CHECKS, HEADER_VALUE_CHECKS
from app.modules.findings import Finding, ScanReport
from app.scan_context import ScanContext

_MAX_URLS = 20


def _has_csp_frame_ancestors(headers: dict[str, str]) -> bool:
    csp = headers.get("content-security-policy", "")
    return "frame-ancestors" in csp.lower()


def _check_missing_headers(url: str, headers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for name, severity, title, recommendation, check_id, cwe in HEADER_MISSING_CHECKS:
        if name in headers:
            continue
        if name == "x-frame-options" and _has_csp_frame_ancestors(headers):
            continue
        findings.append(
            Finding(
                module="headers",
                severity=severity,
                title=title,
                detail=(
                    f"HTTP response from {url} does not include header {name!r}. "
                    f"Checked response headers: {sorted(headers.keys())}."
                ),
                recommendation=recommendation,
                url=url,
                check_id=check_id,
                cwe=cwe,
                evidence={
                    "check": "missing_header",
                    "header": name,
                    "present_headers": sorted(headers.keys()),
                },
            )
        )
    return findings


def _check_weak_header_values(url: str, headers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for header_name, needle, severity, title, detail, check_id, cwe in HEADER_VALUE_CHECKS:
        value = headers.get(header_name, "")
        if needle.lower() in value.lower():
            findings.append(
                Finding(
                    module="headers",
                    severity=severity,
                    title=title,
                    detail=f"{detail} Header value at {url}: {value[:200]!r}.",
                    recommendation="Tighten CSP: remove unsafe-* directives where possible.",
                    url=url,
                    check_id=check_id,
                    cwe=cwe,
                    evidence={
                        "check": "weak_header_value",
                        "header": header_name,
                        "value_snippet": value[:300],
                        "matched": needle,
                    },
                )
            )
    return findings


def _check_cookies(url: str, headers: dict[str, str]) -> list[Finding]:
    raw = headers.get("set-cookie", "")
    if not raw:
        return []
    findings: list[Finding] = []
    lowered = raw.lower()
    checks = [
        ("httponly", "low", "Cookie without HttpOnly", "HDR-COOKIE-NO-HTTPONLY", "CWE-1004"),
        ("secure", "low", "Cookie without Secure flag", "HDR-COOKIE-NO-SECURE", "CWE-614"),
        ("samesite", "info", "Cookie without SameSite", "HDR-COOKIE-NO-SAMESITE", "CWE-1275"),
    ]
    for flag, severity, title, check_id, cwe in checks:
        if flag not in lowered:
            findings.append(
                Finding(
                    module="headers",
                    severity=severity,
                    title=title,
                    detail=(
                        f"Set-Cookie on {url} does not include {flag!r}. "
                        f"Cookie header (truncated): {raw[:180]!r}."
                    ),
                    recommendation=f"Add {flag} attribute to session cookies.",
                    url=url,
                    check_id=check_id,
                    cwe=cwe,
                    evidence={"check": "cookie_flag", "flag": flag, "set_cookie": raw[:400]},
                )
            )
    return findings


def _check_info_leaks(url: str, headers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    server = headers.get("server", "")
    powered = headers.get("x-powered-by", "")
    if server:
        findings.append(
            Finding(
                module="headers",
                severity="info",
                title="Server header exposes software",
                detail=f"Server: {server!r} on {url}.",
                recommendation="Remove or genericize Server header in production.",
                url=url,
                check_id="HDR-SERVER-LEAK",
                cwe="CWE-200",
                evidence={"server": server},
            )
        )
    if powered:
        findings.append(
            Finding(
                module="headers",
                severity="info",
                title="X-Powered-By exposes stack",
                detail=f"X-Powered-By: {powered!r} on {url}.",
                recommendation="Disable X-Powered-By.",
                url=url,
                check_id="HDR-X-POWERED-BY",
                cwe="CWE-200",
                evidence={"x_powered_by": powered},
            )
        )
    return findings


def analyze_response_headers(url: str, headers: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    parsed = urlparse(url)
    findings.extend(_check_missing_headers(url, headers))
    findings.extend(_check_weak_header_values(url, headers))
    findings.extend(_check_cookies(url, headers))
    findings.extend(_check_info_leaks(url, headers))

    if parsed.scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            Finding(
                module="headers",
                severity="medium",
                title="Missing Strict-Transport-Security",
                detail=f"HTTPS response from {url} has no HSTS header.",
                recommendation="Set Strict-Transport-Security: max-age=31536000; includeSubDomains",
                url=url,
                check_id="HDR-HSTS-MISSING",
                cwe="CWE-319",
                evidence={"scheme": "https"},
            )
        )
    return findings


def _aggregate_findings(findings: list[Finding]) -> list[Finding]:
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.check_id or finding.title, []).append(finding)

    out: list[Finding] = []
    for _key, group in grouped.items():
        sample = group[0]
        urls = list(dict.fromkeys(f.url for f in group))
        if len(urls) == 1:
            out.append(sample)
            continue
        evidence = dict(sample.evidence)
        evidence["affected_url_count"] = len(urls)
        evidence["sample_urls"] = urls[:5]
        out.append(
            Finding(
                module=sample.module,
                severity=sample.severity,
                title=sample.title,
                detail=(
                    f"{sample.detail} Same issue on {len(urls)} URLs "
                    f"(first: {urls[0]})."
                ),
                recommendation=sample.recommendation,
                url=urls[0],
                check_id=sample.check_id,
                cwe=sample.cwe,
                evidence=evidence,
            )
        )
    return out


def scan_headers(
    client: HttpClient,
    target: str,
    context: ScanContext | None = None,
) -> ScanReport:
    ctx = context or ScanContext.from_defaults(target)
    report = ScanReport(
        target=target,
        module="headers",
        meta={"context_source": ctx.source, "urls_checked": [], "checks_run": []},
    )
    all_findings: list[Finding] = []

    for url in ctx.header_urls[:_MAX_URLS]:
        result = client.fetch(url)
        entry = {
            "url": result.url,
            "status": result.status_code,
            "error": result.error,
            "header_count": len(result.headers),
        }
        report.meta["urls_checked"].append(entry)
        if result.error or result.status_code is None or result.status_code >= 400:
            continue
        page_findings = analyze_response_headers(result.url, result.headers)
        all_findings.extend(page_findings)
        report.meta["checks_run"].append(
            {"url": result.url, "findings_on_page": len(page_findings)}
        )

    report.findings = _aggregate_findings(all_findings)
    report.meta["urls_checked_count"] = len(report.meta["urls_checked"])
    report.meta["finding_count_raw"] = len(all_findings)
    return report
