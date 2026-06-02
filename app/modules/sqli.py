"""SQL injection probes on POST forms (error-based + auth bypass signals)."""

from __future__ import annotations

from typing import Any

from app.engine.http_client import HttpClient
from app.modules.checks_catalog import SQLI_PROBES
from app.modules.detection import (
    body_snippet,
    body_text,
    build_json_body,
    looks_like_auth_success,
    sql_error_match,
)
from app.modules.findings import Finding, ScanReport
from app.scan_context import PostFormTarget, ScanContext


def _baseline_body(form: PostFormTarget) -> dict[str, str]:
    return build_json_body(form.fields, "scanner-baseline-invalid")


def _dedupe_findings(findings: list[Finding]) -> list[Finding]:
    seen: set[str] = set()
    out: list[Finding] = []
    for finding in findings:
        check_id = finding.check_id or ""
        if check_id.endswith("-AUTH-BYPASS"):
            key = f"AUTH-BYPASS:{finding.url}"
        else:
            key = check_id or f"{finding.title}:{finding.url}"
        if key not in seen:
            seen.add(key)
            out.append(finding)
    return out


def _probe_form(
    client: HttpClient,
    base: str,
    form: PostFormTarget,
    report: ScanReport,
) -> list[Finding]:
    url = form.full_url(base)
    findings: list[Finding] = []
    baseline = client.fetch(url, method="POST", json=_baseline_body(form))
    baseline_text = body_text(baseline.body)
    baseline_auth = looks_like_auth_success(baseline.status_code, baseline_text)

    if baseline.error:
        findings.append(
            Finding(
                module="sqli",
                severity="high",
                title="Form endpoint unreachable",
                detail=f"Baseline POST failed: {baseline.error}",
                recommendation="Ensure lab is running.",
                url=url,
                check_id="SQLI-UNREACHABLE",
                evidence={"error": baseline.error},
            )
        )
        return findings

    for probe_id, probe_value, label, check_id in SQLI_PROBES:
        body = build_json_body(form.fields, probe_value)
        result = client.fetch(url, method="POST", json=body)
        text = body_text(result.body)
        report.meta["probes"].append(
            {
                "id": probe_id,
                "check_id": check_id,
                "form_action": form.action,
                "fields": form.fields,
                "label": label,
                "payload_field": form.fields[0] if form.fields else "input",
                "payload": probe_value,
                "status_baseline": baseline.status_code,
                "status_probe": result.status_code,
                "body_snippet": body_snippet(result.body),
            }
        )

        if result.error:
            continue

        sql_hit = sql_error_match(text)
        if sql_hit:
            label_match, pattern = sql_hit
            findings.append(
                Finding(
                    module="sqli",
                    severity="high",
                    title="SQL error disclosed in form response",
                    detail=(
                        f"Probe {probe_id!r} on {form.action} ({label}): detected "
                        f"{label_match!r}. Baseline status {baseline.status_code}, "
                        f"probe status {result.status_code}. "
                        f"Snippet: {body_snippet(result.body)!r}"
                    ),
                    recommendation="Parameterized queries; never expose DB errors to clients.",
                    url=url,
                    check_id=check_id,
                    cwe="CWE-89",
                    evidence={
                        "probe_id": probe_id,
                        "form_action": form.action,
                        "request_body": body,
                        "sql_signal": label_match,
                        "pattern": pattern,
                        "status_baseline": baseline.status_code,
                        "status_probe": result.status_code,
                        "body_snippet": body_snippet(result.body),
                    },
                )
            )

        if baseline.status_code != 500 and result.status_code == 500:
            findings.append(
                Finding(
                    module="sqli",
                    severity="medium",
                    title="Server error on malformed input",
                    detail=(
                        f"Probe {probe_id!r} caused HTTP 500 on {form.action}; "
                        f"baseline was {baseline.status_code}. "
                        f"Snippet: {body_snippet(result.body)!r}"
                    ),
                    recommendation="Validate input; use parameterized queries.",
                    url=url,
                    check_id=f"{check_id}-500",
                    cwe="CWE-89",
                    evidence={
                        "probe_id": probe_id,
                        "status_baseline": baseline.status_code,
                        "status_probe": 500,
                        "body_snippet": body_snippet(result.body),
                    },
                )
            )

        if not baseline_auth and looks_like_auth_success(result.status_code, text):
            findings.append(
                Finding(
                    module="sqli",
                    severity="high",
                    title="Possible SQLi authentication bypass",
                    detail=(
                        f"Probe {probe_id!r} on {form.action}: HTTP 200 with auth token; "
                        f"baseline login returned {baseline.status_code} without token. "
                        f"Field {form.fields[0]!r}={probe_value!r}."
                    ),
                    recommendation="Parameterized queries; constant-time credential check.",
                    url=url,
                    check_id=f"{check_id}-AUTH-BYPASS",
                    cwe="CWE-89",
                    evidence={
                        "probe_id": probe_id,
                        "status_baseline": baseline.status_code,
                        "status_probe": result.status_code,
                        "body_snippet": body_snippet(result.body, "token"),
                    },
                )
            )

    return findings


def scan_sqli(
    client: HttpClient,
    target: str,
    context: ScanContext | None = None,
) -> ScanReport:
    ctx = context or ScanContext.from_defaults(target)
    report = ScanReport(
        target=target,
        module="sqli",
        meta={
            "context_source": ctx.source,
            "probes": [],
            "forms_tested": [],
            "method": "POST JSON forms — error, 500, auth differential",
        },
    )
    all_findings: list[Finding] = []

    for form in ctx.post_forms:
        report.meta["forms_tested"].append(
            {"action": form.action, "fields": form.fields, "page": form.page}
        )
        all_findings.extend(_probe_form(client, ctx.target, form, report))

    report.findings = _dedupe_findings(all_findings)
    report.meta["signals_detected"] = bool(report.findings)
    report.meta["probe_count"] = len(report.meta["probes"])
    return report
