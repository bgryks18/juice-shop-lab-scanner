#!/usr/bin/env python3
"""OWASP Lab Scanner CLI."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import typer

from app import __version__
from app.config import load_settings, validate_lab_target
from app.crawler.spider import Spider
from app.engine.http_client import HttpClient
from app.scan_context import ScanContext
from app.modules.headers import scan_headers
from app.modules.sqli import scan_sqli
from app.modules.xss import scan_xss
from app.reporter.html_report import write_reports
from app.scan_pipeline import run_all_scans

app = typer.Typer(no_args_is_help=True, add_completion=False)
scan_app = typer.Typer(help="Run security scan modules.")
app.add_typer(scan_app, name="scan")


def _resolve_target(target: str | None) -> str:
    settings = load_settings()
    try:
        return validate_lab_target(target or settings.target_url)
    except ValueError as exc:
        typer.secho(f"Error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc


def _build_scan_context(
    client: HttpClient,
    lab_url: str,
    settings,
    *,
    use_crawl: bool,
) -> ScanContext:
    if not use_crawl:
        return ScanContext.from_defaults(lab_url)
    crawl = Spider(
        client=client,
        delay_ms=settings.request_delay_ms,
        max_pages=settings.crawl_max_pages,
    ).crawl(lab_url)
    return ScanContext.from_crawl(lab_url, crawl.to_dict())


def _severity_color(severity: str) -> str:
    return {
        "high": typer.colors.RED,
        "medium": typer.colors.YELLOW,
        "low": typer.colors.BLUE,
        "info": typer.colors.BRIGHT_BLACK,
    }.get(severity, typer.colors.WHITE)


def _print_evidence(evidence: dict) -> None:
    if not evidence:
        return
    for key, value in evidence.items():
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, ensure_ascii=False)[:200]
        else:
            rendered = str(value)[:200]
        typer.echo(f"      evidence.{key}: {rendered}")


def _print_findings(findings: list[dict]) -> None:
    if not findings:
        typer.secho("No findings.", fg=typer.colors.GREEN)
        return
    typer.echo("")
    typer.echo("Findings:")
    for index, finding in enumerate(findings, start=1):
        severity = finding.get("severity", "")
        check_id = finding.get("check_id", "")
        cwe = finding.get("cwe", "")
        id_part = f" [{check_id}]" if check_id else ""
        cwe_part = f" ({cwe})" if cwe else ""
        typer.secho(
            f"  [{index}] [{severity}]{id_part}{cwe_part} "
            f"{finding.get('module', '')} — {finding.get('title', '')}",
            fg=_severity_color(severity),
        )
        typer.echo(f"      {finding.get('detail', '')}")
        if finding.get("recommendation"):
            typer.echo(f"      Fix: {finding.get('recommendation', '')}")
        typer.echo(f"      URL: {finding.get('url', '')}")
        _print_evidence(finding.get("evidence") or {})
    typer.echo("")


def _emit_json_report(payload: dict, output: Path | None) -> None:
    _print_findings(payload.get("findings", []))
    text = json.dumps(payload, indent=2)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
        typer.echo(f"Wrote {output}")
        return
    typer.echo(text)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show version and exit",
    ),
) -> None:
    if version:
        typer.echo(__version__)
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit()


@app.command()
def ping(
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Lab URL (localhost or 127.0.0.1 only)",
    ),
) -> None:
    """Check that the lab target responds over HTTP."""
    settings = load_settings()
    lab_url = _resolve_target(target)
    result = HttpClient(timeout=settings.request_timeout_seconds).ping(lab_url)

    if result.error:
        typer.secho(f"FAIL  {lab_url}", fg=typer.colors.RED)
        typer.echo(f"  error:   {result.error}")
        raise typer.Exit(code=1)

    ok = result.status_code is not None and 200 <= result.status_code < 400
    label = "OK" if ok else "WARN"
    color = typer.colors.GREEN if ok else typer.colors.YELLOW
    typer.secho(f"{label}  {result.url}", fg=color)
    typer.echo(f"  status:  {result.status_code}")
    typer.echo(f"  latency: {result.latency_ms} ms")
    typer.echo(f"  size:    {result.body_bytes} bytes")

    if not ok:
        raise typer.Exit(code=1)


@app.command()
def crawl(
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Lab URL (localhost or 127.0.0.1 only)",
    ),
    max_pages: int | None = typer.Option(
        None,
        "--max-pages",
        "-m",
        help="Maximum HTTP requests per crawl",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write JSON report to file (default: stdout)",
    ),
) -> None:
    """Discover pages, API paths, and forms on the lab target."""
    settings = load_settings()
    lab_url = _resolve_target(target)
    limit = max_pages if max_pages is not None else settings.crawl_max_pages
    client = HttpClient(timeout=settings.request_timeout_seconds)
    report = Spider(
        client=client,
        delay_ms=settings.request_delay_ms,
        max_pages=limit,
    ).crawl(lab_url)

    payload = json.dumps(report.to_dict(), indent=2)
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(payload, encoding="utf-8")
        typer.echo(f"Wrote {output}")
    else:
        typer.echo(payload)

    if report.errors and not report.pages:
        raise typer.Exit(code=1)


@app.command("audit-deps")
def audit_deps() -> None:
    """Scan requirements.txt for known dependency vulnerabilities (like npm audit)."""
    req_file = Path(__file__).resolve().parent / "requirements.txt"
    try:
        import pip_audit  # noqa: F401
    except ImportError:
        typer.secho(
            "pip-audit is not installed. Run:\n"
            "  pip install -r requirements-dev.txt",
            fg=typer.colors.RED,
            err=True,
        )
        raise typer.Exit(code=1)

    typer.echo(f"Auditing {req_file.name} ...")
    result = subprocess.run(
        [sys.executable, "-m", "pip_audit", "-r", str(req_file)],
        check=False,
    )
    raise typer.Exit(code=result.returncode)


@scan_app.command("headers")
def scan_headers_cmd(
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Lab URL (localhost or 127.0.0.1 only)",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write JSON report to file (default: stdout)",
    ),
    use_crawl: bool = typer.Option(
        False,
        "--use-crawl",
        help="Discover URLs/forms via crawl before scanning",
    ),
) -> None:
    """Check security-related HTTP response headers."""
    settings = load_settings()
    lab_url = _resolve_target(target)
    client = HttpClient(timeout=settings.request_timeout_seconds)
    context = _build_scan_context(client, lab_url, settings, use_crawl=use_crawl)
    report = scan_headers(client, lab_url, context)
    _emit_json_report(report.to_dict(), output)

    has_medium_plus = any(
        f.severity in ("medium", "high") for f in report.findings
    )
    if report.findings and has_medium_plus:
        raise typer.Exit(code=1)


@scan_app.command("xss")
def scan_xss_cmd(
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Lab URL (localhost or 127.0.0.1 only)",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write JSON report to file (default: stdout)",
    ),
    use_crawl: bool = typer.Option(
        False,
        "--use-crawl",
        help="Discover URLs/forms via crawl before scanning",
    ),
    no_dom: bool = typer.Option(
        False,
        "--no-dom",
        help="Skip headless-browser DOM XSS checks",
    ),
) -> None:
    """Probe reflected + DOM XSS (Playwright on SPA routes when installed)."""
    settings = load_settings()
    lab_url = _resolve_target(target)
    client = HttpClient(timeout=settings.request_timeout_seconds)
    context = _build_scan_context(client, lab_url, settings, use_crawl=use_crawl)
    report = scan_xss(client, lab_url, context, check_dom=not no_dom)
    _emit_json_report(report.to_dict(), output)

    has_medium_plus = any(
        f.severity in ("medium", "high") for f in report.findings
    )
    if report.findings and has_medium_plus:
        raise typer.Exit(code=1)


@scan_app.command("sqli")
def scan_sqli_cmd(
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Lab URL (localhost or 127.0.0.1 only)",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write JSON report to file (default: stdout)",
    ),
    use_crawl: bool = typer.Option(
        False,
        "--use-crawl",
        help="Discover URLs/forms via crawl before scanning",
    ),
) -> None:
    """Probe POST forms for SQL error disclosure and auth-bypass signals."""
    settings = load_settings()
    lab_url = _resolve_target(target)
    client = HttpClient(timeout=settings.request_timeout_seconds)
    context = _build_scan_context(client, lab_url, settings, use_crawl=use_crawl)
    report = scan_sqli(client, lab_url, context)
    _emit_json_report(report.to_dict(), output)

    has_medium_plus = any(
        f.severity in ("medium", "high") for f in report.findings
    )
    if report.findings and has_medium_plus:
        raise typer.Exit(code=1)


@scan_app.command("all")
def scan_all_cmd(
    target: str | None = typer.Option(
        None,
        "--target",
        "-t",
        help="Lab URL (localhost or 127.0.0.1 only)",
    ),
    report_dir: Path = typer.Option(
        Path("reports"),
        "--report",
        "-r",
        help="Directory for scan.json and scan.html",
    ),
    no_crawl: bool = typer.Option(
        False,
        "--no-crawl",
        help="Skip crawl; use built-in lab path seeds only",
    ),
    max_pages: int | None = typer.Option(
        None,
        "--max-pages",
        "-m",
        help="Max HTTP requests during crawl phase",
    ),
    no_dom: bool = typer.Option(
        False,
        "--no-dom",
        help="Skip headless-browser DOM XSS checks",
    ),
) -> None:
    """Crawl target, run headers/XSS/SQLi scans; write combined JSON + HTML report."""
    settings = load_settings()
    lab_url = _resolve_target(target)
    client = HttpClient(timeout=settings.request_timeout_seconds)
    limit = max_pages if max_pages is not None else settings.crawl_max_pages

    typer.echo(f"Scanning {lab_url} ...")
    if not no_crawl:
        typer.echo("Phase 1: crawl (discover URLs and forms)")
    combined = run_all_scans(
        client,
        lab_url,
        delay_ms=settings.request_delay_ms,
        max_pages=limit,
        with_crawl=not no_crawl,
        check_dom=not no_dom,
    )
    json_path, html_path = write_reports(combined, report_dir)
    typer.secho(
        f"Total findings: {combined['findings_count']}",
        fg=typer.colors.CYAN,
    )
    _print_findings(combined["findings"])
    typer.echo(f"Wrote {json_path}")
    typer.echo(f"Wrote {html_path}")

    has_medium_plus = any(
        f.get("severity") in ("medium", "high") for f in combined["findings"]
    )
    if combined["findings"] and has_medium_plus:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
