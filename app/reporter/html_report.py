"""Write combined JSON and HTML scan reports."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

_SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER.get(f.get("severity", "info"), 9), f.get("title", "")),
    )


def render_html(report: dict[str, Any]) -> str:
    findings = _sort_findings(report.get("findings", []))
    rows: list[str] = []
    for finding in findings:
        evidence = finding.get("evidence") or {}
        evidence_html = (
            f"<pre>{html.escape(json.dumps(evidence, indent=2, ensure_ascii=False))}</pre>"
            if evidence
            else "—"
        )
        rows.append(
            "<tr>"
            f"<td><span class='sev sev-{html.escape(finding.get('severity', ''))}'>"
            f"{html.escape(finding.get('severity', ''))}</span></td>"
            f"<td><code>{html.escape(finding.get('check_id', '') or '—')}</code></td>"
            f"<td>{html.escape(finding.get('cwe', '') or '—')}</td>"
            f"<td>{html.escape(finding.get('module', ''))}</td>"
            f"<td>{html.escape(finding.get('title', ''))}</td>"
            f"<td>{html.escape(finding.get('detail', ''))}</td>"
            f"<td>{html.escape(finding.get('recommendation', ''))}</td>"
            f"<td>{evidence_html}</td>"
            f"<td><code>{html.escape(finding.get('url', ''))}</code></td>"
            "</tr>"
        )

    body_rows = "\n".join(rows) if rows else (
        "<tr><td colspan='9'>No findings.</td></tr>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>OWASP Lab Scanner Report</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 2rem; background: #f6f8fa; color: #222; }}
    h1 {{ margin-bottom: 0.25rem; }}
    .meta {{ color: #555; margin-bottom: 1.5rem; }}
    table {{ width: 100%; border-collapse: collapse; background: #fff; }}
    th, td {{ border: 1px solid #ddd; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }}
    th {{ background: #eee; }}
    .sev {{ font-weight: 600; text-transform: uppercase; font-size: 0.85rem; }}
    .sev-high {{ color: #b42318; }}
    .sev-medium {{ color: #b54708; }}
    .sev-low {{ color: #175cd3; }}
    .sev-info {{ color: #667085; }}
    pre {{ font-size: 0.75rem; max-width: 22rem; overflow: auto; white-space: pre-wrap; margin: 0; }}
    code {{ font-size: 0.85rem; word-break: break-all; }}
  </style>
</head>
<body>
  <h1>OWASP Lab Scanner Report</h1>
  <p class="meta">
    Target: <code>{html.escape(report.get('target', ''))}</code><br>
    Scanned at: {html.escape(report.get('scanned_at', ''))}<br>
    Scanner version: {html.escape(str(report.get('scanner_version', '')))}<br>
    Modules: {html.escape(', '.join(report.get('modules_run', [])))}<br>
    Findings: {report.get('findings_count', 0)}
  </p>
  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Check ID</th><th>CWE</th><th>Module</th><th>Title</th>
        <th>Detail</th><th>Recommendation</th><th>Evidence</th><th>URL</th>
      </tr>
    </thead>
    <tbody>
      {body_rows}
    </tbody>
  </table>
</body>
</html>
"""


def write_reports(report: dict[str, Any], report_dir: Path) -> tuple[Path, Path]:
    report_dir.mkdir(parents=True, exist_ok=True)
    json_path = report_dir / "scan.json"
    html_path = report_dir / "scan.html"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return json_path, html_path
