"""Shared detection helpers for scan modules."""

from __future__ import annotations

import re
from urllib.parse import quote

from app.modules.checks_catalog import XSS_CANARY_PROBES

# Back-compat aliases
XSS_PAYLOADS = XSS_CANARY_PROBES

_SQL_ERROR_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"SQLITE_(ERROR|CONSTRAINT)", re.I), "SQLite error token"),
    (re.compile(r"SQLITE_ERROR", re.I), "SQLITE_ERROR"),
    (re.compile(r"SQL syntax", re.I), "SQL syntax message"),
    (re.compile(r"syntax error", re.I), "syntax error"),
    (re.compile(r"unrecognized token", re.I), "unrecognized token"),
    (re.compile(r'near "', re.I), 'near "…" syntax hint'),
    (re.compile(r"ORA-\d{5}", re.I), "Oracle error code"),
    (re.compile(r"PostgreSQL.*ERROR", re.I), "PostgreSQL error"),
    (re.compile(r"SQL error", re.I), "SQL error"),
)


def body_text(body: bytes, limit: int = 4000) -> str:
    return body.decode("utf-8", errors="replace")[:limit]


def body_snippet(body: bytes, needle: str | None = None, limit: int = 280) -> str:
    text = body_text(body, limit=8000)
    if needle and needle in text:
        index = text.index(needle)
        start = max(0, index - 80)
        return text[start : start + limit].replace("\n", " ")
    return text[:limit].replace("\n", " ")


def reflection_kind(payload: str, text: str) -> str | None:
    if payload in text:
        if payload.startswith("<") or payload.startswith('">'):
            return "high"
        if "javascript:" in payload.lower():
            return "medium"
        return "medium"
    encoded = quote(payload, safe="")
    if encoded != payload and encoded in text:
        return "low"
    return None


def sql_error_match(text: str) -> tuple[str, str] | None:
    for pattern, label in _SQL_ERROR_PATTERNS:
        if pattern.search(text):
            return label, pattern.pattern
    return None


def looks_like_auth_success(status: int | None, text: str) -> bool:
    if status != 200:
        return False
    lowered = text.lower()
    return "authentication" in lowered and "token" in lowered


def build_json_body(fields: list[str], probe_value: str) -> dict[str, str]:
    if not fields:
        return {"input": probe_value}
    body: dict[str, str] = {}
    for index, name in enumerate(fields):
        if index == 0:
            body[name] = probe_value
        elif name.lower() in ("password", "pass"):
            body[name] = "invalid-scan-password"
        elif name.lower() in ("email", "mail"):
            body[name] = "scan-probe@localhost"
        else:
            body[name] = "scan"
    return body
