"""Check definitions: IDs, CWE mapping, and probe catalogs."""

from __future__ import annotations

# (payload, default_severity, title, check_id_suffix)
XSS_CANARY_PROBES: tuple[tuple[str, str, str, str], ...] = (
    ("owaspLabXss7", "medium", "Reflected string marker", "REFLECT-STRING"),
    ("<owaspLabXss7>", "high", "Reflected HTML marker", "REFLECT-HTML"),
    ('"><owaspLabXss7>', "high", "Reflected quote-break marker", "REFLECT-QUOTE"),
    ("javascript:owaspLabXss7", "medium", "Reflected protocol marker", "REFLECT-JS-PROTO"),
)

XSS_PREFIXES: tuple[str, ...] = ("", "a", "test")

SQLI_PROBES: tuple[tuple[str, str, str, str], ...] = (
    ("single_quote", "'", "Single quote in first field", "SQLI-QUOTE"),
    ("or_boolean_comment", "' OR 1=1--", "Boolean OR tautology", "SQLI-OR1"),
    ("double_quote", '"', "Double quote in first field", "SQLI-DQUOTE"),
    ("comment_hash", "' OR '1'='1'--", "OR with string quotes", "SQLI-OR-STR"),
    ("always_false", "' AND '1'='2", "Always-false AND", "SQLI-AND-FALSE"),
)

# (header lower name, severity, title, recommendation, check_id, cwe)
HEADER_MISSING_CHECKS: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        "content-security-policy",
        "medium",
        "Missing Content-Security-Policy",
        "Define CSP: default-src 'self'; script-src ...; report-uri for violations.",
        "HDR-CSP-MISSING",
        "CWE-1021",
    ),
    (
        "x-content-type-options",
        "low",
        "Missing X-Content-Type-Options",
        "Set: X-Content-Type-Options: nosniff",
        "HDR-XCTO-MISSING",
        "CWE-693",
    ),
    (
        "x-frame-options",
        "low",
        "Missing X-Frame-Options",
        "Set X-Frame-Options: DENY or SAMEORIGIN, or CSP frame-ancestors.",
        "HDR-XFO-MISSING",
        "CWE-1021",
    ),
    (
        "referrer-policy",
        "low",
        "Missing Referrer-Policy",
        "Set Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
        "HDR-REFERRER-MISSING",
        "CWE-200",
    ),
    (
        "permissions-policy",
        "info",
        "Missing Permissions-Policy",
        "Set Permissions-Policy to disable unused browser features.",
        "HDR-PERMS-MISSING",
        "CWE-1021",
    ),
    (
        "cross-origin-opener-policy",
        "info",
        "Missing Cross-Origin-Opener-Policy",
        "Consider: Cross-Origin-Opener-Policy: same-origin",
        "HDR-COOP-MISSING",
        "CWE-346",
    ),
    (
        "cross-origin-resource-policy",
        "info",
        "Missing Cross-Origin-Resource-Policy",
        "Consider: Cross-Origin-Resource-Policy: same-origin",
        "HDR-CORP-MISSING",
        "CWE-346",
    ),
)

HEADER_VALUE_CHECKS: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        "content-security-policy",
        "unsafe-inline",
        "medium",
        "CSP allows unsafe-inline",
        "CSP contains unsafe-inline — weak against XSS.",
        "HDR-CSP-UNSAFE-INLINE",
        "CWE-79",
    ),
    (
        "content-security-policy",
        "unsafe-eval",
        "medium",
        "CSP allows unsafe-eval",
        "CSP contains unsafe-eval — script injection risk.",
        "HDR-CSP-UNSAFE-EVAL",
        "CWE-79",
    ),
)
