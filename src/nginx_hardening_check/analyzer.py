"""Heuristic hardening checks for nginx configuration."""

from __future__ import annotations

import re
from typing import Any

from nginx_hardening_check.parser import Directive

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
INSECURE_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}
WEAK_CIPHER_TOKENS = ("3des", "anon", "des-cbc", "des-ede", "export", "md5", "null", "rc4")
ZERO_SIZES = {"0"}
SIZE_RE = re.compile(r"^(\d+)([kKmMgG]?)$")
SIZE_UNITS = {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}
ONE_GIB = 1024**3
HSTS_HEADER = "strict-transport-security"
CSP_HEADERS = {"content-security-policy", "content-security-policy-report-only"}


def body_limit_bytes(value: str) -> int | None:
    """Convert an nginx size value such as 100m or 2g to bytes."""

    match = SIZE_RE.match(value.strip())
    if match is None:
        return None
    return int(match.group(1)) * SIZE_UNITS[match.group(2).lower()]


def weak_cipher_spec(spec: str) -> bool:
    """Return True when an OpenSSL cipher string enables a weak token."""

    compact = spec.replace(" ", "")
    for token in compact.split(":"):
        if not token or token[0] in {"!", "-"}:
            continue
        lowered = token.lower()
        if any(weak in lowered for weak in WEAK_CIPHER_TOKENS):
            return True
    return False


def analyze(directives: list[Directive], min_severity: str = "low") -> dict[str, Any]:
    """Analyze nginx directives and return a JSON-ready report."""

    counts: dict[str, int] = {}
    examples: dict[str, list[str]] = {}
    first_seen: dict[str, Directive] = {}

    def hit(rule: str, directive: Directive) -> None:
        first_seen.setdefault(rule, directive)
        counts[rule] = counts.get(rule, 0) + 1
        bucket = examples.setdefault(rule, [])
        if len(bucket) < 3:
            args = " ".join(directive.args)
            rendered = f"{directive.name} {args}".strip()
            bucket.append(f"line {directive.line}: {rendered}")

    for directive in directives:
        name = directive.name
        args = [arg.lower() for arg in directive.args]
        first = args[0] if args else ""
        if name == "ssl_protocols" and any(arg in INSECURE_PROTOCOLS for arg in args):
            hit("insecure_tls_protocol", directive)
        if name == "ssl_ciphers" and weak_cipher_spec(" ".join(directive.args)):
            hit("weak_cipher", directive)
        if name == "server_tokens" and first in {"on", "build"}:
            hit("server_tokens_exposed", directive)
        if name == "proxy_ssl_protocols" and any(arg in INSECURE_PROTOCOLS for arg in args):
            hit("insecure_proxy_tls", directive)
        if name == "ssl_session_tickets" and first == "on":
            hit("ssl_session_tickets_enabled", directive)
        if name == "ssl_stapling" and first == "off":
            hit("ssl_stapling_off", directive)
        if name == "autoindex" and first == "on":
            hit("autoindex_enabled", directive)
        if name == "proxy_ssl_verify" and first == "off":
            hit("proxy_ssl_verify_off", directive)
        if name == "client_max_body_size" and first in ZERO_SIZES:
            hit("unlimited_body_size", directive)
        if name == "stub_status":
            hit("stub_status_enabled", directive)
        if name == "ssl_prefer_server_ciphers" and first == "off":
            hit("prefer_server_ciphers_off", directive)
        if name == "ssi" and first == "on":
            hit("ssi_enabled", directive)
        if name == "merge_slashes" and first == "off":
            hit("merge_slashes_off", directive)
        if name == "access_log" and first == "off":
            hit("access_log_disabled", directive)
        if name == "add_header" and len(directive.args) >= 2:
            header = directive.args[0].lower()
            value = " ".join(directive.args[1:]).lower()
            if header in CSP_HEADERS and any(
                token in value for token in ("unsafe-inline", "unsafe-eval", "*")
            ):
                hit("unsafe_csp", directive)
        if name == "ssl_ecdh_curve" and any(
            marker in arg for arg in args for marker in ("sect", "prime192", "secp160")
        ):
            hit("weak_ecdh_curve", directive)
        if name == "client_max_body_size" and first not in ZERO_SIZES:
            size = body_limit_bytes(first)
            if size is not None and size >= ONE_GIB:
                hit("huge_body_limit", directive)
        if name == "ssl" and first == "on":
            hit("deprecated_ssl_on", directive)
        if name == "error_log" and first == "off":
            hit("error_log_off", directive)
        if name == "proxy_buffering" and first == "off":
            hit("proxy_buffering_off", directive)
        if name == "server_name_in_redirect" and first == "on":
            hit("server_name_in_redirect_on", directive)

    ssl_directives = [
        directive
        for directive in directives
        if directive.name == "ssl_certificate"
        or (directive.name == "ssl" and directive.args and directive.args[0].lower() == "on")
    ]
    has_hsts = any(
        directive.name == "add_header"
        and directive.args
        and directive.args[0].lower() == HSTS_HEADER
        for directive in directives
    )
    if ssl_directives and not has_hsts:
        hit("missing_hsts", ssl_directives[0])

    header_names = {
        directive.args[0].lower()
        for directive in directives
        if directive.name == "add_header" and directive.args
    }
    has_frame_ancestors = any(
        directive.name == "add_header"
        and len(directive.args) >= 2
        and directive.args[0].lower() in CSP_HEADERS
        and "frame-ancestors" in " ".join(directive.args[1:]).lower()
        for directive in directives
    )
    server_markers = [
        directive
        for directive in directives
        if directive.name in {"listen", "server_name", "server"}
    ]
    if server_markers and "x-content-type-options" not in header_names:
        hit("missing_nosniff", server_markers[0])
    if server_markers and "x-frame-options" not in header_names and not has_frame_ancestors:
        hit("missing_frame_options", server_markers[0])

    meta = {
        "insecure_tls_protocol": ("high", "SSLv2, SSLv3, TLSv1.0 or TLSv1.1 is enabled"),
        "weak_cipher": ("medium", "ssl_ciphers enables a weak cipher token"),
        "server_tokens_exposed": ("medium", "server_tokens is set to on"),
        "autoindex_enabled": ("medium", "directory listing is enabled"),
        "proxy_ssl_verify_off": ("medium", "upstream TLS certificate verification is off"),
        "unlimited_body_size": ("medium", "client_max_body_size is set to 0"),
        "stub_status_enabled": ("medium", "stub_status is enabled"),
        "prefer_server_ciphers_off": ("medium", "ssl_prefer_server_ciphers is set to off"),
        "ssi_enabled": ("low", "server-side includes are enabled"),
        "merge_slashes_off": ("low", "merge_slashes is set to off"),
        "access_log_disabled": ("low", "access_log is set to off"),
        "unsafe_csp": (
            "medium",
            "Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcards",
        ),
        "weak_ecdh_curve": ("medium", "ssl_ecdh_curve enables a weak or short curve"),
        "huge_body_limit": ("medium", "client_max_body_size allows 1 GiB or more"),
        "deprecated_ssl_on": ("medium", "the deprecated ssl on directive is used"),
        "error_log_off": ("low", "error_log is set to off, which writes to a file named off"),
        "proxy_buffering_off": ("low", "proxy_buffering is off, which can tie up slow clients"),
        "server_name_in_redirect_on": ("low", "server_name_in_redirect is set to on"),
        "missing_hsts": ("medium", "TLS is configured but no HSTS header is added"),
        "insecure_proxy_tls": ("high", "proxy_ssl_protocols enables SSLv3, TLSv1.0, or TLSv1.1"),
        "ssl_session_tickets_enabled": ("low", "ssl_session_tickets is explicitly on"),
        "ssl_stapling_off": ("low", "ssl_stapling is explicitly off"),
        "missing_nosniff": ("low", "no X-Content-Type-Options: nosniff header is configured"),
        "missing_frame_options": (
            "low",
            "no X-Frame-Options or CSP frame-ancestors header is configured",
        ),
    }
    threshold = SEVERITY_RANK.get(min_severity, 2)
    findings: list[dict[str, Any]] = []
    for rule, count in counts.items():
        severity, message = meta[rule]
        if SEVERITY_RANK[severity] > threshold:
            continue
        findings.append(
            {
                "rule": rule,
                "severity": severity,
                "count": count,
                "examples": examples[rule],
                "message": message,
                "source": first_seen[rule].source,
                "line": first_seen[rule].line,
            }
        )
    findings.sort(key=lambda item: (SEVERITY_RANK[item["severity"]], item["rule"]))
    by_severity = dict.fromkeys(SEVERITY_RANK, 0)
    by_rule: dict[str, int] = {}
    for item in findings:
        by_severity[item["severity"]] += 1
        by_rule[item["rule"]] = item["count"]
    return {
        "summary": {
            "files_scanned": 0,
            "directives": len(directives),
            "blocks": 0,
            "malformed_lines": 0,
            "findings": len(findings),
            "by_severity": by_severity,
            "by_rule": dict(sorted(by_rule.items())),
        },
        "findings": findings,
    }
