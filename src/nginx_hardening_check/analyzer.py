"""Heuristic hardening checks for nginx configuration."""

from __future__ import annotations

from typing import Any

from nginx_hardening_check.parser import Directive

SEVERITY_RANK = {"high": 0, "medium": 1, "low": 2}
INSECURE_PROTOCOLS = {"sslv2", "sslv3", "tlsv1", "tlsv1.1"}
WEAK_CIPHER_TOKENS = ("3des", "anon", "des-cbc", "des-ede", "export", "md5", "null", "rc4")
ZERO_SIZES = {"0"}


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

    def hit(rule: str, directive: Directive) -> None:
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
        if name == "server_tokens" and first == "on":
            hit("server_tokens_exposed", directive)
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
