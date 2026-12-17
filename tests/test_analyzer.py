from typing import Any

from nginx_hardening_check.analyzer import analyze, weak_cipher_spec
from nginx_hardening_check.parser import parse_text


def analyze_text(text: str, min_severity: str = "low") -> dict[str, Any]:
    return analyze(parse_text(text).directives, min_severity=min_severity)


def test_detects_all_risky_directives() -> None:
    config = "\n".join(
        [
            "http {",
            "  server {",
            "    ssl_protocols TLSv1 TLSv1.2;",
            "    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA;",
            "    server_tokens on;",
            "    autoindex on;",
            "    proxy_ssl_verify off;",
            "    client_max_body_size 0;",
            "    stub_status;",
            "    ssl_prefer_server_ciphers off;",
            "    ssi on;",
            "    merge_slashes off;",
            "    access_log off;",
            "  }",
            "}",
        ]
    )
    result = analyze_text(config)
    rules = {item["rule"]: item for item in result["findings"]}
    assert set(rules) == {
        "insecure_tls_protocol",
        "weak_cipher",
        "server_tokens_exposed",
        "autoindex_enabled",
        "proxy_ssl_verify_off",
        "unlimited_body_size",
        "stub_status_enabled",
        "prefer_server_ciphers_off",
        "ssi_enabled",
        "merge_slashes_off",
        "access_log_disabled",
    }
    assert rules["insecure_tls_protocol"]["severity"] == "high"
    assert rules["weak_cipher"]["severity"] == "medium"
    assert rules["access_log_disabled"]["severity"] == "low"
    assert result["summary"]["directives"] == 11
    assert result["findings"][0]["severity"] == "high"
    assert "line 3: ssl_protocols TLSv1 TLSv1.2" in rules["insecure_tls_protocol"]["examples"][0]


def test_cipher_spec_ignores_negated_tokens() -> None:
    assert weak_cipher_spec("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!3DES") is False
    assert weak_cipher_spec("HIGH:!aNULL:!MD5") is False
    assert weak_cipher_spec("AES128-SHA:DES-CBC3-SHA") is True
    assert weak_cipher_spec("RC4-SHA:AES128-GCM-SHA256") is True
    assert weak_cipher_spec("aNULL:@STRENGTH") is True

    result = analyze_text("ssl_ciphers HIGH:!aNULL:!MD5;\n")
    assert result["findings"] == []


def test_clean_config_severity_filter_and_duplicates() -> None:
    clean = "\n".join(
        [
            "http {",
            "  server {",
            "    ssl_protocols TLSv1.2 TLSv1.3;",
            "    ssl_ciphers ECDHE+AESGCM:ECDHE+CHACHA20;",
            "    server_tokens off;",
            "    autoindex off;",
            "    proxy_ssl_verify on;",
            "    client_max_body_size 10m;",
            "    ssl_prefer_server_ciphers on;",
            "    ssi off;",
            "    merge_slashes on;",
            "    access_log /var/log/nginx/access.log;",
            "  }",
            "}",
        ]
    )
    assert analyze_text(clean)["findings"] == []

    duplicate = analyze_text("server_tokens on;\nserver_tokens on;\naccess_log off;\n")
    rules = {item["rule"]: item for item in duplicate["findings"]}
    assert rules["server_tokens_exposed"]["count"] == 2
    assert rules["access_log_disabled"]["count"] == 1
    medium = analyze_text("server_tokens on;\naccess_log off;\n", "medium")
    assert [item["rule"] for item in medium["findings"]] == ["server_tokens_exposed"]

    high = analyze_text("ssl_protocols SSLv3;\nserver_tokens on;\n", "high")
    assert [item["rule"] for item in high["findings"]] == ["insecure_tls_protocol"]


def test_multiple_insecure_protocols_and_direct_analyze_default() -> None:
    parsed = parse_text("ssl_protocols TLSv1.1 SSLv3;\nssl_protocols TLSv1;\n")
    result = analyze(parsed.directives)
    proto = [item for item in result["findings"] if item["rule"] == "insecure_tls_protocol"][0]
    assert proto["count"] == 2
    assert len(proto["examples"]) == 2
    assert result["summary"]["by_rule"]["insecure_tls_protocol"] == 2
