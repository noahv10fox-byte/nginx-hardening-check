import json
from pathlib import Path
from typing import Any

from nginx_hardening_check.analyzer import analyze
from nginx_hardening_check.cli import main
from nginx_hardening_check.parser import parse_text


def test_new_nginx_rules_and_headers() -> None:
    parsed = parse_text(
        "\n".join(
            [
                "server {",
                "  listen 443 ssl;",
                "  server_tokens build;",
                "  proxy_ssl_protocols TLSv1 TLSv1.2;",
                "  ssl_session_tickets on;",
                "  ssl_stapling off;",
                "}",
            ]
        ),
        source="nginx.conf",
    )
    rules = {item["rule"]: item for item in analyze(parsed.directives)["findings"]}
    assert rules["server_tokens_exposed"]["severity"] == "medium"
    assert rules["insecure_proxy_tls"]["severity"] == "high"
    assert rules["ssl_session_tickets_enabled"]["severity"] == "low"
    assert rules["ssl_stapling_off"]["severity"] == "low"
    assert rules["missing_nosniff"]["severity"] == "low"
    assert rules["missing_frame_options"]["severity"] == "low"

    hardened = parse_text(
        "server {\n"
        "  listen 443 ssl;\n"
        "  add_header X-Content-Type-Options nosniff;\n"
        "  add_header Content-Security-Policy "
        "\"default-src 'self'; frame-ancestors 'self'\" always;\n"
        "  add_header X-Frame-Options DENY;\n"
        "}\n",
        source="good.conf",
    )
    hardened_rules = {item["rule"] for item in analyze(hardened.directives)["findings"]}
    assert "missing_nosniff" not in hardened_rules
    assert "missing_frame_options" not in hardened_rules
    csp_only = parse_text(
        "server {\n"
        "  add_header X-Content-Type-Options nosniff;\n"
        "  add_header Content-Security-Policy \"default-src 'self'; frame-ancestors 'none'\";\n"
        "}\n",
        source="csp.conf",
    )
    assert "missing_frame_options" not in {
        item["rule"] for item in analyze(csp_only.directives)["findings"]
    }


def test_cli_config_and_error(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "site.conf"
    conf.write_text(
        "server {\n  listen 443 ssl;\n  server_tokens on;\n  proxy_ssl_protocols TLSv1;\n}\n",
        encoding="utf-8",
    )
    assert main([str(conf), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert any(item["rule"] == "insecure_proxy_tls" for item in payload["findings"])

    config = tmp_path / "config.json"
    config.write_text(
        json.dumps(
            {
                "ignore": ["missing_*"],
                "severity_overrides": {"insecure_proxy_tls": "medium"},
                "fail_on": "high",
            }
        ),
        encoding="utf-8",
    )
    assert main([str(conf), "--config", str(config), "--json"]) == 0
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert main([str(conf), "--config", str(bad)]) == 2
    assert "error:" in capsys.readouterr().err
