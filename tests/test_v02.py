import json
from pathlib import Path
from typing import Any

from nginx_hardening_check.analyzer import analyze, body_limit_bytes
from nginx_hardening_check.cli import main
from nginx_hardening_check.parser import looks_like_dump, parse_dump, parse_text

DUMP = """# configuration file /etc/nginx/nginx.conf:
http {
  include conf.d/*.conf;
  ssl_certificate /etc/ssl/site.pem;
  add_header Content-Security-Policy "default-src 'self' 'unsafe-inline'" always;
  ssl_ecdh_curve secp384r1:prime192v1;
  client_max_body_size 2g;
  ssl on;
  error_log off;
  proxy_buffering off;
  server_name_in_redirect on;
}
# configuration file /etc/nginx/conf.d/site.conf:
server {
  ssl_certificate /etc/ssl/site.pem;
  add_header Strict-Transport-Security "max-age=31536000";
  server_tokens on;
  bad
}
"""


def test_nginx_t_dump_parsing() -> None:
    assert looks_like_dump(DUMP)
    assert not looks_like_dump("http { server_tokens on; }\n")
    parsed = parse_dump(DUMP, source="nginx-T.txt")
    assert parsed.directives
    sources = {directive.source for directive in parsed.directives}
    assert sources == {"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/site.conf"}
    conf = parsed.directives[0]
    assert conf.source == "/etc/nginx/nginx.conf"
    assert conf.line == 2
    assert parsed.malformed_lines
    assert parsed.malformed_lines[0][0] == "/etc/nginx/conf.d/site.conf"
    assert parsed.blocks == 2
    plain = parse_dump("server_tokens on;\n", source="plain.conf")
    assert plain.directives[0].source == "plain.conf"
    only_marker = parse_dump("# configuration file /x.conf:\n", source="fallback")
    assert only_marker.directives == []


def test_new_rules_and_body_limit_helper() -> None:
    assert body_limit_bytes("100m") == 100 * 1024**2
    assert body_limit_bytes("2G") == 2 * 1024**3
    assert body_limit_bytes("512") == 512
    assert body_limit_bytes("1k") == 1024
    assert body_limit_bytes("10x") is None

    parsed = parse_text(DUMP)
    result = analyze(parsed.directives)
    rules = {item["rule"]: item for item in result["findings"]}
    expected = {
        "unsafe_csp",
        "weak_ecdh_curve",
        "huge_body_limit",
        "deprecated_ssl_on",
        "error_log_off",
        "proxy_buffering_off",
        "server_name_in_redirect_on",
    }
    assert expected <= set(rules)
    assert "missing_hsts" not in rules
    assert rules["unsafe_csp"]["severity"] == "medium"
    assert rules["huge_body_limit"]["severity"] == "medium"
    assert rules["error_log_off"]["severity"] == "low"

    tls_without_hsts = parse_text("server {\n  ssl_certificate /etc/ssl/a.pem;\n}\n")
    no_hsts = analyze(tls_without_hsts.directives)
    assert [item["rule"] for item in no_hsts["findings"]] == ["missing_hsts"]
    assert no_hsts["findings"][0]["severity"] == "medium"
    legacy_ssl = analyze(parse_text("ssl on;\n").directives)
    legacy_rules = {item["rule"] for item in legacy_ssl["findings"]}
    assert {"deprecated_ssl_on", "missing_hsts"} <= legacy_rules

    safe = parse_text(
        "server {\n"
        "  ssl_certificate /etc/ssl/a.pem;\n"
        '  add_header Strict-Transport-Security "max-age=63072000" always;\n'
        "  add_header Content-Security-Policy \"default-src 'self'\";\n"
        "  client_max_body_size 10m;\n"
        "  ssl_ecdh_curve X25519:secp384r1;\n"
        "  error_log /var/log/nginx/error.log;\n"
        "  proxy_buffering on;\n"
        "  server_name_in_redirect off;\n"
        "  ssl off;\n"
        "}\n"
    )
    assert analyze(safe.directives)["findings"] == []
    odd = parse_text("add_header Content-Security-Policy;\nserver_tokens on;\n")
    assert "unsafe_csp" not in {item["rule"] for item in analyze(odd.directives)["findings"]}


def test_include_expansion_cycles_and_missing(tmp_path: Path, capsys: Any) -> None:
    root = tmp_path / "nginx.conf"
    confd = tmp_path / "conf.d"
    confd.mkdir()
    (confd / "a.conf").write_text("server {\n  server_tokens on;\n}\n", encoding="utf-8")
    (confd / "b.conf").write_text("include ../nginx.conf;\nserver_tokens on;\n", encoding="utf-8")
    root.write_text(
        "http {\n  include conf.d/*.conf;\n  include missing/*.conf;\n}\n", encoding="utf-8"
    )
    assert main([str(root), "--expand-includes", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["summary"]["by_rule"].get("server_tokens_exposed", 0) >= 1
    assert payload["errors"] == []
    assert main([str(root), "--json"]) == 0
    plain = json.loads(capsys.readouterr().out)
    assert plain["summary"]["malformed_lines"] == 0
    assert plain["summary"]["by_rule"].get("server_tokens_exposed", 0) == 0


def test_cli_dump_gate_and_errors(tmp_path: Path, capsys: Any) -> None:
    dump = tmp_path / "nginx-T.txt"
    dump.write_text(DUMP, encoding="utf-8")
    assert main([str(dump), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["malformed_lines"] == 1
    total = payload["summary"]["findings"]

    assert main([str(dump), "--format", "sarif", "--input-format", "nginx-t"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert len(sarif["runs"][0]["results"]) == total
    located = [r for r in sarif["runs"][0]["results"] if "locations" in r]
    assert located
    assert any(
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "/etc/nginx/nginx.conf"
        for r in located
    )

    baseline = tmp_path / "baseline.json"
    assert main([str(dump), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([str(dump), "--baseline", str(baseline), "--fail-on", "any", "--json"]) == 0
    filtered = json.loads(capsys.readouterr().out)
    assert filtered["findings"] == []
    assert filtered["summary"]["baselined"] == total

    assert main([str(dump), "--ignore", "error_log_off,proxy_*", "--json"]) == 0
    ignored = json.loads(capsys.readouterr().out)
    assert ignored["summary"]["ignored"] == 2
    assert main([str(dump), "--fail-on", "high"]) == 0
    capsys.readouterr()
    assert main([str(dump), "--min-severity", "medium", "--json"]) == 0
    medium = json.loads(capsys.readouterr().out)
    assert all(item["severity"] == "medium" for item in medium["findings"])
    assert main([str(tmp_path / "missing.conf"), "--json"]) == 2
    captured = capsys.readouterr()
    assert captured.out
    assert "warning:" in captured.err
    unreadable = tmp_path / "unreadable.conf"
    unreadable.mkdir()
    assert main([str(unreadable)]) == 2
    assert "warning:" in capsys.readouterr().err
