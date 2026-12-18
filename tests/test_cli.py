import json
from pathlib import Path
from typing import Any

from nginx_hardening_check import __version__
from nginx_hardening_check.cli import main, render_text

SAMPLE = "\n".join(
    [
        "http {",
        "  server {",
        "    ssl_protocols TLSv1 TLSv1.2;",
        "    server_tokens on;",
        "    access_log off;",
        "  }",
        "}",
        "bad",
    ]
)


def test_cli_json_and_min_severity(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(conf), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["files_scanned"] == 1
    assert payload["summary"]["directives"] == 3
    assert payload["summary"]["blocks"] == 2
    assert payload["summary"]["malformed_lines"] == 1
    assert payload["errors"] == []
    assert payload["summary"]["by_severity"]["high"] == 1

    assert main([str(conf), "--json", "--min-severity", "high"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert [item["rule"] for item in high["findings"]] == ["insecure_tls_protocol"]


def test_cli_text_and_fail_on_findings(tmp_path: Path, capsys: Any) -> None:
    conf = tmp_path / "nginx.conf"
    conf.write_text(SAMPLE + "\n", encoding="utf-8")
    assert main([str(conf)]) == 0
    text = capsys.readouterr().out
    assert "Scanned 1 file(s): 3 directive(s), 2 block(s), 1 malformed line(s)." in text
    assert "Findings (3):" in text
    assert "[HIGH] insecure_tls_protocol" in text
    assert "examples=line 3: ssl_protocols TLSv1 TLSv1.2" in text

    assert main([str(conf), "--fail-on-findings"]) == 1
    assert "Findings (" in capsys.readouterr().out


def test_cli_clean_and_missing_file(tmp_path: Path, capsys: Any) -> None:
    clean = tmp_path / "clean.conf"
    clean.write_text("ssl_protocols TLSv1.2 TLSv1.3;\nserver_tokens off;\n", encoding="utf-8")
    assert main([str(clean), "--fail-on-findings"]) == 0
    assert "No risky nginx settings found." in capsys.readouterr().out

    code = main([str(tmp_path / "missing.conf"), "--json"])
    captured = capsys.readouterr()
    assert code == 2
    assert "warning:" in captured.err
    payload = json.loads(captured.out)
    assert payload["summary"]["files_scanned"] == 0
    assert payload["errors"][0]["path"].endswith("missing.conf")


def test_cli_version_and_bad_severity(tmp_path: Path, capsys: Any) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    assert __version__ == "0.3.0"
    assert "0.3.0" in capsys.readouterr().out

    try:
        main([str(tmp_path / "x"), "--min-severity", "urgent"])
    except SystemExit as exc:
        assert exc.code == 2
    assert "invalid choice" in capsys.readouterr().err


def test_render_text_without_findings() -> None:
    result = {
        "summary": {
            "files_scanned": 0,
            "directives": 0,
            "blocks": 0,
            "malformed_lines": 0,
            "findings": 0,
            "by_severity": {"high": 0, "medium": 0, "low": 0},
            "by_rule": {},
        },
        "findings": [],
    }
    assert "No risky nginx settings found." in render_text(result)
