from nginx_hardening_check.parser import ParsedNginx, merge, parse_text

SAMPLE = """
user nginx;
http {
  # comment with ; and {
  server {
    listen 443 ssl;
    add_header X-Test "a # b; { c }";
    ssl_protocols
      TLSv1.2 TLSv1.3;
  }
}
"""


def test_parse_nested_blocks_quotes_comments_and_continuation() -> None:
    parsed = parse_text(SAMPLE, source="nginx.conf")
    assert [(d.name, d.args, d.line, d.block) for d in parsed.directives] == [
        ("user", ("nginx",), 2, ""),
        ("listen", ("443", "ssl"), 6, "http>server"),
        ("add_header", ("X-Test", "a # b; { c }"), 7, "http>server"),
        ("ssl_protocols", ("TLSv1.2", "TLSv1.3"), 8, "http>server"),
    ]
    assert parsed.blocks == 2
    assert parsed.malformed_lines == []


def test_parse_malformed_statements_quotes_and_blocks() -> None:
    assert parse_text(";", "a").malformed_lines == [("a", 1, ";")]
    assert parse_text("}", "a").malformed_lines == [("a", 1, "}")]
    assert parse_text("worker_processes 1", "a").malformed_lines == [("a", 1, "worker_processes 1")]
    assert parse_text('add_header X "unclosed;', "a").malformed_lines[0][2] == "unclosed quote"
    bad_block = parse_text("http {\n  worker_processes 1\n}", "a")
    assert bad_block.blocks == 1
    assert bad_block.malformed_lines == [("a", 2, "worker_processes 1")]
    unclosed = parse_text("http {\n  server {\n    listen 80;\n", "a")
    assert [item[2] for item in unclosed.malformed_lines] == [
        "unclosed block http",
        "unclosed block server",
    ]


def test_parse_empty_block_escaped_quote_merge_and_empty_input() -> None:
    parsed = parse_text('http { location / { return 200 "a \\" b"; } }', source="x")
    assert parsed.blocks == 2
    assert parsed.directives[0].name == "return"
    assert parsed.directives[0].args == ("200", 'a " b')
    assert parse_text("  \n# only a comment\n").directives == []
    target = ParsedNginx()
    merge(target, parse_text("worker_processes 1;\n", source="a"))
    merge(target, parse_text("bad\n", source="b"))
    assert len(target.directives) == 1
    assert target.malformed_lines == [("b", 1, "bad")]
