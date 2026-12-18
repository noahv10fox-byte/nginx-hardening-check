"""Command line interface for nginx-hardening-check."""

from __future__ import annotations

import argparse
import glob as globlib
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from nginx_hardening_check import __version__
from nginx_hardening_check.analyzer import analyze
from nginx_hardening_check.gate import (
    add_common_arguments,
    finish_output,
    load_config,
    resolve_min_severity,
)
from nginx_hardening_check.parser import (
    ParsedNginx,
    looks_like_dump,
    merge,
    parse_dump,
    parse_text,
)

PROG = "nginx-hardening-check"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Audit nginx configuration for weak TLS, exposure and logging settings.",
    )
    parser.add_argument("files", nargs="+", help="nginx configuration files or nginx -T output.")
    parser.add_argument(
        "--input-format",
        choices=("auto", "nginx", "nginx-t"),
        default="auto",
        help="Input format: normal config files or combined nginx -T output (default: auto).",
    )
    parser.add_argument(
        "--expand-includes",
        action="store_true",
        help="Read files matched by include directives, relative to the including file.",
    )
    add_common_arguments(parser, __version__, PROG)
    return parser


def render_text(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"Scanned {summary['files_scanned']} file(s): {summary['directives']} directive(s), "
        f"{summary['blocks']} block(s), "
        f"{summary['malformed_lines']} malformed line(s)."
    ]
    if not result["findings"]:
        lines.append("No risky nginx settings found.")
        return "\n".join(lines)
    lines.append(f"Findings ({len(result['findings'])}):")
    for item in result["findings"]:
        examples = f" examples={' | '.join(item['examples'])}" if item["examples"] else ""
        lines.append(
            f"  [{item['severity'].upper()}] {item['rule']} ({item['count']}): "
            f"{item['message']}{examples}"
        )
    return "\n".join(lines)


def _load_file(
    path: Path,
    parsed: ParsedNginx,
    visited: set[Path],
    expand_includes: bool,
) -> None:
    resolved = path.resolve()
    if resolved in visited:
        return
    visited.add(resolved)
    text = path.read_text(encoding="utf-8", errors="replace")
    own = parse_text(text, source=str(path))
    merge(parsed, own)
    if not expand_includes:
        return
    for directive in own.directives:
        if directive.name != "include" or not directive.args:
            continue
        pattern = directive.args[0]
        target = pattern if pattern.startswith("/") else str(path.parent / pattern)
        matches = sorted(globlib.glob(target))
        if not matches:
            parsed.malformed_lines.append(
                (str(path), directive.line, f"include not found: {pattern}")
            )
            continue
        for match in matches:
            child = Path(match)
            if not child.is_file():
                continue
            try:
                _load_file(child, parsed, visited, expand_includes)
            except OSError as exc:
                parsed.malformed_lines.append(
                    (str(path), directive.line, f"include not readable: {pattern}: {exc}")
                )


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    min_severity = resolve_min_severity(args, config)
    parsed = ParsedNginx()
    errors: list[dict[str, str]] = []
    scanned = 0
    visited: set[Path] = set()
    for raw_path in args.files:
        path = Path(raw_path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append({"path": raw_path, "error": str(exc)})
            print(f"warning: {raw_path}: {exc}", file=sys.stderr)
            continue
        scanned += 1
        use_dump = args.input_format == "nginx-t" or (
            args.input_format == "auto" and looks_like_dump(text)
        )
        if use_dump:
            merge(parsed, parse_dump(text, source=raw_path))
        elif args.expand_includes:
            try:
                _load_file(path, parsed, visited, True)
            except OSError as exc:
                errors.append({"path": raw_path, "error": str(exc)})
                print(f"warning: {raw_path}: {exc}", file=sys.stderr)
        else:
            merge(parsed, parse_text(text, source=raw_path))
    result = analyze(parsed.directives, min_severity=min_severity)
    result["summary"]["blocks"] = parsed.blocks
    result["summary"]["malformed_lines"] = len(parsed.malformed_lines)
    return finish_output(
        result,
        args,
        PROG,
        __version__,
        render_text,
        scanned=scanned,
        errors=errors,
        config=config,
    )
