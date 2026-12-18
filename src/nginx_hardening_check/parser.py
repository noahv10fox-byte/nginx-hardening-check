"""Parse nginx configuration directives and block structure."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Directive:
    """One nginx directive with its block path."""

    source: str
    line: int
    name: str
    args: tuple[str, ...]
    block: str


@dataclass
class ParsedNginx:
    """Directives, block count, and malformed lines."""

    directives: list[Directive] = field(default_factory=list)
    blocks: int = 0
    malformed_lines: list[tuple[str, int, str]] = field(default_factory=list)


def _split_tokens(statement: str) -> list[str]:
    tokens: list[str] = []
    current: list[str] = []
    quote = ""
    index = 0
    while index < len(statement):
        char = statement[index]
        index += 1
        if quote:
            if char == "\\" and index < len(statement):
                current.append(statement[index])
                index += 1
            elif char == quote:
                quote = ""
            else:
                current.append(char)
        elif char in {'"', "'"}:
            quote = char
        elif char.isspace():
            if current:
                tokens.append("".join(current))
                current = []
        else:
            current.append(char)
    if current:
        tokens.append("".join(current))
    return tokens


def parse_text(text: str, source: str = "<stdin>") -> ParsedNginx:
    """Parse nginx config text into directives and blocks."""

    parsed = ParsedNginx()
    stack: list[tuple[str, int]] = []
    buf: list[str] = []
    start_line = 0
    line_no = 1
    quote = ""
    in_comment = False

    def append_char(char: str) -> None:
        nonlocal start_line
        if not buf and not char.isspace():
            start_line = line_no
        buf.append(char)

    def current_statement() -> str:
        return "".join(buf).strip()

    def add_directive() -> None:
        nonlocal start_line
        statement = current_statement()
        buf.clear()
        if not statement:
            parsed.malformed_lines.append((source, line_no, ";"))
            start_line = 0
            return
        tokens = _split_tokens(statement)
        if not tokens:
            parsed.malformed_lines.append((source, start_line or line_no, statement[:200]))
        else:
            block = ">".join(name for name, _ in stack)
            parsed.directives.append(
                Directive(
                    source=source,
                    line=start_line or line_no,
                    name=tokens[0].lower(),
                    args=tuple(tokens[1:]),
                    block=block,
                )
            )
        start_line = 0

    index = 0
    while index < len(text):
        char = text[index]
        index += 1
        if in_comment:
            if char == "\n":
                in_comment = False
                line_no += 1
            continue
        if quote:
            append_char(char)
            if char == "\\" and index < len(text):
                escaped = text[index]
                index += 1
                append_char(escaped)
                if escaped == "\n":
                    line_no += 1
            elif char == quote:
                quote = ""
            elif char == "\n":
                line_no += 1
            continue
        if char == "#":
            in_comment = True
            continue
        if char in {'"', "'"}:
            quote = char
            append_char(char)
            continue
        if char == "\n":
            line_no += 1
            if buf:
                append_char(" ")
            continue
        if char == ";":
            add_directive()
            continue
        if char == "{":
            statement = current_statement()
            buf.clear()
            if not statement:
                parsed.malformed_lines.append((source, line_no, "{"))
            else:
                tokens = _split_tokens(statement)
                name = tokens[0].lower() if tokens else "{"
                stack.append((name, start_line or line_no))
                parsed.blocks += 1
            start_line = 0
            continue
        if char == "}":
            statement = current_statement()
            buf.clear()
            if statement:
                parsed.malformed_lines.append((source, start_line or line_no, statement[:200]))
            if stack:
                stack.pop()
            else:
                parsed.malformed_lines.append((source, line_no, "}"))
            start_line = 0
            continue
        if char.isspace():
            if buf:
                append_char(" ")
            continue
        append_char(char)

    if quote:
        parsed.malformed_lines.append((source, start_line or line_no, "unclosed quote"))
    statement = current_statement()
    if statement:
        parsed.malformed_lines.append((source, start_line or line_no, statement[:200]))
    for name, opened in stack:
        parsed.malformed_lines.append((source, opened, f"unclosed block {name}"))
    return parsed


DUMP_MARKER = "# configuration file "


def looks_like_dump(text: str) -> bool:
    """Return True when text contains an nginx -T file marker."""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith(DUMP_MARKER) and line.endswith(":"):
            return True
    return False


def parse_dump(text: str, source: str = "<stdin>") -> ParsedNginx:
    """Parse combined ``nginx -T`` output, keeping per-file source and line numbers."""

    parsed = ParsedNginx()
    current_source = source
    buffer: list[str] = []

    def flush() -> None:
        if not any(line.strip() for line in buffer):
            return
        merge(parsed, parse_text("\n".join(buffer), source=current_source))

    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith(DUMP_MARKER) and stripped.endswith(":"):
            flush()
            buffer = []
            current_source = stripped[len(DUMP_MARKER) : -1].strip() or source
            continue
        buffer.append(raw_line)
    flush()
    return parsed


def merge(parsed: ParsedNginx, other: ParsedNginx) -> None:
    """Append directives, block count and malformed lines from another file."""

    parsed.directives.extend(other.directives)
    parsed.blocks += other.blocks
    parsed.malformed_lines.extend(other.malformed_lines)
