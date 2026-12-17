# nginx-hardening-check

`nginx-hardening-check` is an offline Python CLI that audits nginx
configuration files. It highlights insecure TLS protocols, weak cipher tokens,
server token exposure, directory listing, disabled upstream TLS verification,
unlimited request body size, exposed stub status, disabled cipher preference,
server-side includes, disabled slash merging, and disabled access logs. Version
**0.1.0**.

It reads local files only. It never runs `nginx -t`, reloads nginx, or contacts
the network.

## Input format

Files use normal nginx syntax: directives end with `;`, blocks use `{` and `}`,
quoted strings are supported, and comments start with `#`. Directives can span
multiple lines. Blank lines and comments are ignored. Empty statements,
unmatched braces, unclosed blocks, unclosed quotes, and statements without a
semicolon are counted as malformed.

`include` statements are parsed as ordinary directives. Included files are not
loaded.

## Checks

- **high – `insecure_tls_protocol`:** `ssl_protocols` enables `SSLv2`, `SSLv3`,
  `TLSv1`, or `TLSv1.1`.
- **medium – `weak_cipher`:** `ssl_ciphers` enables a weak token such as `rc4`,
  `3des`, `des-cbc`, `des-ede`, `export`, `null`, `md5`, or `anon`. Tokens
  prefixed with `!` or `-` are ignored as exclusions.
- **medium – `server_tokens_exposed`:** `server_tokens on`.
- **medium – `autoindex_enabled`:** `autoindex on`.
- **medium – `proxy_ssl_verify_off`:** `proxy_ssl_verify off`.
- **medium – `unlimited_body_size`:** `client_max_body_size 0`.
- **medium – `stub_status_enabled`:** a `stub_status` directive is present.
- **medium – `prefer_server_ciphers_off`:** `ssl_prefer_server_ciphers off`.
- **low – `ssi_enabled`:** `ssi on`.
- **low – `merge_slashes_off`:** `merge_slashes off`.
- **low – `access_log_disabled`:** `access_log off`.

Findings are grouped per rule. Each finding has a count and up to three
examples with source lines.

## Install

Python 3.10 or newer is required. There are no runtime dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
nginx-hardening-check nginx.conf
nginx-hardening-check nginx.conf --json
nginx-hardening-check nginx.conf --min-severity high
nginx-hardening-check nginx.conf --fail-on-findings
python -m nginx_hardening_check nginx.conf
```

Options:

| Option | Meaning |
| --- | --- |
| `--json` | Print a machine-readable JSON report |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low`) |
| `--fail-on-findings` | Exit with status 1 when at least one finding is reported |
| `--version` | Print the version |

Exit codes: `0` for a completed scan, `1` when `--fail-on-findings` is set and
findings remain, `2` when no input file could be read. Unreadable files produce
warnings on stderr and entries in `errors`.

### Real output example

Input `nginx.conf` had one server inside `http`. It enabled `TLSv1.1`,
included `RC4-SHA` in `ssl_ciphers`, set `server_tokens on`, `autoindex on`,
`client_max_body_size 0`, and `access_log off`.

Command:

```bash
nginx-hardening-check nginx.conf
```

Real output:

```text
Scanned 1 file(s): 7 directive(s), 2 block(s), 0 malformed line(s).
Findings (6):
  [HIGH] insecure_tls_protocol (1): SSLv2, SSLv3, TLSv1.0 or TLSv1.1 is enabled examples=line 4: ssl_protocols TLSv1.1 TLSv1.3
  [MEDIUM] autoindex_enabled (1): directory listing is enabled examples=line 7: autoindex on
  [MEDIUM] server_tokens_exposed (1): server_tokens is set to on examples=line 6: server_tokens on
  [MEDIUM] unlimited_body_size (1): client_max_body_size is set to 0 examples=line 8: client_max_body_size 0
  [MEDIUM] weak_cipher (1): ssl_ciphers enables a weak cipher token examples=line 5: ssl_ciphers HIGH:!aNULL:!MD5:RC4-SHA
  [LOW] access_log_disabled (1): access_log is set to off examples=line 9: access_log off
```

With `--json`, the report contains `summary`, `findings`, and `errors`. Each
finding has `rule`, `severity`, `count`, `examples`, and `message`.

## Tests and CI

```bash
ruff check .
ruff format --check .
mypy src
pytest --cov=nginx_hardening_check --cov-branch --cov-fail-under=85
```

These checks run on Python 3.10, 3.11, and 3.12. A `v*` tag runs the release
workflow, checks the tag against `pyproject.toml`, builds the wheel and source
distribution, and uploads both to a GitHub release.

## Honest limits

- Directives are checked one by one, without nginx inheritance rules. A safe
  value in a child block does not cancel a risky parent value, and a risky
  value in a location or server is reported even if another layer overrides
  it.
- `include` files are not loaded. You must pass every file explicitly, and
  wildcard includes are ignored.
- Only explicit directives are checked. Missing security headers such as HSTS,
  CSP, or `X-Content-Type-Options` are not reported, and secure defaults are
  not assumed.
- `stub_status_enabled` does not inspect `allow` or `deny` rules. A stub status
  endpoint restricted to localhost is still reported.
- `weak_cipher` uses a small token list and ignores tokens that start with `!`
  or `-`. It does not link OpenSSL, evaluate cipher groups such as `HIGH` or
  `DEFAULT`, or inspect the TLS library build.
- The parser is a lightweight tokenizer, not the nginx parser. It does not
  expand variables, evaluate `map` or `if` blocks, validate directive names,
  or check that an included file exists.
- TLS certificates, keys, file permissions, and upstream health are not
  inspected. The tool does not verify that the configuration is valid for your
  nginx version.
- There is no time window, baseline, diff mode, or allowlist. Each matching
  directive is counted independently.
