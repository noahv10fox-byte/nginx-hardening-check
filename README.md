# nginx-hardening-check

`nginx-hardening-check` is an offline Python CLI that audits nginx configuration. It checks TLS protocols and ciphers, security headers, body limits, logging, exposure, and includes. Version **0.3.0**.

It reads local files only. It never edits configuration, runs external tools, or contacts the network.

## What it checks

- Parses nginx directives, nested blocks, quoted values, comments, malformed lines, and combined `nginx -T` output with per-file source paths and line numbers.
- Follows `include` directives with `--expand-includes`, resolving relative paths and globs and guarding against include cycles.
- Detects insecure TLS protocols, weak cipher tokens, server token exposure, autoindex, disabled upstream TLS verification, unlimited body size, stub status exposure, disabled cipher preference, SSI, disabled slash merging, and disabled access logs.
- **medium** – `unsafe_csp` (`unsafe-inline`, `unsafe-eval`, or `*`), `weak_ecdh_curve`, `huge_body_limit` (1 GiB or more), `deprecated_ssl_on`, and `missing_hsts` when TLS is configured without an HSTS header.
- **low** – `error_log_off`, `proxy_buffering_off`, and `server_name_in_redirect_on`.
- **high** – `insecure_proxy_tls`: `proxy_ssl_protocols` enables SSLv3, TLSv1.0, or TLSv1.1; **medium/low** – `server_tokens build`, `ssl_session_tickets_enabled`, `ssl_stapling_off`, `missing_nosniff`, and `missing_frame_options` (CSP `frame-ancestors` is recognized).

Malformed or unreadable records are counted and reported, not raised as errors.

## Input formats

Normal nginx config files and `nginx -T` dumps (`--input-format {auto,nginx,nginx-t}`). Dump parsing splits on `# configuration file <path>:` markers so SARIF locations point at the original file. Uses the same `nginx`, `nginx -T`, and `--expand-includes` inputs with the expanded rule set and standardized text summary.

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
nginx-hardening-check /etc/nginx/nginx.conf --expand-includes
nginx -T > nginx-T.txt 2>/dev/null && nginx-hardening-check nginx-T.txt
nginx-hardening-check /etc/nginx/nginx.conf --min-severity medium --format sarif
nginx-hardening-check /etc/nginx/nginx.conf --write-baseline nginx-baseline.json
nginx-hardening-check nginx.conf --config policy.json --correlate --fail-on high
python -m nginx_hardening_check nginx.conf
```

### Common CI gate options

| Option | Meaning |
| --- | --- |
| `--format {text,json,sarif}` | Output format (default: `text`). `--json` is an alias for `--format json`. |
| `--min-severity {low,medium,high}` | Only report findings at or above this severity (default: `low` or the config value). |
| `--fail-on {any,high,medium,low,none}` | Exit with status 1 when a remaining finding meets the threshold (`--fail-on-findings` is an alias for `--fail-on any`). |
| `--ignore RULE[,RULE]` | Drop findings whose rule matches the comma-separated names or glob patterns. |
| `--baseline FILE` | Hide findings whose fingerprint exists in a baseline JSON file. |
| `--write-baseline FILE` | Write the current finding fingerprints to FILE and exit 0. |
| `--config FILE` | Read JSON settings: `ignore`, `disabled_rules`, `min_severity`, `fail_on`, `severity_overrides`, `correlate`. |
| `--correlate` | Add a `correlated_entity` finding when one entity (client, principal, actor, workload) triggers two or more rules. |
| `--version` | Print the version. |

Exit codes: `0` for a completed scan with no failing condition, `1` when a `--fail-on` condition (CLI or config) is met by findings that remain after ignore, baseline, and severity filtering, and `2` when no input file could be read, the baseline file is invalid, or the config file is missing or invalid. Unreadable files produce warnings on stderr and entries in `errors`. `--write-baseline` always exits `0` after a successful scan.

Text output ends with a severity summary line such as `Summary: 2 finding(s) [high=1 medium=1 low=0], ignored=0, baselined=0`.

### External config and correlation

A JSON config file can be kept next to your policy. CLI options override config values:

```json
{
  "min_severity": "medium",
  "fail_on": "high",
  "ignore": ["low-noise-rule"],
  "disabled_rules": ["accepted-rule"],
  "severity_overrides": {"some-rule": "medium"},
  "correlate": true
}
```

Use it with `--config policy.json`. `--correlate` (or `"correlate": true`) groups findings that share the same client, principal, actor, workload, or identity. When one entity triggers two or more distinct rules, the tool adds a `correlated_entity` finding that lists the rules and raises the combined severity.

Baseline entries store a truncated SHA-256 fingerprint of each finding, computed from stable fields only (rule, message, source, and similar values) and ignoring volatile fields such as line numbers, counts, examples, and timestamps. To refresh an accepted-risk baseline:

```bash
nginx-hardening-check nginx.conf --write-baseline baseline.json
nginx-hardening-check nginx.conf --baseline baseline.json --fail-on any --format sarif > report.sarif
```

### Real output example

Input `nginx.conf`:

```text
http {
  server {
    ssl_certificate /etc/ssl/site.pem;
    add_header Content-Security-Policy "default-src 'self' 'unsafe-inline'";
    client_max_body_size 2g;
    ssl_ecdh_curve prime192v1;
    server_tokens on;
    error_log off;
  }
}
```

Command:

```bash
nginx-hardening-check nginx.conf
```

Output:

```text
Scanned 1 file(s): 6 directive(s), 2 block(s), 0 malformed line(s).
Findings (6):
  [MEDIUM] huge_body_limit (1): client_max_body_size allows 1 GiB or more examples=line 5: client_max_body_size 2g
  [MEDIUM] missing_hsts (1): TLS is configured but no HSTS header is added examples=line 3: ssl_certificate /etc/ssl/site.pem
  [MEDIUM] server_tokens_exposed (1): server_tokens is set to on examples=line 7: server_tokens on
  [MEDIUM] unsafe_csp (1): Content-Security-Policy allows unsafe-inline, unsafe-eval, or wildcards examples=line 4: add_header Content-Security-Policy default-src 'self' 'unsafe-inline'
  [MEDIUM] weak_ecdh_curve (1): ssl_ecdh_curve enables a weak or short curve examples=line 6: ssl_ecdh_curve prime192v1
  [LOW] error_log_off (1): error_log is set to off, which writes to a file named off examples=line 8: error_log off
Summary: 6 finding(s) [high=0 medium=5 low=1], ignored=0, baselined=0
```

## Tests and CI

```bash
ruff format --check .
ruff check .
mypy src
pytest -q --cov=nginx_hardening_check --cov-branch --cov-fail-under=90
python -m build
```

The GitHub Actions workflow runs the same checks on Python 3.10, 3.11, and 3.12 and enforces 90% branch coverage. Tests cover parsers, analyzers, CLI behavior, gate and baseline logic, corrupt input, and seeded fuzz cases.

## Honest limits

- Checks configuration text and does not validate nginx syntax or module availability.
- `--expand-includes` resolves relative to the including file and does not know nginx prefix roots; dump mode relies on `nginx -T` having expanded includes already.
- `missing_hsts` only checks for an `add_header Strict-Transport-Security` directive in the input; headers added by applications are not seen.
- `missing_nosniff` and `missing_frame_options` check configured `add_header` directives only; headers injected by applications or inherited from another block are not modeled.
- Detection is heuristic and meant to speed up human review; it is not a compliance certification or a replacement for reading the configuration.
