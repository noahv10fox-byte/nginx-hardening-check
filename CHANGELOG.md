# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-17

### Added

- Parse nginx configuration directives, nested blocks, quoted values, comments and malformed lines.
- Detect insecure TLS protocol lists, weak cipher tokens, server token exposure, autoindex, disabled proxy TLS verification, unlimited body size, stub status exposure, disabled cipher preference, SSI, disabled slash merging and disabled access logs.
- Severity levels with `--min-severity` filtering and `--fail-on-findings` for CI use.
- Text and JSON reports.
- CLI entry point `nginx-hardening-check`.

[0.1.0]: https://github.com/noahv10fox-byte/nginx-hardening-check/releases/tag/v0.1.0
