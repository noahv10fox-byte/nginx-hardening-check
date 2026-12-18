# Changelog

All notable changes to this project are documented in this file.

## [0.2.0] - 2026-12-18

### Added

- Added `nginx -T` dump parser and `--input-format {auto,nginx,nginx-t}` with per-file sources in SARIF locations.
- Added `--expand-includes` with relative include resolution, glob support, and cycle protection.
- Added `unsafe_csp`, `weak_ecdh_curve`, `huge_body_limit`, `deprecated_ssl_on`, `error_log_off`, `proxy_buffering_off`, `server_name_in_redirect_on`, and `missing_hsts` rules.
- Added common CI gate: `--format text|json|sarif`, `--fail-on`, `--min-severity`, `--ignore`, `--baseline`/`--write-baseline`.

### Changed

- Raised the coverage gate to 90% branch coverage and added gate, fuzz, and edge-case tests.
- Updated README with new input formats, gate options, a real output example, and declared limits.

## [0.1.0] - 2026-12-16

Initial release.

[0.2.0]: https://github.com/noahv10fox-byte/nginx-hardening-check/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/nginx-hardening-check/releases/tag/v0.1.0
