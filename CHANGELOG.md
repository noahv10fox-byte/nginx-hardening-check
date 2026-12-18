# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-18

### Added

- Added `insecure_proxy_tls`, `ssl_session_tickets_enabled`, `ssl_stapling_off`, `missing_nosniff`, and `missing_frame_options` rules.
- Extended `server_tokens_exposed` to cover the `build` value and recognized CSP `frame-ancestors` for frame protection.
- Added `--config` JSON settings and `--correlate` cross-finding correlation.
- Added severity summary trailer in text output and documented exit codes 0/1/2.

### Changed

- Added gate tests for external config, correlations, severity overrides, and exit codes; all repositories stay above 90% branch coverage.
- Updated README with new formats, rules, config examples, and declared limits.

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

[0.3.0]: https://github.com/noahv10fox-byte/nginx-hardening-check/releases/tag/v0.3.0
[0.2.0]: https://github.com/noahv10fox-byte/nginx-hardening-check/releases/tag/v0.2.0
[0.1.0]: https://github.com/noahv10fox-byte/nginx-hardening-check/releases/tag/v0.1.0
