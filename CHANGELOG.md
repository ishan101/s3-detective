# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-06

### Added

- Read-only `s3detective` CLI with `scan --all-buckets` and
  `audit --bucket NAME`.
- Table, JSON, CSV, and HTML report formats with `--output` file support.
- Synthetic `--demo` mode that requires no AWS credentials and is labelled as
  demo data in every format.
- Paginated inspection of objects, versions, delete markers, incomplete
  multipart uploads, and multipart parts.
- Region resolution, including us-east-1 / EU aliases, and throttling retries.
- Lifecycle, public-access-block, and bucket-policy-status configuration
  signals.
- Per-bucket partial results and an errors list; AccessDenied and missing
  permissions surface as `unknown`/`null`, never zero.
- Runtime allowlist that permits only read-only S3 operations.
- Injectable S3 client factory and deterministic Stubber-based tests covering
  pagination, multipart part totals, version separation, missing lifecycle,
  AccessDenied partial results, HTML escaping, demo JSON/HTML CLI output, and
  the no-mutation guarantee.
- GitHub Actions CI for Python 3.11.

[0.1.0]: https://github.com/ishan101/s3-detective/releases/tag/v0.1.0
