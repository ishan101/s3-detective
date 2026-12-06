# Contributing

Thanks for considering a contribution to s3-detective.

## Ground rules

- **Read-only only.** The scanner must never call a write, delete, upload,
  copy, tagging, ACL, policy-put, or lifecycle-mutation API. New AWS calls must
  be added to `ALLOWED_OPERATIONS` in `s3detective/scanner.py` *and* justified
  as read-only in the pull request. Mutation attempts are blocked at runtime.
- **Never commit credentials or generated reports.** Do not add `.env` files,
  AWS credential files, real bucket names from private accounts, or report
  artifacts.
- **Unknown is not zero.** If a metric cannot be collected because of missing
  permissions or an API failure, keep it `None` in the schema and append a
  `ScanError`. Do not silently initialize missing results to `0`.
- **Escape external strings in HTML.** Bucket names, regions, error messages,
  and any other AWS-provided value must pass through `html.escape` in
  `render.py`.
- **No live AWS calls in tests.** Use `botocore.stub.Stubber` with dummy
  credentials and an injected client factory.

## Local setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pytest
```

or on macOS/Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
pytest
```

## What to test

Changes to scanning should add or update Stubber tests covering:

- multi-page pagination for the affected listing;
- `AccessDenied` as unknown with partial results preserved;
- the read-only allowlist;
- unknown values rendering correctly in JSON/CSV/HTML.

Demo changes should keep `--demo` fully synthetic and clearly labelled, and
should not construct a boto3 session.

## Style

- Python 3.11+, standard library typing, dataclasses for the schema.
- Keep the package dependency-light: `boto3` at runtime, `pytest` for dev.
- Prefer small functions and explicit error handling over broad `except`
  clauses that hide failures.
- Keep README commands runnable and accurate. Do not add fake badges or
  invented metrics.

## Pull requests

1. Fork the repository and create a focused branch.
2. Add tests for behavior changes.
3. Run `pytest` and confirm all tests pass.
4. Update `CHANGELOG.md` under an unreleased or new version heading.
5. Describe the change, test evidence, and any limitations in the PR.

By contributing, you agree that your contributions are licensed under the MIT
License.
