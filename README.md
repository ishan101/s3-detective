# s3-detective

Read-only AWS S3 inspection from the command line. `s3detective` walks
paginated S3 listing APIs and produces a table, JSON, CSV, or self-contained
HTML report covering objects, versions, incomplete multipart uploads,
lifecycle configuration, public-access-block settings, and bucket policy
status.

Built for operators and reviewers who want a quick, auditable snapshot of a
bucket estate without granting write access. Every AWS call is gated behind an
explicit allowlist of read-only operations.

> **Demo mode requires no AWS account.** Run `s3detective scan --demo` to see
> a fully synthetic report. Demo output is labelled as synthetic in every
> format.

> **No live AWS account was tested.** This is a 0.1.0 release validated with
> deterministic `botocore.stub.Stubber` tests and synthetic demo data. Treat
> live-account behavior as unverified until you run it in your own
> non-production account.

## Features

- `scan --all-buckets` inspects every bucket in the account; `audit --bucket
  NAME` inspects one bucket.
- Paginates **every** listing: `ListObjectsV2`, `ListObjectVersions`,
  `ListMultipartUploads`, and `ListParts`.
- Reports listing-based object count and bytes. This is **not** AWS billing or
  CloudWatch storage metrics.
- Reports incomplete multipart upload count and uploaded part bytes, including
  paginated part listings.
- Separates current versions, noncurrent versions, and delete markers.
- Detects missing lifecycle configuration
  (`NoSuchLifecycleConfiguration`).
- Reports public-access-block settings and bucket policy status as
  **configuration signals**, explicitly not a privacy guarantee.
- Partial results are preserved per bucket. Missing permissions and
  AccessDenied become `unknown` (`null` in JSON), never a silent zero.
- Handles region resolution (including the us-east-1 / EU aliases), pagination,
  and throttling retries.
- Table, JSON, CSV, and HTML output. HTML escapes every external string.
- Injectable S3 client factory so tests use deterministic stubs and dummy
  credentials. No network calls in the test suite.

## Install

Python 3.11 or newer is required.

```powershell
git clone https://github.com/ishan101/s3-detective.git
cd s3-detective
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
```

On macOS/Linux:

```bash
git clone https://github.com/ishan101/s3-detective.git
cd s3-detective
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
```

This installs the `s3detective` console script and `boto3`.

## Commands

```text
s3detective scan --all-buckets
s3detective scan --all-buckets --format json --output reports/scan.json
s3detective scan --all-buckets --profile audit-readonly --format html --output reports/scan.html
s3detective audit --bucket my-bucket-name
s3detective audit --bucket my-bucket-name --format csv --output bucket.csv
```

Common flags:

| Flag | Meaning |
| --- | --- |
| `--format table\|json\|csv\|html` | Output format. Default: `table`. |
| `--output PATH` | Write to a file instead of stdout. Parent directories are created. |
| `--profile NAME` | Named AWS profile. Uses the standard boto3 credential chain when omitted. |
| `--demo` | Use synthetic data. No credentials, no network. Ignores `--profile`. |

Live `scan` requires `--all-buckets` as an explicit acknowledgement that every
bucket in the account will be listed. Demo mode does not require it:

```powershell
s3detective scan --demo --format table
s3detective scan --demo --format json
s3detective scan --demo --format html --output demo-report.html
s3detective audit --bucket demo-public-site --demo --format json
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Report produced. Per-bucket errors may still be listed inside it. |
| `1` | Fatal credential, AWS, or output error. |
| `2` | Usage error or unknown demo bucket. |
| `130` | Interrupted. |

## Demo

Demo data is fabricated: three buckets, including one with simulated
AccessDenied errors to show how unknowns and partial results are represented.
The report says `data_source: demo`, `demo: true`, and includes the notice
`SYNTHETIC DEMO DATA - no AWS account was contacted...`.

Abridged sample from `s3detective scan --demo --format table`:

```text
s3-detective 0.1.0 - read-only AWS S3 inspection
Generated (UTC): 2026-12-06T03:26:39Z
Data source: DEMO (synthetic)
Notice: SYNTHETIC DEMO DATA - no AWS account was contacted and every value is fabricated for demonstration.
Buckets: 3 | errors: 2

Bucket: demo-data-lake
  Region:                    eu-west-1
  Objects (listing):         1,284
  Object bytes (listing):    9.20 GiB
  Incomplete multipart:      3 upload(s), 17.00 MiB uploaded
  Current versions:          1,284 (9.20 GiB)
  Noncurrent versions:       12 (2.00 MiB)
  Delete markers:            0
  Lifecycle configuration:   configured
  Public access block:       configured
    Settings:                BlockPublicAcls=True, IgnorePublicAcls=True, BlockPublicPolicy=True, RestrictPublicBuckets=True
  Bucket policy status:      private
  Errors:                    0

Bucket: demo-restricted-archive
  Region:                    ap-southeast-2
  Objects (listing):         unknown
  Object bytes (listing):    unknown
  Incomplete multipart:      unknown upload(s), unknown uploaded
  Current versions:          unknown (unknown)
  Noncurrent versions:       unknown (unknown)
  Delete markers:            unknown
  Lifecycle configuration:   unknown
  Public access block:       unknown
    Settings:                unknown
  Bucket policy status:      unknown
  Errors:                    2
    - list_objects_v2: AccessDenied: Access Denied (synthetic demo error)
    - get_bucket_lifecycle_configuration: AccessDenied: Access Denied (synthetic demo error)

Limitations and notes:
  - Object counts and byte totals are derived from paginated listing calls ...
```

JSON output includes `generated_at` (UTC), `units`, `limitations`, per-bucket
metrics, and an `errors` array. Unknown metrics are JSON `null`, not `0`.
CSV output begins with `#` metadata comments (timestamp, data source, units,
limitations), followed by a header row and one row per bucket. Unknown cells
contain the literal `unknown`.

## Read-only behavior

`s3detective` only calls these operations:

```text
ListBuckets
GetBucketLocation
ListObjectsV2
ListObjectVersions
ListMultipartUploads
ListParts
GetBucketLifecycleConfiguration
GetPublicAccessBlock
GetBucketPolicyStatus
```

No write, delete, tagging, ACL, policy-put, upload, copy, or lifecycle-mutation
API is called. `S3Inspector._call()` enforces a runtime allowlist, and the test
suite includes a recording-client test plus a direct guard test proving that a
mutation attempt is refused.

The tool does not download object bodies.

## IAM permissions

Attach an example read-only policy like the one below. Least privilege depends
on your environment; this policy is intentionally scoped to the metadata reads
the tool performs.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ListAccountBuckets",
      "Effect": "Allow",
      "Action": "s3:ListAllMyBuckets",
      "Resource": "*"
    },
    {
      "Sid": "InspectBucketMetadata",
      "Effect": "Allow",
      "Action": [
        "s3:GetBucketLocation",
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:ListBucketMultipartUploads",
        "s3:ListMultipartUploadParts",
        "s3:GetLifecycleConfiguration",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketPolicyStatus"
      ],
      "Resource": [
        "arn:aws:s3:::YOUR-BUCKET-NAME",
        "arn:aws:s3:::YOUR-BUCKET-NAME/*"
      ]
    }
  ]
}
```

For `scan --all-buckets`, use `arn:aws:s3:::*` and `arn:aws:s3:::*/*` in the
second statement, or attach the policy per bucket and use `audit`.

If a permission is missing, that metric is reported as `unknown` and an
`AccessDenied` entry appears in the bucket's `errors` list. Other metrics for
the same bucket are kept.

## AWS request charges

S3 charges for LIST requests. A scan issues one request per page of up to
1,000 keys for objects and versions, one per page of multipart uploads, and one
per page of parts for each incomplete upload. Large buckets can therefore
produce many billable requests; throttling retries can add a few more. The tool
does not read object bodies, so it does not incur object-download data transfer
charges, but listing requests are not free. Check current AWS S3 pricing and
run against a small bucket first.

## Supported platforms

Python 3.11 or newer on Windows, macOS, and Linux. The tool is pure Python and
uses boto3, so it has no OS-specific runtime requirements. This release was
tested locally on Windows with Python 3.12; the CI workflow runs the same test
suite on Ubuntu with Python 3.11.

## Limitations

- Counts and bytes come from **listing scans**, not AWS billing, CloudWatch
  metrics, S3 Inventory, or Storage Lens. They can differ from billed storage
  and can be slow or expensive on large buckets.
- Results are point-in-time approximations. Concurrent writes/deletes can cause
  small inconsistencies.
- No object bodies are read. Encryption, tags, per-object ACLs, and object
  ownership settings are not inspected.
- Public-access-block and bucket-policy-status values are configuration
  signals only. They are not a guarantee that a bucket or its objects are
  private. IAM policies, bucket policies, ACLs, and ownership settings also
  matter.
- A caller with missing permissions sees `unknown`, not zero.
- Demo data is synthetic and must not be used as a benchmark or AWS fact.
- **No live AWS account was tested for this release.** Compatibility with real
  accounts, unusual bucket policies, and every AWS partition is unverified.

## Development and tests

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
pytest
```

The suite uses `botocore.stub.Stubber` with dummy credentials. It covers
multi-page object/version/multipart pagination, part byte totals, current vs
noncurrent versions vs delete markers, missing lifecycle configuration,
AccessDenied partial results, throttling retry, HTML escaping, demo CLI JSON
and HTML generation, and proof that no mutation operation is called.

See [CONTRIBUTING.md](CONTRIBUTING.md) for local development notes.

## Project layout

```text
s3detective/
  aws.py       boto3 session/client factory
  cli.py       argparse CLI
  demo.py      synthetic demo reports
  models.py    dataclasses and report schema
  render.py    table / JSON / CSV / HTML renderers
  scanner.py   read-only inspection and allowlist guard
tests/
  test_scanner.py
  test_render.py
  test_cli_demo.py
```

## License

MIT. See [LICENSE](LICENSE).
