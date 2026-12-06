"""Command-line interface for s3-detective."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from botocore.exceptions import BotoCoreError, ClientError

from . import __version__
from .aws import build_client_factory
from .demo import build_demo_report
from .models import ScanReport, utc_now
from .render import FORMATS, render
from .scanner import CredentialsError, S3DetectiveError, S3Inspector

_EPILOG = (
    "Read-only: s3detective only calls ListBuckets, GetBucketLocation, "
    "ListObjectsV2, ListObjectVersions, ListMultipartUploads, ListParts, "
    "GetBucketLifecycleConfiguration, GetPublicAccessBlock, and "
    "GetBucketPolicyStatus. It never writes, deletes, or mutates S3."
)

_COMMON = argparse.ArgumentParser(add_help=False)
_COMMON.add_argument(
    "--format",
    choices=FORMATS,
    default="table",
    help="report format (default: table)",
)
_COMMON.add_argument(
    "--output",
    metavar="PATH",
    help="write the report to PATH instead of stdout (parent dirs created)",
)
_COMMON.add_argument(
    "--profile",
    metavar="NAME",
    help="named AWS profile to use (ignored in --demo mode)",
)
_COMMON.add_argument(
    "--demo",
    action="store_true",
    help="use synthetic demo data; requires no AWS credentials",
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="s3detective",
        description=(
            "Read-only inspection of AWS S3 buckets: listing-based object "
            "counts and bytes, incomplete multipart uploads, versions, delete "
            "markers, lifecycle configuration, public-access-block settings, "
            "and bucket policy status."
        ),
        epilog=_EPILOG,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan",
        parents=[_COMMON],
        help="scan every bucket in the account",
        description=(
            "List all buckets and inspect each one. Paginates every listing "
            "and keeps partial results when individual calls fail."
        ),
    )
    scan.add_argument(
        "--all-buckets",
        action="store_true",
        help="required acknowledgement that every bucket will be listed",
    )

    audit = subparsers.add_parser(
        "audit",
        parents=[_COMMON],
        help="inspect one bucket",
        description="Inspect a single named bucket.",
    )
    audit.add_argument(
        "--bucket",
        metavar="NAME",
        required=True,
        help="bucket name to inspect",
    )

    return parser


def _write_report(text: str, output: str | None) -> None:
    if output is None:
        sys.stdout.write(text)
        if not text.endswith("\n"):
            sys.stdout.write("\n")
        return

    path = Path(output).expanduser()
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(f"s3detective: wrote report to {path}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan" and not args.all_buckets and not args.demo:
        parser.error("scan requires --all-buckets (or use --demo)")
    if args.command == "audit" and not args.bucket:
        parser.error("audit requires --bucket NAME")

    if args.demo and args.profile:
        print(
            "s3detective: note: --profile is ignored in --demo mode",
            file=sys.stderr,
        )

    try:
        if args.demo:
            bucket_name = args.bucket if args.command == "audit" else None
            report = build_demo_report(bucket_name)
            if args.command == "audit" and not report.buckets:
                print(
                    f"s3detective: error: unknown demo bucket: {args.bucket}",
                    file=sys.stderr,
                )
                return 2
        else:
            factory = build_client_factory(profile=args.profile)
            inspector = S3Inspector(factory)
            if args.command == "scan":
                report = inspector.scan_all_buckets()
            else:
                report = _audit_report(inspector, args.bucket)
            report.profile = args.profile

        _write_report(render(report, args.format), args.output)
        return 0
    except CredentialsError as exc:
        print(f"s3detective: error: {exc}", file=sys.stderr)
        return 1
    except S3DetectiveError as exc:
        print(f"s3detective: error: {exc}", file=sys.stderr)
        return 1
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "ClientError")
        message = exc.response.get("Error", {}).get("Message", str(exc))
        print(f"s3detective: AWS error: {code}: {message}", file=sys.stderr)
        return 1
    except BotoCoreError as exc:
        print(f"s3detective: AWS error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"s3detective: error writing report: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("s3detective: interrupted", file=sys.stderr)
        return 130


def _audit_report(inspector: S3Inspector, bucket: str) -> ScanReport:
    scan = inspector.scan_bucket(bucket)
    return ScanReport(
        generated_at=utc_now(),
        data_source="aws",
        buckets=[scan],
    )


if __name__ == "__main__":
    raise SystemExit(main())
