"""Deterministic synthetic reports for ``--demo``.

No boto3 session or AWS credential is touched in demo mode.  The report is
labelled ``data_source="demo"`` and carries a synthetic-data notice in every
output format.
"""

from __future__ import annotations

from .models import (
    BucketScan,
    PolicyStatus,
    PublicAccessBlock,
    ScanError,
    ScanReport,
    utc_now,
)

DEMO_BUCKET_NAMES: tuple[str, ...] = (
    "demo-data-lake",
    "demo-public-site",
    "demo-restricted-archive",
)


def _demo_buckets() -> list[BucketScan]:
    return [
        BucketScan(
            name="demo-data-lake",
            region="eu-west-1",
            object_count=1_284,
            object_bytes=9_876_543_210,
            multipart_upload_count=3,
            multipart_bytes=17_825_792,
            current_version_count=1_284,
            current_version_bytes=9_876_543_210,
            noncurrent_version_count=12,
            noncurrent_version_bytes=2_097_152,
            delete_marker_count=0,
            lifecycle_configured=True,
            public_access_block=PublicAccessBlock(
                configured=True,
                block_public_acls=True,
                ignore_public_acls=True,
                block_public_policy=True,
                restrict_public_buckets=True,
            ),
            policy_status=PolicyStatus(status="private", is_public=False),
        ),
        BucketScan(
            name="demo-public-site",
            region="us-east-1",
            object_count=42,
            object_bytes=5_242_880,
            multipart_upload_count=0,
            multipart_bytes=0,
            current_version_count=42,
            current_version_bytes=5_242_880,
            noncurrent_version_count=7,
            noncurrent_version_bytes=734_003,
            delete_marker_count=3,
            lifecycle_configured=False,
            public_access_block=PublicAccessBlock(configured=False),
            policy_status=PolicyStatus(status="public", is_public=True),
        ),
        BucketScan(
            name="demo-restricted-archive",
            region="ap-southeast-2",
            object_count=None,
            object_bytes=None,
            multipart_upload_count=None,
            multipart_bytes=None,
            current_version_count=None,
            current_version_bytes=None,
            noncurrent_version_count=None,
            noncurrent_version_bytes=None,
            delete_marker_count=None,
            lifecycle_configured=None,
            public_access_block=None,
            policy_status=None,
            errors=[
                ScanError(
                    operation="list_objects_v2",
                    code="AccessDenied",
                    message="Access Denied (synthetic demo error)",
                ),
                ScanError(
                    operation="get_bucket_lifecycle_configuration",
                    code="AccessDenied",
                    message="Access Denied (synthetic demo error)",
                ),
            ],
        ),
    ]


def build_demo_report(bucket_name: str | None = None) -> ScanReport:
    """Return a synthetic report, optionally filtered to one demo bucket."""

    buckets = _demo_buckets()
    if bucket_name is not None:
        buckets = [bucket for bucket in buckets if bucket.name == bucket_name]
    return ScanReport(
        generated_at=utc_now(),
        data_source="demo",
        buckets=buckets,
        errors=[],
        profile=None,
    )
