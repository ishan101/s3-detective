"""Typed report schema for s3-detective.

Every optional metric uses ``None`` to mean *unknown*.  ``None`` is never
coerced to zero: an AccessDenied response must stay visibly unknown.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from . import __version__

DEMO_NOTICE = (
    "SYNTHETIC DEMO DATA - no AWS account was contacted and every value is "
    "fabricated for demonstration."
)

LIVE_NOTICE = (
    "Live AWS read-only inspection. Counts and byte totals come from S3 "
    "listing APIs, not from AWS billing or storage-inventory metrics."
)

LIMITATIONS: tuple[str, ...] = (
    "Object counts and byte totals are derived from paginated listing calls "
    "(ListObjectsV2/ListObjectVersions/ListParts), not from AWS billing, "
    "CloudWatch storage metrics, or S3 Inventory. They can be slow or "
    "expensive on large buckets.",
    "Listing scans are point-in-time approximations. Objects written or "
    "deleted during a scan can cause small inconsistencies and eventual "
    "consistency effects.",
    "No object bodies are downloaded. Encryption, object tags, and per-object "
    "ACLs are not inspected.",
    "Public-access-block and bucket-policy-status values are configuration "
    "signals only. They are not a guarantee that a bucket or its objects are "
    "private; IAM policies, bucket policies, ACLs, and object ownership also "
    "matter.",
    "An AccessDenied or throttling failure is reported as 'unknown' for that "
    "metric. Existing partial results for the bucket are preserved in the "
    "errors list.",
    "Values depend on the permissions of the caller. A caller without "
    "read-only inspection permissions will see unknowns, not zeros.",
    "AWS charges for LIST requests. A listing scan of a large bucket can "
    "generate many billable requests.",
)

UNITS: dict[str, str] = {
    "bytes": "bytes; human-readable renderings use 1024-based units",
    "counts": "individual objects, versions, delete markers, or uploads",
}


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""

    return datetime.now(timezone.utc)


def utc_timestamp(value: datetime | None = None) -> str:
    """Format a datetime as an ISO-8601 UTC timestamp ending in ``Z``."""

    moment = value or utc_now()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class ScanError:
    """A non-fatal error captured while inspecting one bucket or the account."""

    operation: str
    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "operation": self.operation,
            "code": self.code,
            "message": self.message,
        }


@dataclass
class PublicAccessBlock:
    """Public-access-block configuration signal.

    ``configured=False`` means S3 reported ``NoSuchPublicAccessBlockConfiguration``.
    An absent ``PublicAccessBlock`` object on a bucket means the value is unknown.
    """

    configured: bool
    block_public_acls: bool | None = None
    ignore_public_acls: bool | None = None
    block_public_policy: bool | None = None
    restrict_public_buckets: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "configured": self.configured,
            "block_public_acls": self.block_public_acls,
            "ignore_public_acls": self.ignore_public_acls,
            "block_public_policy": self.block_public_policy,
            "restrict_public_buckets": self.restrict_public_buckets,
        }


@dataclass
class PolicyStatus:
    """Bucket policy status signal.

    ``status`` is one of ``public``, ``private``, ``no-policy``, or ``unknown``.
    """

    status: str
    is_public: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status, "is_public": self.is_public}


@dataclass
class BucketScan:
    """All metrics collected for a single bucket.

    Any ``None`` metric is unknown (usually because of AccessDenied or a
    non-fatal API failure), not zero.
    """

    name: str
    region: str | None = None
    object_count: int | None = None
    object_bytes: int | None = None
    multipart_upload_count: int | None = None
    multipart_bytes: int | None = None
    current_version_count: int | None = None
    current_version_bytes: int | None = None
    noncurrent_version_count: int | None = None
    noncurrent_version_bytes: int | None = None
    delete_marker_count: int | None = None
    lifecycle_configured: bool | None = None
    public_access_block: PublicAccessBlock | None = None
    policy_status: PolicyStatus | None = None
    errors: list[ScanError] = field(default_factory=list)

    @property
    def has_errors(self) -> bool:
        return bool(self.errors)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "region": self.region,
            "objects": {"count": self.object_count, "bytes": self.object_bytes},
            "multipart_uploads": {
                "count": self.multipart_upload_count,
                "bytes": self.multipart_bytes,
            },
            "versions": {
                "current": {
                    "count": self.current_version_count,
                    "bytes": self.current_version_bytes,
                },
                "noncurrent": {
                    "count": self.noncurrent_version_count,
                    "bytes": self.noncurrent_version_bytes,
                },
                "delete_markers": self.delete_marker_count,
            },
            "lifecycle_configured": self.lifecycle_configured,
            "public_access_block": (
                self.public_access_block.to_dict()
                if self.public_access_block is not None
                else None
            ),
            "policy_status": (
                self.policy_status.to_dict()
                if self.policy_status is not None
                else None
            ),
            "errors": [error.to_dict() for error in self.errors],
        }


@dataclass
class ScanReport:
    """Top-level report for one scan or audit invocation."""

    generated_at: datetime
    data_source: str
    buckets: list[BucketScan] = field(default_factory=list)
    errors: list[ScanError] = field(default_factory=list)
    profile: str | None = None
    version: str = __version__

    @property
    def demo(self) -> bool:
        return self.data_source == "demo"

    @property
    def notice(self) -> str:
        return DEMO_NOTICE if self.demo else LIVE_NOTICE

    @property
    def total_errors(self) -> int:
        return len(self.errors) + sum(len(bucket.errors) for bucket in self.buckets)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "s3detective",
            "version": self.version,
            "generated_at": utc_timestamp(self.generated_at),
            "data_source": self.data_source,
            "demo": self.demo,
            "notice": self.notice,
            "profile": self.profile,
            "units": dict(UNITS),
            "limitations": list(LIMITATIONS),
            "buckets": [bucket.to_dict() for bucket in self.buckets],
            "errors": [error.to_dict() for error in self.errors],
        }
