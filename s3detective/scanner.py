"""Read-only S3 inspection logic.

Only the operations in :data:`ALLOWED_OPERATIONS` may ever be called.  Every
call is routed through :meth:`S3Inspector._call`, which enforces that allowlist
at runtime.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from botocore.exceptions import BotoCoreError, ClientError

from .models import (
    BucketScan,
    PolicyStatus,
    PublicAccessBlock,
    ScanError,
    ScanReport,
    utc_now,
)

S3ClientFactory = Callable[[str | None], Any]

ALLOWED_OPERATIONS: frozenset[str] = frozenset(
    {
        "get_bucket_lifecycle_configuration",
        "get_bucket_location",
        "get_bucket_policy_status",
        "get_public_access_block",
        "list_buckets",
        "list_multipart_uploads",
        "list_object_versions",
        "list_objects_v2",
        "list_parts",
    }
)

#: API operations that would mutate state.  Kept as an explicit test fixture:
#: the scanner must never call any of these.
FORBIDDEN_MUTATION_OPERATIONS: frozenset[str] = frozenset(
    {
        "abort_multipart_upload",
        "complete_multipart_upload",
        "copy_object",
        "create_bucket",
        "create_multipart_upload",
        "delete_bucket",
        "delete_bucket_acl",
        "delete_bucket_cors",
        "delete_bucket_encryption",
        "delete_bucket_lifecycle",
        "delete_bucket_ownership_controls",
        "delete_bucket_policy",
        "delete_bucket_replication",
        "delete_bucket_tagging",
        "delete_bucket_website",
        "delete_object",
        "delete_objects",
        "delete_public_access_block",
        "put_bucket_acl",
        "put_bucket_cors",
        "put_bucket_encryption",
        "put_bucket_lifecycle",
        "put_bucket_lifecycle_configuration",
        "put_bucket_logging",
        "put_bucket_notification_configuration",
        "put_bucket_ownership_controls",
        "put_bucket_policy",
        "put_bucket_replication",
        "put_bucket_tagging",
        "put_bucket_versioning",
        "put_bucket_website",
        "put_object",
        "put_object_acl",
        "put_public_access_block",
        "restore_object",
        "upload_part",
        "upload_part_copy",
    }
)

THROTTLE_CODES: frozenset[str] = frozenset(
    {
        "BandwidthLimitExceeded",
        "RequestLimitExceeded",
        "SlowDown",
        "Throttling",
        "ThrottlingException",
        "TooManyRequestsException",
    }
)

_CREDENTIAL_CODES: frozenset[str] = frozenset(
    {
        "AccessDenied",
        "AccountProblem",
        "ExpiredToken",
        "InvalidAccessKeyId",
        "InvalidToken",
        "SignatureDoesNotMatch",
        "TokenRefreshRequired",
        "UnrecognizedClientException",
    }
)


class S3DetectiveError(RuntimeError):
    """Fatal, user-facing error (e.g. the account-level bucket list failed)."""


class CredentialsError(S3DetectiveError):
    """Raised when AWS credentials are missing or unusable."""


def normalize_region(location_constraint: str | None) -> str:
    """Translate a GetBucketLocation value into a boto3 region name."""

    if location_constraint in (None, "", "US"):
        return "us-east-1"
    if location_constraint == "EU":
        return "eu-west-1"
    return location_constraint


def _is_credentials_error(exc: BaseException) -> bool:
    if isinstance(exc, ClientError):
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code in _CREDENTIAL_CODES:
            return True
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return status in (401, 403)
    name = type(exc).__name__
    return name in {
        "CredentialRetrievalError",
        "NoCredentialsError",
        "PartialCredentialsError",
        "SSOTokenLoadError",
        "TokenRetrievalError",
        "UnauthorizedSSOTokenError",
    }


_MISSING_CREDENTIAL_TYPES: frozenset[str] = frozenset(
    {
        "CredentialRetrievalError",
        "NoCredentialsError",
        "PartialCredentialsError",
        "SSOTokenLoadError",
        "TokenRetrievalError",
        "UnauthorizedSSOTokenError",
    }
)


def _is_missing_credentials(exc: BaseException) -> bool:
    return type(exc).__name__ in _MISSING_CREDENTIAL_TYPES


def _error_code(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code") or "ClientError")
    return type(exc).__name__


def _error_message(exc: BaseException) -> str:
    if isinstance(exc, ClientError):
        error = exc.response.get("Error", {})
        message = error.get("Message") or str(exc)
    else:
        message = str(exc)
    message = " ".join(str(message).split())
    return message[:500]


class S3Inspector:
    """Inspect buckets using an injectable S3 client factory.

    ``client_factory(region_name)`` must return a boto3 S3 client.  Tests
    inject a factory that returns Stubber-backed clients with dummy
    credentials, so no network calls are made.
    """

    def __init__(
        self,
        client_factory: S3ClientFactory,
        *,
        sleep: Callable[[float], None] = time.sleep,
        max_attempts: int = 4,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        self._client_factory = client_factory
        self._sleep = sleep
        self._max_attempts = max_attempts

    # ------------------------------------------------------------------
    # Public entry points
    # ------------------------------------------------------------------
    def scan_all_buckets(self) -> ScanReport:
        """List every bucket in the account and inspect each one."""

        base_client = self._client_factory(None)
        try:
            response = self._call(base_client, "list_buckets")
        except (ClientError, BotoCoreError) as exc:
            if _is_credentials_error(exc):
                raise CredentialsError(
                    "AWS credentials are missing or unusable. Configure a "
                    "profile/role with read-only S3 permissions, or run with "
                    "--demo."
                ) from exc
            raise S3DetectiveError(
                f"Unable to list buckets: {_error_code(exc)}: {_error_message(exc)}"
            ) from exc

        names = sorted(
            bucket["Name"]
            for bucket in response.get("Buckets", [])
            if bucket.get("Name")
        )
        buckets = [
            self.scan_bucket(name, base_client=base_client) for name in names
        ]
        return ScanReport(generated_at=utc_now(), data_source="aws", buckets=buckets)

    def scan_bucket(
        self, name: str, *, base_client: Any | None = None
    ) -> BucketScan:
        """Inspect a single bucket, preserving partial results on failure."""

        scan = BucketScan(name=name)
        base = base_client if base_client is not None else self._client_factory(None)

        scan.region = self._resolve_region(base, scan)
        client = self._client_factory(scan.region)

        try:
            scan.object_count, scan.object_bytes = self._collect_objects(client, name)
        except (ClientError, BotoCoreError) as exc:
            scan.errors.append(self._scan_error("list_objects_v2", exc))

        try:
            versions = self._collect_versions(client, name)
        except (ClientError, BotoCoreError) as exc:
            scan.errors.append(self._scan_error("list_object_versions", exc))
        else:
            (
                scan.current_version_count,
                scan.current_version_bytes,
                scan.noncurrent_version_count,
                scan.noncurrent_version_bytes,
                scan.delete_marker_count,
            ) = versions

        self._inspect_multipart_uploads(client, name, scan)
        self._inspect_lifecycle(client, name, scan)
        self._inspect_public_access_block(client, name, scan)
        self._inspect_policy_status(client, name, scan)

        return scan

    # ------------------------------------------------------------------
    # Per-signal collectors
    # ------------------------------------------------------------------
    def _resolve_region(self, client: Any, scan: BucketScan) -> str | None:
        try:
            response = self._call(client, "get_bucket_location", Bucket=scan.name)
        except (ClientError, BotoCoreError) as exc:
            if _is_missing_credentials(exc):
                raise CredentialsError(
                    "AWS credentials are missing or unusable. Configure a "
                    "profile/role with read-only S3 permissions, or run with "
                    "--demo."
                ) from exc
            scan.errors.append(self._scan_error("get_bucket_location", exc))
            return None
        return normalize_region(response.get("LocationConstraint"))

    def _collect_objects(self, client: Any, bucket: str) -> tuple[int, int]:
        kwargs: dict[str, Any] = {"Bucket": bucket}
        count = 0
        total_bytes = 0
        while True:
            response = self._call(client, "list_objects_v2", **kwargs)
            for item in response.get("Contents", []) or []:
                count += 1
                total_bytes += int(item.get("Size") or 0)
            token = response.get("NextContinuationToken")
            if not response.get("IsTruncated") or not token:
                break
            kwargs["ContinuationToken"] = token
        return count, total_bytes

    def _collect_versions(
        self, client: Any, bucket: str
    ) -> tuple[int, int, int, int, int]:
        kwargs: dict[str, Any] = {"Bucket": bucket}
        current_count = 0
        current_bytes = 0
        noncurrent_count = 0
        noncurrent_bytes = 0
        delete_markers = 0

        while True:
            response = self._call(client, "list_object_versions", **kwargs)
            for version in response.get("Versions", []) or []:
                size = int(version.get("Size") or 0)
                if version.get("IsLatest"):
                    current_count += 1
                    current_bytes += size
                else:
                    noncurrent_count += 1
                    noncurrent_bytes += size
            delete_markers += len(response.get("DeleteMarkers", []) or [])

            key_marker = response.get("NextKeyMarker")
            version_marker = response.get("NextVersionIdMarker")
            if not response.get("IsTruncated") or not key_marker:
                break
            kwargs["KeyMarker"] = key_marker
            if version_marker:
                kwargs["VersionIdMarker"] = version_marker

        return (
            current_count,
            current_bytes,
            noncurrent_count,
            noncurrent_bytes,
            delete_markers,
        )

    def _inspect_multipart_uploads(
        self, client: Any, bucket: str, scan: BucketScan
    ) -> None:
        try:
            uploads = self._collect_uploads(client, bucket)
        except (ClientError, BotoCoreError) as exc:
            scan.errors.append(self._scan_error("list_multipart_uploads", exc))
            return

        scan.multipart_upload_count = len(uploads)
        total_bytes = 0
        bytes_known = True
        for key, upload_id in uploads:
            try:
                total_bytes += self._sum_parts(client, bucket, key, upload_id)
            except (ClientError, BotoCoreError) as exc:
                bytes_known = False
                scan.errors.append(self._scan_error("list_parts", exc))
        scan.multipart_bytes = total_bytes if bytes_known else None

    def _collect_uploads(self, client: Any, bucket: str) -> list[tuple[str, str]]:
        kwargs: dict[str, Any] = {"Bucket": bucket}
        uploads: list[tuple[str, str]] = []
        while True:
            response = self._call(client, "list_multipart_uploads", **kwargs)
            for upload in response.get("Uploads", []) or []:
                key = upload.get("Key")
                upload_id = upload.get("UploadId")
                if key is not None and upload_id is not None:
                    uploads.append((key, upload_id))
            key_marker = response.get("NextKeyMarker")
            upload_id_marker = response.get("NextUploadIdMarker")
            if not response.get("IsTruncated") or not key_marker:
                break
            kwargs["KeyMarker"] = key_marker
            if upload_id_marker:
                kwargs["UploadIdMarker"] = upload_id_marker
        return uploads

    def _sum_parts(
        self, client: Any, bucket: str, key: str, upload_id: str
    ) -> int:
        kwargs: dict[str, Any] = {
            "Bucket": bucket,
            "Key": key,
            "UploadId": upload_id,
        }
        total_bytes = 0
        while True:
            response = self._call(client, "list_parts", **kwargs)
            for part in response.get("Parts", []) or []:
                total_bytes += int(part.get("Size") or 0)
            marker = response.get("NextPartNumberMarker")
            if not response.get("IsTruncated") or marker is None:
                break
            kwargs["PartNumberMarker"] = int(marker)
        return total_bytes

    def _inspect_lifecycle(
        self, client: Any, bucket: str, scan: BucketScan
    ) -> None:
        try:
            self._call(
                client, "get_bucket_lifecycle_configuration", Bucket=bucket
            )
        except ClientError as exc:
            if _error_code(exc) == "NoSuchLifecycleConfiguration":
                scan.lifecycle_configured = False
            else:
                scan.errors.append(
                    self._scan_error(
                        "get_bucket_lifecycle_configuration", exc
                    )
                )
        except BotoCoreError as exc:
            scan.errors.append(
                self._scan_error("get_bucket_lifecycle_configuration", exc)
            )
        else:
            scan.lifecycle_configured = True

    def _inspect_public_access_block(
        self, client: Any, bucket: str, scan: BucketScan
    ) -> None:
        try:
            response = self._call(
                client, "get_public_access_block", Bucket=bucket
            )
        except ClientError as exc:
            if _error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
                scan.public_access_block = PublicAccessBlock(configured=False)
            else:
                scan.errors.append(
                    self._scan_error("get_public_access_block", exc)
                )
        except BotoCoreError as exc:
            scan.errors.append(self._scan_error("get_public_access_block", exc))
        else:
            config = response.get("PublicAccessBlockConfiguration", {}) or {}
            scan.public_access_block = PublicAccessBlock(
                configured=True,
                block_public_acls=_optional_bool(config.get("BlockPublicAcls")),
                ignore_public_acls=_optional_bool(config.get("IgnorePublicAcls")),
                block_public_policy=_optional_bool(
                    config.get("BlockPublicPolicy")
                ),
                restrict_public_buckets=_optional_bool(
                    config.get("RestrictPublicBuckets")
                ),
            )

    def _inspect_policy_status(
        self, client: Any, bucket: str, scan: BucketScan
    ) -> None:
        try:
            response = self._call(
                client, "get_bucket_policy_status", Bucket=bucket
            )
        except ClientError as exc:
            if _error_code(exc) == "NoSuchBucketPolicy":
                scan.policy_status = PolicyStatus(status="no-policy")
            else:
                scan.errors.append(
                    self._scan_error("get_bucket_policy_status", exc)
                )
        except BotoCoreError as exc:
            scan.errors.append(
                self._scan_error("get_bucket_policy_status", exc)
            )
        else:
            status = response.get("PolicyStatus", {}) or {}
            is_public = _optional_bool(status.get("IsPublic"))
            scan.policy_status = PolicyStatus(
                status=(
                    "unknown"
                    if is_public is None
                    else ("public" if is_public else "private")
                ),
                is_public=is_public,
            )

    # ------------------------------------------------------------------
    # Guarded API invocation
    # ------------------------------------------------------------------
    def _call(self, client: Any, operation: str, **kwargs: Any) -> Any:
        if operation not in ALLOWED_OPERATIONS:
            raise RuntimeError(
                f"Refusing non-read-only S3 operation: {operation}"
            )

        attempt = 0
        while True:
            try:
                return getattr(client, operation)(**kwargs)
            except ClientError as exc:
                if (
                    _error_code(exc) in THROTTLE_CODES
                    and attempt < self._max_attempts - 1
                ):
                    attempt += 1
                    self._sleep(min(2**attempt, 8))
                    continue
                raise

    @staticmethod
    def _scan_error(operation: str, exc: BaseException) -> ScanError:
        return ScanError(
            operation=operation,
            code=_error_code(exc),
            message=_error_message(exc),
        )


def _optional_bool(value: Any) -> bool | None:
    if value is None:
        return None
    return bool(value)
