"""Scanner tests using botocore Stubber with dummy credentials (no network)."""

from __future__ import annotations

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import NoCredentialsError
from botocore.stub import Stubber

from s3detective.scanner import (
    ALLOWED_OPERATIONS,
    FORBIDDEN_MUTATION_OPERATIONS,
    CredentialsError,
    S3Inspector,
    normalize_region,
)

BUCKET = "scan-bucket"


@pytest.mark.parametrize(
    ("constraint", "expected"),
    [
        (None, "us-east-1"),
        ("", "us-east-1"),
        ("US", "us-east-1"),
        ("EU", "eu-west-1"),
        ("ap-southeast-2", "ap-southeast-2"),
    ],
)
def test_normalize_region_aliases(constraint, expected):
    assert normalize_region(constraint) == expected


class RecordingFactory:
    def __init__(self, client):
        self.client = client
        self.regions: list[str | None] = []

    def __call__(self, region_name):
        self.regions.append(region_name)
        return self.client


def make_client():
    return boto3.client(
        "s3",
        region_name="us-east-1",
        aws_access_key_id="dummy-access-key",
        aws_secret_access_key="dummy-secret-key",
        aws_session_token="dummy-session-token",
        config=Config(retries={"max_attempts": 0, "mode": "standard"}),
    )


def add_empty_bucket_tail(stubber, bucket=BUCKET):
    """Add versions/uploads/lifecycle/PAB/policy responses for 'nothing'."""
    stubber.add_response(
        "list_object_versions",
        {"Versions": [], "DeleteMarkers": [], "IsTruncated": False},
        {"Bucket": bucket},
    )
    stubber.add_response(
        "list_multipart_uploads",
        {"Uploads": [], "IsTruncated": False},
        {"Bucket": bucket},
    )
    stubber.add_client_error(
        "get_bucket_lifecycle_configuration",
        service_error_code="NoSuchLifecycleConfiguration",
        service_message="The lifecycle configuration does not exist",
        http_status_code=404,
        expected_params={"Bucket": bucket},
    )
    stubber.add_client_error(
        "get_public_access_block",
        service_error_code="NoSuchPublicAccessBlockConfiguration",
        service_message="The public access block configuration was not found",
        http_status_code=404,
        expected_params={"Bucket": bucket},
    )
    stubber.add_client_error(
        "get_bucket_policy_status",
        service_error_code="NoSuchBucketPolicy",
        service_message="The bucket policy does not exist",
        http_status_code=404,
        expected_params={"Bucket": bucket},
    )


def run_scan(stubber, client, *, bucket=BUCKET, max_attempts=1, sleep=None):
    factory = RecordingFactory(client)
    inspector = S3Inspector(
        factory,
        max_attempts=max_attempts,
        sleep=sleep or (lambda _seconds: None),
    )
    with stubber:
        scan = inspector.scan_bucket(bucket)
    stubber.assert_no_pending_responses()
    return scan, factory


def test_scan_paginates_objects_multipart_parts_and_versions():
    client = make_client()
    stubber = Stubber(client)

    stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "eu-west-1"},
        {"Bucket": BUCKET},
    )
    stubber.add_response(
        "list_objects_v2",
        {
            "Contents": [{"Key": "a", "Size": 100}, {"Key": "b", "Size": 200}],
            "IsTruncated": True,
            "NextContinuationToken": "page-2",
        },
        {"Bucket": BUCKET},
    )
    stubber.add_response(
        "list_objects_v2",
        {"Contents": [{"Key": "c", "Size": 300}], "IsTruncated": False},
        {"Bucket": BUCKET, "ContinuationToken": "page-2"},
    )

    stubber.add_response(
        "list_object_versions",
        {
            "Versions": [
                {"Key": "a", "VersionId": "1", "IsLatest": True, "Size": 100},
                {"Key": "b", "VersionId": "1", "IsLatest": False, "Size": 50},
            ],
            "DeleteMarkers": [
                {"Key": "c", "VersionId": "dm-1", "IsLatest": False}
            ],
            "IsTruncated": True,
            "NextKeyMarker": "key-2",
            "NextVersionIdMarker": "ver-2",
        },
        {"Bucket": BUCKET},
    )
    stubber.add_response(
        "list_object_versions",
        {
            "Versions": [
                {"Key": "d", "VersionId": "1", "IsLatest": True, "Size": 300},
                {"Key": "e", "VersionId": "1", "IsLatest": False, "Size": 30},
                {"Key": "f", "VersionId": "1", "IsLatest": False, "Size": 20},
            ],
            "DeleteMarkers": [
                {"Key": "g", "VersionId": "dm-2", "IsLatest": True}
            ],
            "IsTruncated": False,
        },
        {
            "Bucket": BUCKET,
            "KeyMarker": "key-2",
            "VersionIdMarker": "ver-2",
        },
    )

    stubber.add_response(
        "list_multipart_uploads",
        {
            "Uploads": [
                {"Key": "big-1", "UploadId": "u1"},
                {"Key": "big-2", "UploadId": "u2"},
            ],
            "IsTruncated": True,
            "NextKeyMarker": "key-b",
            "NextUploadIdMarker": "up-b",
        },
        {"Bucket": BUCKET},
    )
    stubber.add_response(
        "list_multipart_uploads",
        {
            "Uploads": [{"Key": "big-3", "UploadId": "u3"}],
            "IsTruncated": False,
        },
        {
            "Bucket": BUCKET,
            "KeyMarker": "key-b",
            "UploadIdMarker": "up-b",
        },
    )
    stubber.add_response(
        "list_parts",
        {
            "Parts": [
                {"PartNumber": 1, "Size": 5},
                {"PartNumber": 2, "Size": 6},
            ],
            "IsTruncated": True,
            "NextPartNumberMarker": 2,
        },
        {"Bucket": BUCKET, "Key": "big-1", "UploadId": "u1"},
    )
    stubber.add_response(
        "list_parts",
        {"Parts": [{"PartNumber": 3, "Size": 7}], "IsTruncated": False},
        {
            "Bucket": BUCKET,
            "Key": "big-1",
            "UploadId": "u1",
            "PartNumberMarker": 2,
        },
    )
    stubber.add_response(
        "list_parts",
        {
            "Parts": [
                {"PartNumber": 1, "Size": 10},
                {"PartNumber": 2, "Size": 20},
            ],
            "IsTruncated": False,
        },
        {"Bucket": BUCKET, "Key": "big-2", "UploadId": "u2"},
    )
    stubber.add_response(
        "list_parts",
        {"Parts": [], "IsTruncated": False},
        {"Bucket": BUCKET, "Key": "big-3", "UploadId": "u3"},
    )

    stubber.add_response(
        "get_bucket_lifecycle_configuration",
        {"Rules": [{"ID": "expire", "Status": "Enabled", "Filter": {}}]},
        {"Bucket": BUCKET},
    )
    stubber.add_response(
        "get_public_access_block",
        {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        },
        {"Bucket": BUCKET},
    )
    stubber.add_response(
        "get_bucket_policy_status",
        {"PolicyStatus": {"IsPublic": False}},
        {"Bucket": BUCKET},
    )

    scan, factory = run_scan(stubber, client)

    assert scan.region == "eu-west-1"
    assert (scan.object_count, scan.object_bytes) == (3, 600)
    assert (scan.multipart_upload_count, scan.multipart_bytes) == (3, 48)
    assert (scan.current_version_count, scan.current_version_bytes) == (2, 400)
    assert (scan.noncurrent_version_count, scan.noncurrent_version_bytes) == (
        3,
        100,
    )
    assert scan.delete_marker_count == 2
    assert scan.lifecycle_configured is True
    assert scan.public_access_block is not None
    assert scan.public_access_block.configured is True
    assert scan.public_access_block.block_public_acls is True
    assert scan.policy_status is not None
    assert scan.policy_status.status == "private"
    assert scan.errors == []
    assert factory.regions == [None, "eu-west-1"]


def test_missing_lifecycle_pab_and_policy_are_configuration_signals():
    client = make_client()
    stubber = Stubber(client)

    stubber.add_response("get_bucket_location", {}, {"Bucket": BUCKET})
    stubber.add_response(
        "list_objects_v2",
        {"Contents": [], "IsTruncated": False},
        {"Bucket": BUCKET},
    )
    add_empty_bucket_tail(stubber)

    scan, factory = run_scan(stubber, client)

    assert scan.region == "us-east-1"
    assert (scan.object_count, scan.object_bytes) == (0, 0)
    assert (scan.multipart_upload_count, scan.multipart_bytes) == (0, 0)
    assert scan.lifecycle_configured is False
    assert scan.public_access_block is not None
    assert scan.public_access_block.configured is False
    assert scan.policy_status is not None
    assert scan.policy_status.status == "no-policy"
    assert scan.errors == []
    assert factory.regions == [None, "us-east-1"]


def test_access_denied_preserves_partial_results_and_unknowns():
    client = make_client()
    stubber = Stubber(client)

    stubber.add_response(
        "get_bucket_location",
        {"LocationConstraint": "ap-southeast-2"},
        {"Bucket": BUCKET},
    )
    stubber.add_response(
        "list_objects_v2",
        {
            "Contents": [{"Key": "visible", "Size": 4096}],
            "IsTruncated": False,
        },
        {"Bucket": BUCKET},
    )
    for operation in (
        "list_object_versions",
        "list_multipart_uploads",
        "get_bucket_lifecycle_configuration",
        "get_public_access_block",
        "get_bucket_policy_status",
    ):
        stubber.add_client_error(
            operation,
            service_error_code="AccessDenied",
            service_message="Access Denied",
            http_status_code=403,
            expected_params={"Bucket": BUCKET},
        )

    scan, _ = run_scan(stubber, client)

    assert scan.region == "ap-southeast-2"
    assert (scan.object_count, scan.object_bytes) == (1, 4096)
    assert scan.multipart_upload_count is None
    assert scan.multipart_bytes is None
    assert scan.current_version_count is None
    assert scan.current_version_bytes is None
    assert scan.noncurrent_version_count is None
    assert scan.noncurrent_version_bytes is None
    assert scan.delete_marker_count is None
    assert scan.lifecycle_configured is None
    assert scan.public_access_block is None
    assert scan.policy_status is None
    assert len(scan.errors) == 5
    assert {error.code for error in scan.errors} == {"AccessDenied"}
    assert {error.operation for error in scan.errors} == {
        "list_object_versions",
        "list_multipart_uploads",
        "get_bucket_lifecycle_configuration",
        "get_public_access_block",
        "get_bucket_policy_status",
    }


def test_denied_object_listing_is_unknown_not_zero():
    client = make_client()
    stubber = Stubber(client)

    stubber.add_response("get_bucket_location", {}, {"Bucket": BUCKET})
    stubber.add_client_error(
        "list_objects_v2",
        service_error_code="AccessDenied",
        service_message="Access Denied",
        http_status_code=403,
        expected_params={"Bucket": BUCKET},
    )
    add_empty_bucket_tail(stubber)

    scan, _ = run_scan(stubber, client)

    assert scan.object_count is None
    assert scan.object_bytes is None
    assert scan.multipart_upload_count == 0
    assert scan.current_version_count == 0
    assert scan.errors[0].operation == "list_objects_v2"
    assert scan.errors[0].code == "AccessDenied"


def test_throttling_is_retried():
    client = make_client()
    stubber = Stubber(client)

    stubber.add_response("get_bucket_location", {}, {"Bucket": BUCKET})
    stubber.add_client_error(
        "list_objects_v2",
        service_error_code="SlowDown",
        service_message="Please reduce your request rate",
        http_status_code=503,
        expected_params={"Bucket": BUCKET},
    )
    stubber.add_response(
        "list_objects_v2",
        {
            "Contents": [{"Key": "after-retry", "Size": 7}],
            "IsTruncated": False,
        },
        {"Bucket": BUCKET},
    )
    add_empty_bucket_tail(stubber)

    scan, _ = run_scan(stubber, client, max_attempts=2)

    assert (scan.object_count, scan.object_bytes) == (1, 7)
    assert scan.errors == []


def test_no_mutation_operation_is_called():
    assert ALLOWED_OPERATIONS.isdisjoint(FORBIDDEN_MUTATION_OPERATIONS)

    client = make_client()
    stubber = Stubber(client)
    recorded: list[str] = []

    class RecordingProxy:
        def __init__(self, wrapped):
            self._wrapped = wrapped

        def __getattr__(self, name):
            recorded.append(name)
            if name not in ALLOWED_OPERATIONS:
                raise AssertionError(f"Non-read-only operation attempted: {name}")
            return getattr(self._wrapped, name)

    proxy = RecordingProxy(client)
    factory = RecordingFactory(proxy)
    inspector = S3Inspector(factory, sleep=lambda _seconds: None)

    stubber.add_response("get_bucket_location", {}, {"Bucket": BUCKET})
    stubber.add_response(
        "list_objects_v2",
        {"Contents": [], "IsTruncated": False},
        {"Bucket": BUCKET},
    )
    add_empty_bucket_tail(stubber)

    with stubber:
        scan = inspector.scan_bucket(BUCKET)
    stubber.assert_no_pending_responses()

    assert scan.errors == []
    assert set(recorded) <= ALLOWED_OPERATIONS
    assert set(recorded) & FORBIDDEN_MUTATION_OPERATIONS == set()
    assert {
        "get_bucket_location",
        "list_objects_v2",
        "list_object_versions",
        "list_multipart_uploads",
        "get_bucket_lifecycle_configuration",
        "get_public_access_block",
        "get_bucket_policy_status",
    } <= set(recorded)

    with pytest.raises(RuntimeError, match="non-read-only"):
        inspector._call(object(), "delete_bucket", Bucket=BUCKET)


def test_scan_all_buckets_lists_and_sorts_buckets():
    client = make_client()
    stubber = Stubber(client)
    factory = RecordingFactory(client)
    inspector = S3Inspector(factory, sleep=lambda _seconds: None)

    stubber.add_response(
        "list_buckets",
        {
            "Buckets": [
                {"Name": "z-bucket"},
                {"Name": "a-bucket"},
            ]
        },
        {},
    )
    for name in ("a-bucket", "z-bucket"):
        stubber.add_response(
            "get_bucket_location", {}, {"Bucket": name}
        )
        stubber.add_response(
            "list_objects_v2",
            {"Contents": [], "IsTruncated": False},
            {"Bucket": name},
        )
        add_empty_bucket_tail(stubber, bucket=name)

    with stubber:
        report = inspector.scan_all_buckets()
    stubber.assert_no_pending_responses()

    assert report.data_source == "aws"
    assert report.demo is False
    assert [bucket.name for bucket in report.buckets] == ["a-bucket", "z-bucket"]
    assert all(bucket.errors == [] for bucket in report.buckets)
    assert factory.regions == [None, "us-east-1", "us-east-1"]


def test_audit_without_credentials_raises_credentials_error():
    class NoCredentialsClient:
        def get_bucket_location(self, **_kwargs):
            raise NoCredentialsError()

    inspector = S3Inspector(
        lambda _region: NoCredentialsClient(), sleep=lambda _seconds: None
    )

    with pytest.raises(CredentialsError, match="--demo"):
        inspector.scan_bucket(BUCKET)
