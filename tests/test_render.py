"""Renderer tests, including mandatory HTML escaping."""

from __future__ import annotations

import csv
import io
import json
import re

from s3detective.models import (
    BucketScan,
    PolicyStatus,
    PublicAccessBlock,
    ScanError,
    ScanReport,
    utc_now,
)
from s3detective.render import (
    CSV_COLUMNS,
    human_bytes,
    render,
    render_csv,
    render_html,
    render_json,
    render_table,
)


def make_report(*, malicious: bool = False) -> ScanReport:
    if malicious:
        bucket = BucketScan(
            name='<script>alert("pwn")</script>',
            region="<b>region</b>",
            object_count=1,
            object_bytes=2,
            multipart_upload_count=0,
            multipart_bytes=0,
            current_version_count=1,
            current_version_bytes=2,
            noncurrent_version_count=0,
            noncurrent_version_bytes=0,
            delete_marker_count=0,
            lifecycle_configured=False,
            public_access_block=PublicAccessBlock(configured=False),
            policy_status=PolicyStatus(status="private", is_public=False),
            errors=[
                ScanError(
                    operation="list_objects_v2",
                    code="<img src=x onerror=alert(1)>",
                    message='quote " and & ampersand',
                )
            ],
        )
        return ScanReport(
            generated_at=utc_now(),
            data_source="aws",
            buckets=[bucket],
            profile='<svg/onload=alert(1)>',
        )

    return ScanReport(
        generated_at=utc_now(),
        data_source="demo",
        buckets=[
            BucketScan(name="demo-bucket"),
            BucketScan(
                name="demo-full",
                region="us-east-1",
                object_count=2,
                object_bytes=2048,
                multipart_upload_count=1,
                multipart_bytes=512,
                current_version_count=2,
                current_version_bytes=2048,
                noncurrent_version_count=1,
                noncurrent_version_bytes=256,
                delete_marker_count=1,
                lifecycle_configured=True,
                public_access_block=PublicAccessBlock(
                    configured=True,
                    block_public_acls=True,
                    ignore_public_acls=False,
                    block_public_policy=True,
                    restrict_public_buckets=False,
                ),
                policy_status=PolicyStatus(status="private", is_public=False),
            ),
        ],
    )


def test_html_escapes_every_external_string():
    output = render_html(make_report(malicious=True))

    assert "<script>alert" not in output
    assert "&lt;script&gt;alert(&quot;pwn&quot;)&lt;/script&gt;" in output
    assert "<b>region</b>" not in output
    assert "&lt;b&gt;region&lt;/b&gt;" in output
    assert "<img src=x onerror=alert(1)>" not in output
    assert "&lt;img src=x onerror=alert(1)&gt;" in output
    assert 'quote " and & ampersand' not in output
    assert 'quote &quot; and &amp; ampersand' in output
    assert "<svg/onload=alert(1)>" not in output
    assert "&lt;svg/onload=alert(1)&gt;" in output


def test_html_contains_metadata_units_and_limitations():
    output = render_html(make_report())

    assert output.startswith("<!DOCTYPE html>")
    assert "Generated (UTC):" in output
    assert re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", output)
    assert "Units: counts are listing entries" in output
    assert "SYNTHETIC DEMO DATA" in output
    assert "Limitations" in output
    assert "not a guarantee of privacy" in output
    assert "BlockPublicAcls=True" in output


def test_json_is_valid_labelled_and_keeps_unknowns_as_null():
    report = make_report()
    document = json.loads(render_json(report))

    assert document["tool"] == "s3detective"
    assert document["version"] == "0.1.0"
    assert document["demo"] is True
    assert document["data_source"] == "demo"
    assert "SYNTHETIC DEMO DATA" in document["notice"]
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", document["generated_at"]
    )
    assert "bytes" in document["units"]
    assert any("not from AWS billing" in item for item in document["limitations"])
    assert document["buckets"][0]["objects"]["count"] is None
    assert document["buckets"][0]["objects"]["bytes"] is None
    assert document["buckets"][0]["lifecycle_configured"] is None
    assert document["buckets"][0]["public_access_block"] is None
    assert document["buckets"][0]["policy_status"] is None


def test_table_renders_unknown_not_zero():
    table = render_table(make_report())
    object_lines = [
        line for line in table.splitlines() if "Objects (listing):" in line
    ]
    assert object_lines
    assert "unknown" in object_lines[0]
    assert "0" not in object_lines[0]
    assert "Limitations and notes:" in table
    assert "not a privacy guarantee" in table


def test_csv_is_parseable_and_quotes_external_values():
    report = make_report()
    report.buckets.append(
        BucketScan(
            name="comma,bucket",
            errors=[
                ScanError(
                    operation="list_parts",
                    code="AccessDenied",
                    message="line one\nline two",
                )
            ],
        )
    )

    raw = render_csv(report)
    data_lines = [line for line in raw.splitlines() if not line.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(data_lines)))
    rows = list(reader)
    header = rows[0]
    assert header == list(CSV_COLUMNS)
    by_bucket = {row[header.index("bucket")]: row for row in rows[1:]}

    empty = dict(zip(header, by_bucket["demo-bucket"]))
    assert empty["object_count"] == "unknown"
    assert empty["object_bytes"] == "unknown"
    assert empty["lifecycle_configured"] == "unknown"
    assert empty["data_source"] == "demo"

    comma = dict(zip(header, by_bucket["comma,bucket"]))
    assert comma["object_count"] == "unknown"
    assert "line one\nline two" in comma["errors"]
    assert "line one\nline two" in raw


def test_human_bytes_units():
    assert human_bytes(None) == "unknown"
    assert human_bytes(0) == "0 B"
    assert human_bytes(1023) == "1023 B"
    assert human_bytes(1024) == "1.00 KiB"
    assert human_bytes(5 * 1024 * 1024) == "5.00 MiB"
    assert human_bytes(3 * 1024**4) == "3.00 TiB"


def test_render_dispatch_rejects_unknown_format():
    try:
        render(make_report(), "xml")
    except ValueError as exc:
        assert "Unsupported format" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")
