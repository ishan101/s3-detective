"""CLI demo tests: no credentials, no network, valid JSON and HTML output."""

from __future__ import annotations

import json
import re

import pytest

from s3detective import cli


def test_demo_scan_json_uses_no_aws_factory(monkeypatch, capsys):
    def explode(**_kwargs):
        raise AssertionError("demo mode must not build an AWS client")

    monkeypatch.setattr(cli, "build_client_factory", explode)

    exit_code = cli.main(["scan", "--demo", "--format", "json"])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.err == ""
    document = json.loads(captured.out)
    assert document["demo"] is True
    assert document["data_source"] == "demo"
    assert "SYNTHETIC DEMO DATA" in document["notice"]
    assert "no AWS account was contacted" in document["notice"]
    assert len(document["buckets"]) == 3
    names = {bucket["name"] for bucket in document["buckets"]}
    assert names == {
        "demo-data-lake",
        "demo-public-site",
        "demo-restricted-archive",
    }
    assert re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", document["generated_at"]
    )
    assert document["units"]["bytes"].startswith("bytes")
    assert len(document["limitations"]) >= 5

    restricted = next(
        bucket
        for bucket in document["buckets"]
        if bucket["name"] == "demo-restricted-archive"
    )
    assert restricted["objects"]["count"] is None
    assert restricted["errors"][0]["code"] == "AccessDenied"


def test_demo_scan_html_output_file(tmp_path, capsys):
    output = tmp_path / "nested" / "demo-report.html"
    exit_code = cli.main(
        [
            "scan",
            "--demo",
            "--format",
            "html",
            "--output",
            str(output),
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert output.exists()
    assert output.stat().st_size > 1000
    text = output.read_text(encoding="utf-8")
    assert text.startswith("<!DOCTYPE html>")
    assert text.rstrip().endswith("</html>")
    assert "SYNTHETIC DEMO DATA" in text
    assert "demo-data-lake" in text
    assert "Generated (UTC):" in text
    assert "Limitations" in text
    assert "wrote report" in captured.err
    assert captured.out == ""


def test_demo_audit_filters_to_one_bucket(capsys):
    exit_code = cli.main(
        ["audit", "--bucket", "demo-public-site", "--demo", "--format", "json"]
    )
    document = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert len(document["buckets"]) == 1
    assert document["buckets"][0]["name"] == "demo-public-site"
    assert document["buckets"][0]["policy_status"]["status"] == "public"


def test_demo_audit_unknown_bucket_returns_2(capsys):
    exit_code = cli.main(
        ["audit", "--bucket", "not-a-demo-bucket", "--demo", "--format", "json"]
    )
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "unknown demo bucket" in captured.err
    assert captured.out == ""


def test_demo_table_and_csv(capsys):
    assert cli.main(["scan", "--demo", "--format", "table"]) == 0
    table = capsys.readouterr().out
    assert "DEMO (synthetic)" in table
    assert "demo-restricted-archive" in table
    assert "Limitations and notes:" in table

    assert cli.main(["scan", "--demo", "--format", "csv"]) == 0
    csv_output = capsys.readouterr().out
    assert "# data_source: demo" in csv_output
    assert "demo-data-lake" in csv_output


def test_live_scan_requires_all_buckets_flag():
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["scan", "--format", "json"])
    assert excinfo.value.code == 2
