"""Output renderers for table, JSON, CSV, and HTML reports."""

from __future__ import annotations

import csv
import html
import io
import json
from typing import Any

from .models import (
    LIMITATIONS,
    BucketScan,
    PublicAccessBlock,
    ScanReport,
    utc_timestamp,
)

FORMATS: tuple[str, ...] = ("table", "json", "csv", "html")

_UNKNOWN = "unknown"


def _e(value: Any) -> str:
    """HTML-escape every external string before interpolation."""

    return html.escape(str(value), quote=True)


def human_bytes(value: int | None) -> str:
    """Render bytes with 1024-based units, or ``unknown``."""

    if value is None:
        return _UNKNOWN
    units = ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB")
    amount = float(value)
    for unit in units:
        if abs(amount) < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(amount)} B"
            return f"{amount:.2f} {unit}"
        amount /= 1024
    return f"{value} B"


def _count(value: int | None) -> str:
    return _UNKNOWN if value is None else f"{value:,}"


def _optional_bool_label(
    value: bool | None, true_label: str, false_label: str
) -> str:
    if value is None:
        return _UNKNOWN
    return true_label if value else false_label


def _lifecycle_label(value: bool | None) -> str:
    return _optional_bool_label(value, "configured", "not configured")


def _pab_label(pab: PublicAccessBlock | None) -> str:
    if pab is None:
        return _UNKNOWN
    return _optional_bool_label(
        pab.configured, "configured", "not configured"
    )


def _pab_details(pab: PublicAccessBlock | None) -> str:
    if pab is None:
        return _UNKNOWN
    if not pab.configured:
        return "no PublicAccessBlockConfiguration returned by S3"
    names = (
        ("BlockPublicAcls", pab.block_public_acls),
        ("IgnorePublicAcls", pab.ignore_public_acls),
        ("BlockPublicPolicy", pab.block_public_policy),
        ("RestrictPublicBuckets", pab.restrict_public_buckets),
    )
    return ", ".join(
        f"{name}={_unknown_bool_text(value)}" for name, value in names
    )


def _unknown_bool_text(value: bool | None) -> str:
    return _UNKNOWN if value is None else ("True" if value else "False")


def _policy_label(scan: BucketScan) -> str:
    if scan.policy_status is None:
        return _UNKNOWN
    return scan.policy_status.status


def _error_text(scan: BucketScan) -> str:
    if not scan.errors:
        return "none"
    return "; ".join(
        f"{error.operation}: {error.code}: {error.message}"
        for error in scan.errors
    )


# ----------------------------------------------------------------------
# Table
# ----------------------------------------------------------------------
def render_table(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append(f"s3-detective {report.version} - read-only AWS S3 inspection")
    lines.append(f"Generated (UTC): {utc_timestamp(report.generated_at)}")
    lines.append(
        "Data source: "
        + ("DEMO (synthetic)" if report.demo else "AWS")
        + (f" | profile: {report.profile}" if report.profile else "")
    )
    lines.append(f"Notice: {report.notice}")
    lines.append(
        "Units: counts are listing entries; bytes are raw bytes "
        "(1024-based units in the text)."
    )

    if report.errors:
        lines.append("Account-level errors:")
        for error in report.errors:
            lines.append(
                f"  - {error.operation}: {error.code}: {error.message}"
            )

    lines.append(
        f"Buckets: {len(report.buckets)} | errors: {report.total_errors}"
    )
    lines.append("")

    for scan in report.buckets:
        lines.append(f"Bucket: {scan.name}")
        lines.append(f"  Region:                    {scan.region or _UNKNOWN}")
        lines.append(
            f"  Objects (listing):         {_count(scan.object_count)}"
        )
        lines.append(
            f"  Object bytes (listing):    {human_bytes(scan.object_bytes)}"
        )
        lines.append(
            "  Incomplete multipart:      "
            f"{_count(scan.multipart_upload_count)} upload(s), "
            f"{human_bytes(scan.multipart_bytes)} uploaded"
        )
        lines.append(
            "  Current versions:          "
            f"{_count(scan.current_version_count)} "
            f"({human_bytes(scan.current_version_bytes)})"
        )
        lines.append(
            "  Noncurrent versions:       "
            f"{_count(scan.noncurrent_version_count)} "
            f"({human_bytes(scan.noncurrent_version_bytes)})"
        )
        lines.append(
            f"  Delete markers:            {_count(scan.delete_marker_count)}"
        )
        lines.append(
            "  Lifecycle configuration:   "
            f"{_lifecycle_label(scan.lifecycle_configured)}"
        )
        lines.append(
            "  Public access block:       "
            f"{_pab_label(scan.public_access_block)}"
        )
        lines.append(f"    Settings:                {_pab_details(scan.public_access_block)}")
        lines.append(
            f"  Bucket policy status:      {_policy_label(scan)}"
        )
        lines.append(
            f"  Errors:                    {len(scan.errors)}"
        )
        for error in scan.errors:
            lines.append(
                f"    - {error.operation}: {error.code}: {error.message}"
            )
        lines.append("")

    lines.append("Limitations and notes:")
    for note in LIMITATIONS:
        lines.append(f"  - {note}")
    lines.append("")
    lines.append(
        "Public-access-block and policy-status values are configuration "
        "signals, not a privacy guarantee."
    )
    return "\n".join(lines)


# ----------------------------------------------------------------------
# JSON
# ----------------------------------------------------------------------
def render_json(report: ScanReport) -> str:
    return json.dumps(
        report.to_dict(), indent=2, ensure_ascii=False, sort_keys=False
    )


# ----------------------------------------------------------------------
# CSV
# ----------------------------------------------------------------------
CSV_COLUMNS: tuple[str, ...] = (
    "scan_timestamp_utc",
    "data_source",
    "bucket",
    "region",
    "object_count",
    "object_bytes",
    "multipart_upload_count",
    "multipart_upload_bytes",
    "current_version_count",
    "current_version_bytes",
    "noncurrent_version_count",
    "noncurrent_version_bytes",
    "delete_marker_count",
    "lifecycle_configured",
    "public_access_block_configured",
    "block_public_acls",
    "ignore_public_acls",
    "block_public_policy",
    "restrict_public_buckets",
    "policy_status",
    "errors",
)


def _csv_cell(value: Any) -> str:
    if value is None:
        return _UNKNOWN
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def render_csv(report: ScanReport) -> str:
    timestamp = utc_timestamp(report.generated_at)
    buffer = io.StringIO()
    buffer.write(f"# s3-detective {report.version}\n")
    buffer.write(f"# generated_at_utc: {timestamp}\n")
    buffer.write(f"# data_source: {report.data_source}\n")
    buffer.write(f"# notice: {report.notice}\n")
    buffer.write("# units: counts are listing entries; bytes are raw bytes\n")
    buffer.write("# limitations:\n")
    for note in LIMITATIONS:
        buffer.write(f"#   - {note}\n")

    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for scan in report.buckets:
        pab = scan.public_access_block
        writer.writerow(
            [
                timestamp,
                report.data_source,
                scan.name,
                _csv_cell(scan.region),
                _csv_cell(scan.object_count),
                _csv_cell(scan.object_bytes),
                _csv_cell(scan.multipart_upload_count),
                _csv_cell(scan.multipart_bytes),
                _csv_cell(scan.current_version_count),
                _csv_cell(scan.current_version_bytes),
                _csv_cell(scan.noncurrent_version_count),
                _csv_cell(scan.noncurrent_version_bytes),
                _csv_cell(scan.delete_marker_count),
                _csv_cell(scan.lifecycle_configured),
                _csv_cell(pab.configured if pab is not None else None),
                _csv_cell(pab.block_public_acls if pab is not None else None),
                _csv_cell(pab.ignore_public_acls if pab is not None else None),
                _csv_cell(pab.block_public_policy if pab is not None else None),
                _csv_cell(
                    pab.restrict_public_buckets if pab is not None else None
                ),
                _csv_cell(_policy_label(scan)),
                _error_text(scan),
            ]
        )
    return buffer.getvalue()


# ----------------------------------------------------------------------
# HTML
# ----------------------------------------------------------------------
_HTML_CSS = """
:root {
  color-scheme: light dark;
  --bg: #f7f8fa;
  --panel: #ffffff;
  --ink: #1d2430;
  --muted: #5b6675;
  --line: #d9dee6;
  --accent: #0b6bcb;
  --warn: #8a5a00;
  --warn-bg: #fff4d6;
  --bad: #a61b1b;
  --bad-bg: #fdecec;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #12161c;
    --panel: #1a2028;
    --ink: #e8edf4;
    --muted: #9aa6b5;
    --line: #2c3541;
    --accent: #6bb0ff;
    --warn: #ffd479;
    --warn-bg: #3a2f12;
    --bad: #ff9b9b;
    --bad-bg: #3a1b1b;
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem 1rem;
  background: var(--bg);
  color: var(--ink);
  font: 15px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
main { max-width: 1280px; margin: 0 auto; }
h1 { margin: 0 0 0.25rem; font-size: 1.6rem; }
h2 { margin: 2rem 0 0.75rem; font-size: 1.15rem; }
.sub, .meta { color: var(--muted); margin: 0.2rem 0; }
.banner {
  margin: 1rem 0;
  padding: 0.8rem 1rem;
  border-radius: 6px;
  background: var(--warn-bg);
  color: var(--warn);
  font-weight: 600;
}
.panel {
  background: var(--panel);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 1rem;
  overflow-x: auto;
}
table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
th, td {
  text-align: left;
  padding: 0.5rem 0.55rem;
  border-bottom: 1px solid var(--line);
  vertical-align: top;
  white-space: nowrap;
}
th { color: var(--muted); font-weight: 600; }
td.wrap { white-space: normal; min-width: 16rem; }
.unknown { color: var(--muted); font-style: italic; }
.bad { color: var(--bad); font-weight: 600; }
.ok { color: var(--accent); }
ul { margin: 0.4rem 0 0; padding-left: 1.3rem; }
li { margin: 0.35rem 0; }
.error-table td { white-space: normal; }
footer { margin-top: 2rem; color: var(--muted); font-size: 0.82rem; }
"""


def _html_cell(value: Any) -> str:
    if value is None:
        return '<span class="unknown">unknown</span>'
    return _e(value)


def _html_status(value: bool | None, true_label: str, false_label: str) -> str:
    if value is None:
        return '<span class="unknown">unknown</span>'
    css = "ok" if value else "bad"
    label = true_label if value else false_label
    return f'<span class="{css}">{_e(label)}</span>'


def _html_pab_cell(pab: PublicAccessBlock | None) -> str:
    if pab is None:
        return '<span class="unknown">unknown</span>'
    if not pab.configured:
        return '<span class="bad">not configured</span>'
    details = (
        f"BlockPublicAcls={_unknown_bool_text(pab.block_public_acls)}, "
        f"IgnorePublicAcls={_unknown_bool_text(pab.ignore_public_acls)}, "
        f"BlockPublicPolicy={_unknown_bool_text(pab.block_public_policy)}, "
        f"RestrictPublicBuckets={_unknown_bool_text(pab.restrict_public_buckets)}"
    )
    return (
        '<span class="ok">configured</span>'
        f'<br><span class="unknown">{_e(details)}</span>'
    )


def render_html(report: ScanReport) -> str:
    timestamp = utc_timestamp(report.generated_at)
    rows: list[str] = []
    for scan in report.buckets:
        error_cell = (
            '<span class="unknown">none</span>'
            if not scan.errors
            else f'<span class="bad">{len(scan.errors)} error(s)</span>'
        )
        rows.append(
            "<tr>"
            f"<td><strong>{_e(scan.name)}</strong></td>"
            f"<td>{_html_cell(scan.region)}</td>"
            f"<td>{_html_cell(scan.object_count)}</td>"
            f"<td>{_e(human_bytes(scan.object_bytes))}</td>"
            f"<td>{_html_cell(scan.multipart_upload_count)}</td>"
            f"<td>{_e(human_bytes(scan.multipart_bytes))}</td>"
            f"<td>{_html_cell(scan.current_version_count)}</td>"
            f"<td>{_e(human_bytes(scan.current_version_bytes))}</td>"
            f"<td>{_html_cell(scan.noncurrent_version_count)}</td>"
            f"<td>{_e(human_bytes(scan.noncurrent_version_bytes))}</td>"
            f"<td>{_html_cell(scan.delete_marker_count)}</td>"
            f"<td>{_html_status(scan.lifecycle_configured, 'configured', 'not configured')}</td>"
            f"<td>{_html_pab_cell(scan.public_access_block)}</td>"
            f"<td>{_html_cell(_policy_label(scan))}</td>"
            f"<td>{error_cell}</td>"
            "</tr>"
        )

    error_rows: list[str] = []
    for error in report.errors:
        error_rows.append(
            "<tr>"
            "<td>(account)</td>"
            f"<td>{_e(error.operation)}</td>"
            f"<td>{_e(error.code)}</td>"
            f"<td>{_e(error.message)}</td>"
            "</tr>"
        )
    for scan in report.buckets:
        for error in scan.errors:
            error_rows.append(
                "<tr>"
                f"<td>{_e(scan.name)}</td>"
                f"<td>{_e(error.operation)}</td>"
                f"<td>{_e(error.code)}</td>"
                f"<td>{_e(error.message)}</td>"
                "</tr>"
            )
    if not error_rows:
        error_rows.append(
            '<tr><td colspan="4"><span class="unknown">'
            "No errors captured.</span></td></tr>"
        )

    limitation_items = "".join(
        f"<li>{_e(note)}</li>" for note in LIMITATIONS
    )
    banner = (
        f'<div class="banner">DEMO / SYNTHETIC: {_e(report.notice)}</div>'
        if report.demo
        else f'<div class="banner">LIVE DATA: {_e(report.notice)}</div>'
    )
    profile_line = (
        f"<p class=\"meta\">Profile: {_e(report.profile)}</p>"
        if report.profile
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>s3-detective report</title>
<style>{_HTML_CSS}</style>
</head>
<body>
<main>
<h1>s3-detective {_e(report.version)}</h1>
<p class="sub">Read-only AWS S3 inspection report</p>
<p class="meta">Generated (UTC): {_e(timestamp)}</p>
<p class="meta">Data source: {_e(report.data_source)}</p>
<p class="meta">Units: counts are listing entries; bytes use 1024-based units.</p>
{profile_line}
{banner}
<h2>Buckets ({len(report.buckets)})</h2>
<div class="panel">
<table>
<thead>
<tr>
<th>Bucket</th><th>Region</th><th>Objects (listing)</th>
<th>Object bytes (listing)</th><th>Incomplete MPU</th><th>MPU bytes</th>
<th>Current versions</th><th>Current bytes</th>
<th>Noncurrent versions</th><th>Noncurrent bytes</th>
<th>Delete markers</th><th>Lifecycle</th><th>Public access block</th>
<th>Policy status</th><th>Errors</th>
</tr>
</thead>
<tbody>
{chr(10).join(rows)}
</tbody>
</table>
</div>
<h2>Errors</h2>
<div class="panel">
<table class="error-table">
<thead><tr><th>Bucket</th><th>Operation</th><th>Code</th><th>Message</th></tr></thead>
<tbody>
{chr(10).join(error_rows)}
</tbody>
</table>
</div>
<h2>Limitations</h2>
<div class="panel">
<ul>
{limitation_items}
<li>Public-access-block and policy-status values are configuration signals, not a guarantee of privacy.</li>
</ul>
</div>
<footer>
s3-detective {_e(report.version)} | generated {_e(timestamp)} UTC |
{len(report.buckets)} bucket(s) | {report.total_errors} error(s)
</footer>
</main>
</body>
</html>"""


def render(report: ScanReport, fmt: str) -> str:
    """Render a report in one of the supported formats."""

    if fmt == "table":
        return render_table(report)
    if fmt == "json":
        return render_json(report)
    if fmt == "csv":
        return render_csv(report)
    if fmt == "html":
        return render_html(report)
    raise ValueError(f"Unsupported format: {fmt}")
