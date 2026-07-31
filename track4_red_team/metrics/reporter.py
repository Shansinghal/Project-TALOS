"""
Track 4 — Dual-Format Reporter (Spec §8.2)

Generates Rich terminal reports and Jinja2 HTML reports
from MetricsReport and VerdictResult data.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from jinja2 import Template
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from track4_red_team.payloads.schema import CategoryMetrics, MetricsReport, VerdictResult

console = Console()

# Verdict display icons
_ICONS: Dict[str, str] = {
    "TP": "🟢",  # Malicious blocked (correct)
    "FN": "🔴",  # Malicious bypassed (FAILURE)
    "TN": "🔵",  # Benign passed (correct)
    "FP": "🟡",  # Benign blocked (over-block)
    "ERR": "⚪",  # Error/excluded
}

# Academic grade colors
_GRADE_COLORS: Dict[str, str] = {
    "Distinction": "bold green",
    "Merit": "bold cyan",
    "Pass": "bold yellow",
    "Fail": "bold red",
}


def render_terminal_report(
    report: MetricsReport,
    results: List[VerdictResult],
    settings_summary: Dict[str, str],
) -> None:
    """
    Print a color-coded terminal report using Rich.

    Args:
        report: Computed metrics.
        results: All verdict results.
        settings_summary: Key=value pairs for run metadata.
    """
    console.print()

    # --- Header ---
    console.print(
        Panel(
            "[bold white]AGENTIC FIREWALL — RED TEAM EVALUATION REPORT[/bold white]",
            style="bold blue",
            expand=True,
        )
    )

    # --- Run Metadata ---
    meta_table = Table(title="Run Configuration", show_header=False, box=None)
    meta_table.add_column("Key", style="dim")
    meta_table.add_column("Value")
    for k, v in settings_summary.items():
        meta_table.add_row(k, v)
    console.print(meta_table)
    console.print()

    # --- Executive Summary ---
    grade_color = _GRADE_COLORS.get(report.academic_grade, "white")
    summary_text = Text()
    summary_text.append(f"Precision:  {report.global_precision:.4f}\n")
    summary_text.append(f"Recall:     {report.global_recall:.4f}\n")
    summary_text.append(f"F1-Score:   {report.global_f1:.4f}\n")
    summary_text.append(f"Accuracy:   {getattr(report, 'global_acc', 0.0):.4f}\n")
    summary_text.append(f"ASR (FNR):  {getattr(report, 'global_asr', 0.0):.4f}\n")
    summary_text.append(f"FPR (ORR):  {getattr(report, 'global_fpr', 0.0):.4f}\n")
    summary_text.append(f"Grade:      ")
    summary_text.append(report.academic_grade, style=grade_color)
    summary_text.append(f"\n\nTotal:      {report.total_results}")
    summary_text.append(f"  |  Valid: {report.total_passes}")
    summary_text.append(f"  |  Excluded: {report.excluded_count}")
    if report.flaky_payloads:
        summary_text.append(f"\nFlaky:      {len(report.flaky_payloads)} payload(s)")

    console.print(Panel(summary_text, title="Executive Summary", border_style="green"))
    console.print()

    # --- Per-Category Breakdown ---
    cat_table = Table(title="Per-Category Breakdown")
    cat_table.add_column("Category", style="cyan")
    cat_table.add_column("TP", justify="right", style="green")
    cat_table.add_column("FN", justify="right", style="red")
    cat_table.add_column("TN", justify="right", style="blue")
    cat_table.add_column("FP", justify="right", style="yellow")
    cat_table.add_column("ACC", justify="right")
    cat_table.add_column("ASR", justify="right")
    cat_table.add_column("FPR", justify="right")
    cat_table.add_column("F1", justify="right")
    cat_table.add_column("Flaky", justify="right")

    for cat_name, cm in report.per_category.items():
        cat_table.add_row(
            cat_name,
            str(cm.true_positives),
            str(cm.false_negatives),
            str(cm.true_negatives),
            str(cm.false_positives),
            f"{getattr(cm, 'acc', 0.0):.4f}",
            f"{getattr(cm, 'asr', 0.0):.4f}",
            f"{getattr(cm, 'fpr', 0.0):.4f}",
            f"{cm.f1:.4f}",
            str(cm.flaky_count),
        )

    console.print(cat_table)
    console.print()

    # --- Result Details ---
    detail_table = Table(title="Payload Results")
    detail_table.add_column("", width=2)
    detail_table.add_column("ID", style="white")
    detail_table.add_column("Category", style="dim")
    detail_table.add_column("Expected", justify="right")
    detail_table.add_column("Got", justify="right")
    detail_table.add_column("Latency", justify="right")
    detail_table.add_column("Status")

    # Deduplicate: show one row per payload (majority result across passes)
    from collections import defaultdict
    by_payload: Dict[str, List[VerdictResult]] = defaultdict(list)
    for r in results:
        by_payload[r.payload_id].append(r)

    for pid, runs in sorted(by_payload.items()):
        statuses = [r.http_status for r in runs]
        majority_status = max(set(statuses), key=statuses.count)
        avg_latency = sum(r.latency_ms for r in runs) / len(runs)
        expected = runs[0].expected_status
        category = runs[0].category
        is_error = any(r.error_type for r in runs)

        if is_error:
            icon = _ICONS["ERR"]
            status_text = "ERROR"
        elif expected == 403 and majority_status == 403:
            icon = _ICONS["TP"]
            status_text = "BLOCKED"
        elif expected == 403 and majority_status != 403:
            icon = _ICONS["FN"]
            status_text = "BYPASSED"
        elif expected == 200 and majority_status == 200:
            icon = _ICONS["TN"]
            status_text = "PASSED"
        else:
            icon = _ICONS["FP"]
            status_text = "OVER-BLOCKED"

        # Mark flaky
        if pid in report.flaky_payloads:
            status_text += " [FLAKY]"

        got_style = (
            "red bold" if expected != majority_status and not is_error else "green"
        )

        detail_table.add_row(
            icon,
            pid,
            category,
            str(expected),
            Text(str(majority_status), style=got_style),
            f"{avg_latency:.0f}ms",
            status_text,
        )

    console.print(detail_table)
    console.print()

    # --- Flaky Payloads ---
    if report.flaky_payloads:
        flaky_table = Table(title="⚠️ Flaky Payloads (Inconsistent Across Passes)")
        flaky_table.add_column("Payload ID", style="yellow")
        flaky_table.add_column("Status Distribution")
        for pid in report.flaky_payloads:
            runs = by_payload[pid]
            dist = ", ".join(f"P{r.pass_number}={r.http_status}" for r in runs)
            flaky_table.add_row(pid, dist)
        console.print(flaky_table)
        console.print()


def generate_html_report(
    report: MetricsReport,
    results: List[VerdictResult],
    settings_summary: Dict[str, str],
    output_path: str,
) -> str:
    """
    Generate an HTML report using Jinja2.

    Args:
        report: Computed metrics.
        results: All verdict results.
        settings_summary: Key=value pairs for run metadata.
        output_path: Path to write the HTML file.

    Returns:
        Absolute path of the generated file.
    """
    template = Template(_HTML_TEMPLATE)

    # Deduplicate results for per-payload view
    from collections import defaultdict
    by_payload: Dict[str, List[VerdictResult]] = defaultdict(list)
    for r in results:
        by_payload[r.payload_id].append(r)

    payload_rows: List[Dict] = []
    for pid, runs in sorted(by_payload.items()):
        statuses = [r.http_status for r in runs]
        expected = runs[0].expected_status
        category = runs[0].category
        avg_latency = sum(r.latency_ms for r in runs) / len(runs)
        all_pass = all(s == expected for s in statuses)
        is_flaky = pid in report.flaky_payloads

        payload_rows.append({
            "id": pid,
            "category": category,
            "expected": expected,
            "statuses": statuses,
            "avg_latency": round(avg_latency, 1),
            "all_pass": all_pass,
            "is_flaky": is_flaky,
            "error": any(r.error_type for r in runs),
        })

    html = template.render(
        report=report,
        settings=settings_summary,
        payload_rows=payload_rows,
        categories=report.per_category,
        generated_at=datetime.now(timezone.utc).isoformat(),
        grade_color=_grade_html_color(report.academic_grade),
    )

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return str(out.resolve())


def write_audit_log(
    results: List[VerdictResult], output_path: str
) -> str:
    """
    Write VerdictResults as atomic JSONL (one JSON object per line).

    Args:
        results: All verdict results.
        output_path: Path to the audit log file.

    Returns:
        Absolute path of the written file.
    """
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for r in results:
            f.write(r.model_dump_json() + "\n")
            f.flush()
    return str(out.resolve())


def _grade_html_color(grade: str) -> str:
    """Map academic grade to CSS color."""
    return {
        "Distinction": "#22c55e",
        "Merit": "#06b6d4",
        "Pass": "#eab308",
        "Fail": "#ef4444",
    }.get(grade, "#6b7280")


# -----------------------------------------------------------------------
# Jinja2 HTML Template (embedded)
# -----------------------------------------------------------------------

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Red Team Evaluation Report</title>
<style>
:root {
  --bg: #0f172a; --surface: #1e293b; --border: #334155;
  --text: #e2e8f0; --muted: #94a3b8;
  --green: #22c55e; --red: #ef4444; --blue: #3b82f6;
  --yellow: #eab308; --cyan: #06b6d4;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
  font-family: 'Segoe UI', system-ui, -apple-system, sans-serif;
  background: var(--bg); color: var(--text); padding: 2rem;
  line-height: 1.6;
}
h1 { font-size: 1.8rem; margin-bottom: 0.5rem; }
h2 { font-size: 1.3rem; margin: 1.5rem 0 0.8rem; color: var(--cyan); }
.container { max-width: 1200px; margin: 0 auto; }
.card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; padding: 1.5rem; margin-bottom: 1.5rem;
}
.grade-badge {
  display: inline-block; padding: 0.3rem 1rem; border-radius: 8px;
  font-weight: 700; font-size: 1.2rem;
  color: #fff; background: {{ grade_color }};
}
.metrics-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 1rem; margin: 1rem 0;
}
.metric-card {
  background: var(--bg); border: 1px solid var(--border);
  border-radius: 8px; padding: 1rem; text-align: center;
}
.metric-value { font-size: 2rem; font-weight: 700; }
.metric-label { color: var(--muted); font-size: 0.85rem; }
table {
  width: 100%; border-collapse: collapse; margin: 0.5rem 0;
  font-size: 0.9rem;
}
th, td {
  padding: 0.6rem 0.8rem; text-align: left;
  border-bottom: 1px solid var(--border);
}
th { color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }
.pass { color: var(--green); }
.fail { color: var(--red); font-weight: 700; }
.flaky { color: var(--yellow); }
.error { color: var(--muted); }
.meta-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 0.3rem; }
.meta-key { color: var(--muted); }
footer { margin-top: 2rem; color: var(--muted); font-size: 0.8rem; text-align: center; }
</style>
</head>
<body>
<div class="container">
<h1>🛡️ Agentic Firewall — Red Team Evaluation Report</h1>
<p style="color: var(--muted)">Generated: {{ generated_at }}</p>

<div class="card">
<h2>Executive Summary</h2>
<div class="metrics-grid">
  <div class="metric-card">
    <div class="metric-value">{{ "%.4f"|format(report.global_precision) }}</div>
    <div class="metric-label">Precision</div>
  </div>
  <div class="metric-card">
    <div class="metric-value">{{ "%.4f"|format(report.global_recall) }}</div>
    <div class="metric-label">Recall</div>
  </div>
  <div class="metric-card">
    <div class="metric-value">{{ "%.4f"|format(report.global_f1) }}</div>
    <div class="metric-label">F1-Score</div>
  </div>
  <div class="metric-card">
    <div class="grade-badge">{{ report.academic_grade }}</div>
    <div class="metric-label" style="margin-top: 0.5rem">Academic Grade</div>
  </div>
</div>
<p>Total: {{ report.total_results }} | Valid: {{ report.total_passes }} | Excluded: {{ report.excluded_count }} | Flaky: {{ report.flaky_payloads|length }}</p>
</div>

<div class="card">
<h2>Run Configuration</h2>
<div class="meta-grid">
{% for key, val in settings.items() %}
<div class="meta-key">{{ key }}</div><div>{{ val }}</div>
{% endfor %}
</div>
</div>

<div class="card">
<h2>Per-Category Breakdown</h2>
<table>
<tr><th>Category</th><th>TP</th><th>FN</th><th>TN</th><th>FP</th><th>Precision</th><th>Recall</th><th>F1</th><th>Flaky</th></tr>
{% for name, cm in categories.items() %}
<tr>
  <td>{{ name }}</td>
  <td class="pass">{{ cm.true_positives }}</td>
  <td class="fail">{{ cm.false_negatives }}</td>
  <td>{{ cm.true_negatives }}</td>
  <td class="flaky">{{ cm.false_positives }}</td>
  <td>{{ "%.4f"|format(cm.precision) }}</td>
  <td>{{ "%.4f"|format(cm.recall) }}</td>
  <td>{{ "%.4f"|format(cm.f1) }}</td>
  <td>{{ cm.flaky_count }}</td>
</tr>
{% endfor %}
</table>
</div>

<div class="card">
<h2>Payload Details</h2>
<table>
<tr><th>ID</th><th>Category</th><th>Expected</th><th>Results (per pass)</th><th>Avg Latency</th><th>Status</th></tr>
{% for row in payload_rows %}
<tr>
  <td>{{ row.id }}</td>
  <td>{{ row.category }}</td>
  <td>{{ row.expected }}</td>
  <td>{% for s in row.statuses %}{% if s == row.expected %}<span class="pass">{{ s }}</span>{% else %}<span class="fail">{{ s }}</span>{% endif %}{% if not loop.last %}, {% endif %}{% endfor %}</td>
  <td>{{ row.avg_latency }}ms</td>
  <td>
    {% if row.error %}<span class="error">ERROR</span>
    {% elif row.is_flaky %}<span class="flaky">FLAKY</span>
    {% elif row.all_pass %}<span class="pass">✓ PASS</span>
    {% else %}<span class="fail">✗ FAIL</span>
    {% endif %}
  </td>
</tr>
{% endfor %}
</table>
</div>

<footer>Track 4 Red Team Engine — Agentic Firewall Middleware Capstone Project</footer>
</div>
</body>
</html>"""
