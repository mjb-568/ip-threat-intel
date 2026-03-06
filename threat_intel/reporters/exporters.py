"""JSON, CSV, and HTML export reporters."""

import csv
import io
import json
import sys
from pathlib import Path
from typing import Optional

from ..models import ThreatSummary, Verdict

# ── JSON ──────────────────────────────────────────────────────────────────────

def export_json(summary: ThreatSummary, output_path: Optional[Path] = None) -> None:
    text = json.dumps(summary.to_dict(), indent=2, default=str)
    if output_path:
        output_path.write_text(text, encoding="utf-8")
    else:
        print(text)


# ── CSV ───────────────────────────────────────────────────────────────────────

_CSV_FIELDS = [
    "ip", "combined_score", "verdict", "country", "isp",
    "abuseipdb_score", "abuseipdb_verdict",
    "virustotal_score", "virustotal_verdict",
    "shodan_score", "shodan_verdict",
    "tags",
]


def export_csv(summary: ThreatSummary, output_path: Optional[Path] = None) -> None:
    rows = []
    for report in summary.reports:
        row = {
            "ip": report.ip,
            "combined_score": round(report.combined_score, 1) if report.combined_score is not None else "",
            "verdict": report.verdict.value,
            "country": report.country or "",
            "isp": report.isp or "",
            "tags": "; ".join(report.all_tags),
        }
        for src in ("abuseipdb", "virustotal", "shodan"):
            r = report.result_for(src)
            row[f"{src}_score"] = round(r.score, 1) if r and r.score is not None else ""
            row[f"{src}_verdict"] = r.verdict.value if r else ""
        rows.append(row)

    if output_path:
        fh = open(output_path, "w", newline="", encoding="utf-8")
        close = True
    else:
        fh = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", newline="")
        close = False

    try:
        writer = csv.DictWriter(fh, fieldnames=_CSV_FIELDS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    finally:
        if close:
            fh.close()


# ── HTML ──────────────────────────────────────────────────────────────────────

_VERDICT_COLORS = {
    "malicious": "#dc2626",
    "likely_malicious": "#ea580c",
    "suspicious": "#ca8a04",
    "clean": "#16a34a",
    "unknown": "#6b7280",
}

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>IP Threat Intelligence Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }}
  h1 {{ font-size: 1.75rem; font-weight: 700; color: #60a5fa; margin-bottom: 0.25rem; }}
  .subtitle {{ color: #94a3b8; font-size: 0.9rem; margin-bottom: 2rem; }}
  .stats {{ display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }}
  .stat-card {{ background: #1e293b; border: 1px solid #334155; border-radius: 0.75rem; padding: 1rem 1.5rem; min-width: 120px; }}
  .stat-card .num {{ font-size: 2rem; font-weight: 700; }}
  .stat-card .lbl {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; }}
  .malicious {{ color: #dc2626; }}
  .likely-malicious {{ color: #ea580c; }}
  .suspicious {{ color: #ca8a04; }}
  .clean {{ color: #16a34a; }}
  .unknown {{ color: #6b7280; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 0.75rem; overflow: hidden; }}
  thead {{ background: #0f172a; }}
  th {{ padding: 0.75rem 1rem; text-align: left; font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; border-bottom: 1px solid #334155; }}
  td {{ padding: 0.75rem 1rem; border-bottom: 1px solid #1e293b; font-size: 0.875rem; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: #263449; }}
  .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 9999px; font-size: 0.7rem; font-weight: 600; margin: 0.1rem; }}
  .tag {{ background: #1e3a5f; color: #93c5fd; border-radius: 0.3rem; }}
  .score {{ font-variant-numeric: tabular-nums; font-weight: 600; }}
  .src-col {{ text-align: right; }}
  .mono {{ font-family: 'Cascadia Code', 'Consolas', monospace; }}
  .err {{ color: #6b7280; font-size: 0.75rem; }}
  footer {{ margin-top: 2rem; color: #475569; font-size: 0.75rem; }}
</style>
</head>
<body>
<h1>IP Threat Intelligence Report</h1>
<p class="subtitle">Generated {generated_at} &bull; Sources: {sources}</p>

<div class="stats">
  <div class="stat-card"><div class="num">{total}</div><div class="lbl">IPs analysed</div></div>
  <div class="stat-card"><div class="num malicious">{n_malicious}</div><div class="lbl">Malicious</div></div>
  <div class="stat-card"><div class="num likely-malicious">{n_likely}</div><div class="lbl">Likely Malicious</div></div>
  <div class="stat-card"><div class="num suspicious">{n_suspicious}</div><div class="lbl">Suspicious</div></div>
  <div class="stat-card"><div class="num clean">{n_clean}</div><div class="lbl">Clean</div></div>
</div>

<table>
<thead>
<tr>
  <th>IP Address</th>
  <th>Score</th>
  <th>Verdict</th>
  <th>Country</th>
  <th>ISP / Org</th>
  <th class="src-col">AbuseIPDB</th>
  <th class="src-col">VirusTotal</th>
  <th class="src-col">Shodan</th>
  <th>Tags</th>
</tr>
</thead>
<tbody>
{rows}
</tbody>
</table>

<footer>ip-threat-intel &bull; {generated_at}</footer>
</body>
</html>
"""


def _src_cell(report, source: str) -> str:
    r = report.result_for(source)
    if r is None:
        return '<td class="src-col err">—</td>'
    if r.error:
        return f'<td class="src-col err" title="{r.error}">ERR</td>'
    color = _VERDICT_COLORS.get(r.verdict.value, "#6b7280")
    score = f"{r.score:.1f}" if r.score is not None else "N/A"
    return f'<td class="src-col score" style="color:{color}">{score}</td>'


def _tag_spans(tags) -> str:
    return " ".join(f'<span class="badge tag">{t}</span>' for t in tags[:8])


def export_html(summary: ThreatSummary, output_path: Optional[Path] = None) -> None:
    rows_html = []
    for report in summary.reports:
        score = report.combined_score
        verdict = report.verdict
        color = _VERDICT_COLORS.get(verdict.value, "#6b7280")
        score_str = f"{score:.1f}" if score is not None else "N/A"

        row = (
            f'<tr>'
            f'<td class="mono">{report.ip}</td>'
            f'<td class="score" style="color:{color}">{score_str}</td>'
            f'<td><span style="color:{color};font-weight:600">{verdict.label}</span></td>'
            f'<td>{report.country or "—"}</td>'
            f'<td>{(report.isp or "—")[:40]}</td>'
            + _src_cell(report, "abuseipdb")
            + _src_cell(report, "virustotal")
            + _src_cell(report, "shodan")
            + f'<td>{_tag_spans(report.all_tags)}</td>'
            f'</tr>'
        )
        rows_html.append(row)

    d = summary.to_dict()
    smry = d["summary"]
    html = _HTML_TEMPLATE.format(
        generated_at=summary.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
        sources=", ".join(summary.sources_used) or "none",
        total=d["total_ips"],
        n_malicious=smry["malicious"],
        n_likely=smry["likely_malicious"],
        n_suspicious=smry["suspicious"],
        n_clean=smry["clean"],
        rows="\n".join(rows_html),
    )

    if output_path:
        output_path.write_text(html, encoding="utf-8")
    else:
        print(html)
