"""Rich terminal reporter."""

from typing import List

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import IPThreatReport, ThreatSummary, Verdict

console = Console(highlight=False)

_SOURCE_ORDER = ["abuseipdb", "virustotal", "shodan"]


def _score_cell(score, verdict: Verdict) -> Text:
    label = f"{score:5.1f}" if score is not None else "  N/A"
    return Text(label, style=verdict.color)


def print_summary_header(summary: ThreatSummary) -> None:
    stats = Table.grid(padding=(0, 2))
    stats.add_column(style="bold")
    stats.add_column()

    stats.add_row("Sources queried:", ", ".join(summary.sources_used) or "none")
    stats.add_row("IPs analysed:", str(len(summary.reports)))

    counts = [
        (Verdict.MALICIOUS, len(summary.malicious)),
        (Verdict.LIKELY_MALICIOUS, len(summary.likely_malicious)),
        (Verdict.SUSPICIOUS, len(summary.suspicious)),
        (Verdict.CLEAN, len(summary.clean)),
    ]
    breakdown = Text()
    for verdict, count in counts:
        if count:
            breakdown.append(f"  {verdict.label}: {count}", style=verdict.color)
    stats.add_row("Verdict breakdown:", breakdown)

    console.print(Panel(stats, title="[bold blue]IP Threat Intelligence Report[/bold blue]", border_style="blue"))


def print_report_table(summary: ThreatSummary) -> None:
    sources = summary.sources_used or _SOURCE_ORDER

    table = Table(
        show_header=True,
        header_style="bold magenta",
        border_style="dim",
        show_lines=True,
        expand=True,
    )
    table.add_column("IP Address", width=18, no_wrap=True)
    table.add_column("Score", width=7, justify="right", no_wrap=True)
    table.add_column("Verdict", width=18, no_wrap=True)
    table.add_column("Country", width=8, no_wrap=True)
    table.add_column("ISP / Org", width=22)

    for src in sources:
        table.add_column(src.title(), width=9, justify="right", no_wrap=True)

    table.add_column("Tags")

    for report in summary.reports:
        score = report.combined_score
        verdict = report.verdict
        score_text = _score_cell(score, verdict)
        verdict_text = Text(verdict.label, style=verdict.color)

        src_scores: List[Text] = []
        for src in sources:
            r = report.result_for(src)
            if r is None:
                src_scores.append(Text("—", style="dim"))
            elif r.error:
                src_scores.append(Text("ERR", style="dim red"))
            else:
                src_scores.append(_score_cell(r.score, r.verdict))

        tags_str = ", ".join(report.all_tags[:6])
        if len(report.all_tags) > 6:
            tags_str += f" +{len(report.all_tags) - 6}"

        table.add_row(
            report.ip,
            score_text,
            verdict_text,
            report.country or "—",
            (report.isp or "—")[:30],
            *src_scores,
            tags_str or "—",
        )

    console.print(table)


def print_detail(report: IPThreatReport) -> None:
    """Print detailed per-source data for a single IP."""
    console.rule(f"[bold]{report.ip}[/bold]")
    for result in report.results:
        style = result.verdict.color
        header = (
            f"[{style}]{result.source.upper()}[/{style}]"
            f"  score={result.score}  verdict={result.verdict.label}"
        )
        if result.error:
            console.print(f"  {header}  [red]ERROR: {result.error}[/red]")
            continue
        console.print(f"  {header}")
        for k, v in result.raw.items():
            if v not in (None, "", [], {}):
                console.print(f"    [dim]{k}:[/dim] {str(v)[:120]}")


def print_full_report(summary: ThreatSummary, verbose: bool = False) -> None:
    print_summary_header(summary)
    print_report_table(summary)
    if verbose:
        for report in summary.reports:
            print_detail(report)
