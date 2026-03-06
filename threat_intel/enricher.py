"""Orchestrates parallel source queries and assembles IPThreatReports."""

import ipaddress
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Iterable, List, Optional

from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskID, TextColumn, TimeElapsedColumn

from .models import IPThreatReport, ThreatSummary
from .sources import AbuseIPDBSource, BaseSource, ShodanSource, VirusTotalSource

console = Console(stderr=True)


def _is_valid_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local
                    or addr.is_multicast or addr.is_reserved or addr.is_unspecified)
    except ValueError:
        return False


def _extract_ips_from_log_sentinel(path: Path) -> List[str]:
    """Parse log-sentinel JSON output and return unique source IPs."""
    data = json.loads(path.read_text(encoding="utf-8"))
    ips: dict = {}
    for event in data.get("events", []):
        ip = event.get("source_ip")
        if ip and ip not in ("-", "none", "None", ""):
            ips[ip] = None
    return list(ips)


def _extract_ips_from_file(path: Path) -> List[str]:
    """Read IPs from a plain-text file (one per line, # comments ignored)."""
    ips: dict = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line:
            ips[line] = None
    return list(ips)


class ThreatEnricher:
    """Queries all configured TI sources and returns a ThreatSummary."""

    def __init__(
        self,
        abuseipdb_key: Optional[str] = None,
        virustotal_key: Optional[str] = None,
        shodan_key: Optional[str] = None,
        inter_ip_delay: float = 16.0,
        max_workers: int = 3,
    ):
        self._sources: List[BaseSource] = [
            AbuseIPDBSource(abuseipdb_key),
            VirusTotalSource(virustotal_key),
            ShodanSource(shodan_key),
        ]
        self._inter_ip_delay = inter_ip_delay
        self._max_workers = max_workers

    @property
    def active_sources(self) -> List[BaseSource]:
        return [s for s in self._sources if s.available]

    @property
    def source_names(self) -> List[str]:
        return [s.name for s in self.active_sources]

    def _enrich_ip(self, ip: str) -> IPThreatReport:
        report = IPThreatReport(ip=ip)
        if not self.active_sources:
            return report
        # Query all active sources in parallel threads
        with ThreadPoolExecutor(max_workers=self._max_workers) as pool:
            futures = {pool.submit(src.enrich, ip): src for src in self.active_sources}
            for future in as_completed(futures):
                try:
                    result = future.result()
                except Exception as exc:
                    src = futures[future]
                    result = src._error_result(ip, f"Unexpected error: {exc}")
                report.results.append(result)
        return report

    def enrich(self, ips: Iterable[str], skip_private: bool = True) -> ThreatSummary:
        ip_list = list(dict.fromkeys(ips))  # deduplicate, preserve order

        if skip_private:
            skipped = [ip for ip in ip_list if not _is_valid_public_ip(ip)]
            ip_list = [ip for ip in ip_list if _is_valid_public_ip(ip)]
            if skipped:
                console.print(
                    f"[dim]Skipping {len(skipped)} private/invalid IPs: "
                    f"{', '.join(skipped[:5])}{'...' if len(skipped) > 5 else ''}[/dim]"
                )

        summary = ThreatSummary(sources_used=self.source_names)

        if not ip_list:
            console.print("[yellow]No valid public IPs to query.[/yellow]")
            return summary

        if not self.active_sources:
            console.print(
                "[yellow]No API keys configured — set ABUSEIPDB_KEY, VIRUSTOTAL_KEY, "
                "and/or SHODAN_KEY.[/yellow]"
            )
            for ip in ip_list:
                summary.reports.append(IPThreatReport(ip=ip))
            return summary

        console.print(
            f"[blue]Querying {len(ip_list)} IP(s) across "
            f"{len(self.active_sources)} source(s): "
            f"{', '.join(self.source_names)}[/blue]"
        )

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            task: TaskID = progress.add_task("Enriching IPs...", total=len(ip_list))

            for idx, ip in enumerate(ip_list):
                progress.update(task, description=f"[cyan]{ip}[/cyan]")
                report = self._enrich_ip(ip)
                summary.reports.append(report)
                progress.advance(task)

                # Respect VirusTotal 4 req/min (15s between IPs) only when VT is active
                if idx < len(ip_list) - 1:
                    vt = next((s for s in self.active_sources if s.name == "virustotal"), None)
                    if vt:
                        time.sleep(self._inter_ip_delay)

        return summary
