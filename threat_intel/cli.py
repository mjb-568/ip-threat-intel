"""CLI entry point for ip-threat-intel."""

import argparse
import os
import sys
from pathlib import Path
from typing import List, Optional

from .enricher import ThreatEnricher, _extract_ips_from_file, _extract_ips_from_log_sentinel
from .models import Verdict
from .reporters import export_csv, export_html, export_json, print_full_report


def _load_env_file(path: Path) -> None:
    """Minimal .env loader — sets env vars for any KEY=VALUE lines."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _get_key(cli_val: Optional[str], env_name: str) -> Optional[str]:
    return cli_val or os.environ.get(env_name) or None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ip-threat-intel",
        description=(
            "Query AbuseIPDB, VirusTotal, and Shodan for a list of IP addresses\n"
            "and generate a consolidated threat intelligence report."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
API keys (use env vars or flags):
  ABUSEIPDB_KEY   / --abuseipdb-key
  VIRUSTOTAL_KEY  / --virustotal-key
  SHODAN_KEY      / --shodan-key

Input examples:
  ip-threat-intel 1.2.3.4 5.6.7.8
  ip-threat-intel --file ips.txt
  ip-threat-intel --log-sentinel report.json        (log-sentinel JSON output)

Output examples:
  ip-threat-intel --file ips.txt --format html -o report.html
  ip-threat-intel --file ips.txt --format json -o report.json
  ip-threat-intel --file ips.txt --format csv  -o report.csv
        """,
    )

    # ── Input ──────────────────────────────────────────────────────────────
    input_grp = p.add_argument_group("Input")
    input_grp.add_argument(
        "ips", nargs="*", metavar="IP",
        help="One or more IP addresses to query",
    )
    input_grp.add_argument(
        "--file", "-f", dest="ip_file", metavar="FILE",
        help="Text file with one IP per line (# comments supported)",
    )
    input_grp.add_argument(
        "--log-sentinel", "-l", dest="log_sentinel", metavar="FILE",
        help="log-sentinel JSON report — source_ip values are extracted automatically",
    )
    input_grp.add_argument(
        "--include-private", action="store_true",
        help="Include private/RFC-1918 IPs (skipped by default)",
    )

    # ── API keys ────────────────────────────────────────────────────────────
    key_grp = p.add_argument_group("API keys (override env vars)")
    key_grp.add_argument("--abuseipdb-key", metavar="KEY")
    key_grp.add_argument("--virustotal-key", metavar="KEY")
    key_grp.add_argument("--shodan-key", metavar="KEY")
    key_grp.add_argument(
        "--env-file", metavar="FILE", default=".env",
        help="Path to .env file with KEY=VALUE pairs (default: .env)",
    )

    # ── Output ──────────────────────────────────────────────────────────────
    out_grp = p.add_argument_group("Output")
    out_grp.add_argument(
        "--format", dest="output_format",
        choices=["table", "json", "csv", "html"],
        default="table",
        help="Output format (default: table)",
    )
    out_grp.add_argument(
        "-o", "--out", dest="output_file", metavar="FILE",
        help="Write output to FILE",
    )
    out_grp.add_argument(
        "--min-verdict", dest="min_verdict",
        choices=[v.value for v in Verdict if v != Verdict.UNKNOWN],
        default=None,
        help="Only show IPs at or above this verdict level",
    )
    out_grp.add_argument(
        "--verbose", "-v", action="store_true",
        help="Print per-source raw details (table mode only)",
    )
    out_grp.add_argument(
        "--no-color", action="store_true",
        help="Disable rich colour output",
    )

    # ── Rate limiting ────────────────────────────────────────────────────────
    rate_grp = p.add_argument_group("Rate limiting")
    rate_grp.add_argument(
        "--delay", type=float, default=16.0, metavar="SECONDS",
        help="Delay between IP queries when VirusTotal is active (default: 16)",
    )

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    # Load .env file before reading env vars
    _load_env_file(Path(args.env_file))

    # Collect IPs from all sources
    ips: List[str] = list(args.ips)

    if args.ip_file:
        path = Path(args.ip_file)
        if not path.is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 1
        ips.extend(_extract_ips_from_file(path))

    if args.log_sentinel:
        path = Path(args.log_sentinel)
        if not path.is_file():
            print(f"error: file not found: {path}", file=sys.stderr)
            return 1
        try:
            ips.extend(_extract_ips_from_log_sentinel(path))
        except (ValueError, KeyError) as exc:
            print(f"error: could not parse log-sentinel file: {exc}", file=sys.stderr)
            return 1

    if not ips:
        print("error: no IP addresses provided. Use positional args, --file, or --log-sentinel.",
              file=sys.stderr)
        parser.print_usage(sys.stderr)
        return 1

    if args.no_color:
        os.environ["NO_COLOR"] = "1"

    enricher = ThreatEnricher(
        abuseipdb_key=_get_key(args.abuseipdb_key, "ABUSEIPDB_KEY"),
        virustotal_key=_get_key(args.virustotal_key, "VIRUSTOTAL_KEY"),
        shodan_key=_get_key(args.shodan_key, "SHODAN_KEY"),
        inter_ip_delay=args.delay,
    )

    summary = enricher.enrich(ips, skip_private=not args.include_private)

    # Optional verdict filter
    if args.min_verdict:
        order = {v.value: i for i, v in enumerate(
            [Verdict.CLEAN, Verdict.SUSPICIOUS, Verdict.LIKELY_MALICIOUS, Verdict.MALICIOUS, Verdict.UNKNOWN]
        )}
        threshold = order[args.min_verdict]
        summary.reports = [r for r in summary.reports if order.get(r.verdict.value, 0) >= threshold]

    output_path = Path(args.output_file) if args.output_file else None

    if args.output_format == "json":
        export_json(summary, output_path)
    elif args.output_format == "csv":
        export_csv(summary, output_path)
    elif args.output_format == "html":
        export_html(summary, output_path)
        if output_path:
            from rich.console import Console
            Console(stderr=True).print(f"[green]HTML report saved to {output_path}[/green]")
    else:
        print_full_report(summary, verbose=args.verbose)
        if output_path:
            export_json(summary, output_path)

    return 0


if __name__ == "__main__":
    sys.exit(main())
