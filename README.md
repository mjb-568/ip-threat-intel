# ip-threat-intel

A Python CLI tool that queries **AbuseIPDB**, **VirusTotal**, and **Shodan** for a list of IP addresses and generates a consolidated threat intelligence report. Integrates directly with [log-sentinel](https://github.com/mjb-568/log-sentinel) output.

## Features

- **3 sources, 1 command** — AbuseIPDB confidence score, VirusTotal engine detections, Shodan open ports + CVEs
- **Weighted threat scoring** — combined 0–100 risk score with `CLEAN / SUSPICIOUS / LIKELY MALICIOUS / MALICIOUS` verdicts
- **4 output formats** — rich terminal table, JSON, CSV, standalone HTML report
- **log-sentinel integration** — pipe log-sentinel JSON directly as input; IPs are extracted automatically
- **Rate-limit aware** — respects VirusTotal's 4 req/min free tier with configurable delay
- **Graceful degradation** — sources without API keys are silently skipped

## Installation

```bash
git clone https://github.com/mjb-568/ip-threat-intel.git
cd ip-threat-intel
pip install -e .
```

**Requires Python 3.9+ and `requests`, `rich`.**

## API Keys

All three sources offer free tiers. Copy `.env.example` to `.env` and fill in your keys:

```bash
cp .env.example .env
```

| Source | Free tier | Register |
|---|---|---|
| **AbuseIPDB** | 1,000 checks/day | https://www.abuseipdb.com/register |
| **VirusTotal** | 4 req/min, 500/day | https://www.virustotal.com/gui/join-us |
| **Shodan** | Basic host lookup | https://account.shodan.io/register |

Keys can also be passed via environment variables or CLI flags — see `ip-threat-intel --help`.

## Usage

```
ip-threat-intel [IPs...] [options]
```

### Input methods

```bash
# Direct IP arguments
ip-threat-intel 1.2.3.4 5.6.7.8 9.9.9.9

# From a text file (one IP per line, # comments supported)
ip-threat-intel --file ips.txt

# From log-sentinel JSON output (source_ip fields extracted automatically)
ip-threat-intel --log-sentinel report.json
```

### Output formats

```bash
# Rich terminal table (default)
ip-threat-intel --file ips.txt

# HTML report (self-contained, dark theme)
ip-threat-intel --file ips.txt --format html -o report.html

# JSON
ip-threat-intel --file ips.txt --format json -o report.json

# CSV
ip-threat-intel --file ips.txt --format csv -o report.csv
```

### End-to-end with log-sentinel

```bash
# 1. Analyse a log file and export suspicious IPs as JSON
log-sentinel /var/log/auth.log --output json -o auth_events.json

# 2. Feed the JSON into ip-threat-intel
ip-threat-intel --log-sentinel auth_events.json --format html -o threat_report.html
```

### All options

```
Input:
  IPs                   One or more IP addresses
  --file FILE           Text file, one IP per line
  --log-sentinel FILE   log-sentinel JSON report
  --include-private     Include private/RFC-1918 IPs (skipped by default)

API keys:
  --abuseipdb-key KEY
  --virustotal-key KEY
  --shodan-key KEY
  --env-file FILE       .env file path (default: .env)

Output:
  --format {table,json,csv,html}   (default: table)
  -o, --out FILE        Write to file
  --min-verdict LEVEL   Filter: clean / suspicious / likely_malicious / malicious
  --verbose             Show raw per-source data (table mode)

Rate limiting:
  --delay SECONDS       Delay between IPs when VirusTotal active (default: 16)
```

## Scoring

| Score | Verdict |
|---|---|
| 0–15 | CLEAN |
| 16–40 | SUSPICIOUS |
| 41–70 | LIKELY MALICIOUS |
| 71–100 | MALICIOUS |

The combined score is a weighted average: AbuseIPDB × 1.5, VirusTotal × 1.5, Shodan × 0.8.

### Per-source scoring

- **AbuseIPDB** — uses `abuseConfidenceScore` directly (0–100)
- **VirusTotal** — `(malicious + 0.5 × suspicious) / total_engines × 100`, adjusted for negative reputation
- **Shodan** — derived from critical open ports (telnet, RDP, SMB, VNC), CVE count, and malicious tags

## Architecture

```
threat_intel/
├── models.py            # Verdict, SourceResult, IPThreatReport, ThreatSummary
├── enricher.py          # Orchestrates parallel source queries
├── cli.py               # argparse CLI, .env loading, input parsing
├── sources/
│   ├── base.py          # BaseSource with throttling + error handling
│   ├── abuseipdb.py     # AbuseIPDB /v2/check
│   ├── virustotal.py    # VirusTotal /api/v3/ip_addresses/{ip}
│   └── shodan.py        # Shodan /shodan/host/{ip}
└── reporters/
    ├── console.py       # Rich terminal table
    └── exporters.py     # JSON, CSV, HTML
```

## Running Tests

```bash
pip install pytest
pytest tests/ -v
```

## License

MIT
