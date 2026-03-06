"""Shodan API client (free tier — host lookup only).

Free tier: no credits required for /shodan/host/{ip} lookups.
Docs: https://developer.shodan.io/api
"""

from typing import Dict, List, Optional

from ..models import SourceResult, Verdict
from .base import APIError, BaseSource

_API_URL = "https://api.shodan.io/shodan/host/{ip}"

# Ports commonly associated with attack surface / exposed services
_HIGH_RISK_PORTS = {21, 22, 23, 25, 53, 80, 110, 111, 135, 137, 138, 139,
                   143, 389, 443, 445, 512, 513, 514, 1433, 1521, 2049, 3306,
                   3389, 4444, 5432, 5900, 5985, 5986, 6379, 8080, 8443,
                   27017, 50000}

_CRITICAL_PORTS = {23, 445, 3389, 4444, 5900}  # Telnet, SMB, RDP, shells, VNC


def _score_from_shodan(ports: List[int], vulns: List[str], tags: List[str]) -> float:
    """Derive a risk score from Shodan host data."""
    score = 0.0

    # Open critical ports
    critical_open = [p for p in ports if p in _CRITICAL_PORTS]
    score += len(critical_open) * 15

    # High-risk ports
    high_risk_open = [p for p in ports if p in _HIGH_RISK_PORTS - _CRITICAL_PORTS]
    score += min(len(high_risk_open) * 5, 30)

    # Known vulnerabilities
    score += min(len(vulns) * 10, 40)

    # Shodan tags
    bad_tags = {"malware", "c2", "scanner", "botnet", "tor", "vpn", "proxy"}
    for t in tags:
        if t.lower() in bad_tags:
            score += 20

    return min(score, 100.0)


class ShodanSource(BaseSource):
    name = "shodan"
    _min_interval = 1.0  # free tier: 1 req/sec

    def enrich(self, ip: str) -> SourceResult:
        if not self.available:
            return self._error_result(ip, "API key not configured (set SHODAN_KEY)")

        try:
            resp = self._get(_API_URL.format(ip=ip), params={"key": self.api_key})
        except APIError as exc:
            return self._error_result(ip, str(exc))

        if resp.status_code == 401:
            return self._error_result(ip, "Invalid API key")
        if resp.status_code == 404:
            return SourceResult(
                source=self.name, ip=ip, score=0.0,
                verdict=Verdict.CLEAN, tags=["no-shodan-record"],
            )
        if resp.status_code == 429:
            return self._error_result(ip, "Rate limit exceeded")
        if not resp.ok:
            return self._error_result(ip, f"HTTP {resp.status_code}: {resp.text[:200]}")

        data: Dict = resp.json()
        ports: List[int] = data.get("ports", [])
        vulns: List[str] = list(data.get("vulns", {}).keys())
        shodan_tags: List[str] = data.get("tags", [])
        country: Optional[str] = data.get("country_code") or data.get("country_name")
        isp: Optional[str] = data.get("isp") or data.get("org")
        hostnames: List[str] = data.get("hostnames", [])
        domains: List[str] = data.get("domains", [])
        os_info: Optional[str] = data.get("os")
        last_update: Optional[str] = data.get("last_update")

        score = _score_from_shodan(ports, vulns, shodan_tags)
        tags: List[str] = []

        if ports:
            tags.append(f"open-ports:{','.join(str(p) for p in sorted(ports)[:10])}")
        if vulns:
            tags.extend(vulns[:5])  # show top 5 CVEs as tags
        if shodan_tags:
            tags.extend(shodan_tags)
        if hostnames:
            tags.append(f"hostname:{hostnames[0]}")
        if os_info:
            tags.append(f"os:{os_info}")

        return SourceResult(
            source=self.name,
            ip=ip,
            score=round(score, 1),
            verdict=Verdict.from_score(score),
            country=country,
            isp=isp,
            tags=tags,
            raw={
                "ports": ports,
                "vulns": vulns,
                "tags": shodan_tags,
                "hostnames": hostnames,
                "domains": domains,
                "org": data.get("org"),
                "isp": isp,
                "os": os_info,
                "last_update": last_update,
                "country_code": country,
                "city": data.get("city"),
                "asn": data.get("asn"),
            },
        )
