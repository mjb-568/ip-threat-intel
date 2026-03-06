"""VirusTotal API v3 client.

Free tier: 4 requests/minute, 500/day.
Docs: https://developers.virustotal.com/reference/ip-object
"""

from typing import Dict, Optional

from ..models import SourceResult, Verdict
from .base import APIError, BaseSource

_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

# Seconds between requests — 4/min means 15s to be safe
_VT_INTERVAL = 15.0


class VirusTotalSource(BaseSource):
    name = "virustotal"
    _min_interval = _VT_INTERVAL

    def enrich(self, ip: str) -> SourceResult:
        if not self.available:
            return self._error_result(ip, "API key not configured (set VIRUSTOTAL_KEY)")

        try:
            resp = self._get(
                _API_URL.format(ip=ip),
                headers={"x-apikey": self.api_key},
            )
        except APIError as exc:
            return self._error_result(ip, str(exc))

        if resp.status_code == 401:
            return self._error_result(ip, "Invalid API key")
        if resp.status_code == 404:
            return SourceResult(
                source=self.name, ip=ip, score=0.0,
                verdict=Verdict.CLEAN, tags=["no-records"],
            )
        if resp.status_code == 429:
            return self._error_result(ip, "Rate limit exceeded — VirusTotal free tier: 4 req/min")
        if not resp.ok:
            return self._error_result(ip, f"HTTP {resp.status_code}: {resp.text[:200]}")

        attrs: Dict = resp.json().get("data", {}).get("attributes", {})
        stats: Dict = attrs.get("last_analysis_stats", {})

        malicious: int = stats.get("malicious", 0)
        suspicious: int = stats.get("suspicious", 0)
        harmless: int = stats.get("harmless", 0)
        undetected: int = stats.get("undetected", 0)
        total = malicious + suspicious + harmless + undetected

        # Score: proportion of malicious + 0.5 * suspicious detections, scaled to 100
        if total > 0:
            score = ((malicious + 0.5 * suspicious) / total) * 100
        else:
            score = 0.0

        reputation: int = attrs.get("reputation", 0)
        # Negative reputation bumps score up slightly
        if reputation < 0:
            score = min(100.0, score + min(abs(reputation) * 0.5, 20))

        country: Optional[str] = attrs.get("country")
        isp: Optional[str] = attrs.get("as_owner") or attrs.get("network")
        vt_tags = attrs.get("tags") or []

        tags = list(vt_tags)
        if malicious > 0:
            tags.append(f"{malicious}/{total}-engines-malicious")
        if suspicious > 0:
            tags.append(f"{suspicious}/{total}-engines-suspicious")
        if reputation < -10:
            tags.append(f"reputation:{reputation}")

        return SourceResult(
            source=self.name,
            ip=ip,
            score=round(score, 1),
            verdict=Verdict.from_score(score),
            country=country,
            isp=isp,
            tags=tags,
            raw={
                "analysis_stats": stats,
                "reputation": reputation,
                "as_owner": isp,
                "network": attrs.get("network"),
                "country": country,
                "continent": attrs.get("continent"),
                "regional_internet_registry": attrs.get("regional_internet_registry"),
                "whois": attrs.get("whois", "")[:500] if attrs.get("whois") else None,
            },
        )
