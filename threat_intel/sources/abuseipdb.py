"""AbuseIPDB API client.

Free tier: 1 000 checks/day.
Docs: https://docs.abuseipdb.com/#check-endpoint
"""

from typing import Optional

from ..models import SourceResult, Verdict
from .base import APIError, BaseSource

_API_URL = "https://api.abuseipdb.com/api/v2/check"

# Map AbuseIPDB usage types to human-readable tags
_USAGE_TYPE_TAGS = {
    "Data Center/Web Hosting/Transit": "datacenter",
    "Fixed Line ISP": "isp",
    "Mobile ISP": "mobile-isp",
    "Search Engine Spider": "search-crawler",
    "Content Delivery Network": "cdn",
    "Reserved": "reserved",
}


class AbuseIPDBSource(BaseSource):
    name = "abuseipdb"
    _min_interval = 0.2  # stay well under 1k/day

    def enrich(self, ip: str) -> SourceResult:
        if not self.available:
            return self._error_result(ip, "API key not configured (set ABUSEIPDB_KEY)")

        try:
            resp = self._get(
                _API_URL,
                headers={"Key": self.api_key, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": False},
            )
        except APIError as exc:
            return self._error_result(ip, str(exc))

        if resp.status_code == 401:
            return self._error_result(ip, "Invalid API key")
        if resp.status_code == 422:
            return self._error_result(ip, f"Invalid IP address: {ip}")
        if resp.status_code == 429:
            return self._error_result(ip, "Rate limit exceeded — try again tomorrow")
        if not resp.ok:
            return self._error_result(ip, f"HTTP {resp.status_code}: {resp.text[:200]}")

        data = resp.json().get("data", {})
        score: float = float(data.get("abuseConfidenceScore", 0))
        total_reports: int = data.get("totalReports", 0)
        num_users: int = data.get("numDistinctUsers", 0)
        country: Optional[str] = data.get("countryCode")
        isp: Optional[str] = data.get("isp") or data.get("domain")
        usage_type: str = data.get("usageType") or ""
        last_reported: Optional[str] = data.get("lastReportedAt")
        is_whitelisted: bool = data.get("isWhitelisted", False)

        tags = []
        if is_whitelisted:
            tags.append("whitelisted")
        if total_reports > 0:
            tags.append(f"{total_reports}-reports")
        if num_users > 0:
            tags.append(f"{num_users}-distinct-reporters")
        tag = _USAGE_TYPE_TAGS.get(usage_type)
        if tag:
            tags.append(tag)
        elif usage_type:
            tags.append(usage_type.lower().replace(" ", "-")[:30])

        return SourceResult(
            source=self.name,
            ip=ip,
            score=score,
            verdict=Verdict.from_score(score),
            country=country,
            isp=isp,
            tags=tags,
            raw={
                "abuse_confidence_score": score,
                "total_reports": total_reports,
                "num_distinct_users": num_users,
                "usage_type": usage_type,
                "last_reported_at": last_reported,
                "is_whitelisted": is_whitelisted,
                "country_code": country,
                "isp": isp,
                "domain": data.get("domain"),
                "hostnames": data.get("hostnames", []),
            },
        )
