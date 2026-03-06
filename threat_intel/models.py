"""Core data models for ip-threat-intel."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class Verdict(str, Enum):
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    LIKELY_MALICIOUS = "likely_malicious"
    MALICIOUS = "malicious"
    UNKNOWN = "unknown"

    @property
    def color(self) -> str:
        return {
            "clean": "green",
            "suspicious": "yellow",
            "likely_malicious": "bold red",
            "malicious": "bold white on red",
            "unknown": "dim white",
        }[self.value]

    @property
    def html_class(self) -> str:
        return self.value.replace("_", "-")

    @property
    def label(self) -> str:
        return self.value.replace("_", " ").upper()

    @classmethod
    def from_score(cls, score: Optional[float]) -> "Verdict":
        if score is None:
            return cls.UNKNOWN
        if score <= 15:
            return cls.CLEAN
        if score <= 40:
            return cls.SUSPICIOUS
        if score <= 70:
            return cls.LIKELY_MALICIOUS
        return cls.MALICIOUS


@dataclass
class SourceResult:
    """Result from a single threat intelligence source."""

    source: str
    ip: str
    score: Optional[float]        # 0–100 normalised risk score
    verdict: Verdict
    country: Optional[str] = None
    isp: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None
    queried_at: Optional[datetime] = field(default_factory=datetime.utcnow)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "score": round(self.score, 1) if self.score is not None else None,
            "verdict": self.verdict.value,
            "country": self.country,
            "isp": self.isp,
            "tags": self.tags,
            "error": self.error,
            "queried_at": self.queried_at.isoformat() if self.queried_at else None,
            "data": self.raw,
        }


@dataclass
class IPThreatReport:
    """Consolidated threat report for a single IP address."""

    ip: str
    results: List[SourceResult] = field(default_factory=list)
    generated_at: datetime = field(default_factory=datetime.utcnow)

    @property
    def combined_score(self) -> Optional[float]:
        scores = [r.score for r in self.results if r.score is not None and r.error is None]
        if not scores:
            return None
        # Weighted: give more weight to AbuseIPDB and VirusTotal
        weights = {"abuseipdb": 1.5, "virustotal": 1.5, "shodan": 0.8}
        total_w = total_ws = 0.0
        for r in self.results:
            if r.score is not None and r.error is None:
                w = weights.get(r.source, 1.0)
                total_ws += r.score * w
                total_w += w
        return total_ws / total_w if total_w else None

    @property
    def verdict(self) -> Verdict:
        return Verdict.from_score(self.combined_score)

    @property
    def all_tags(self) -> List[str]:
        seen: Dict[str, None] = {}
        for r in self.results:
            for t in r.tags:
                seen[t] = None
        return list(seen)

    @property
    def country(self) -> Optional[str]:
        for r in self.results:
            if r.country:
                return r.country
        return None

    @property
    def isp(self) -> Optional[str]:
        for r in self.results:
            if r.isp:
                return r.isp
        return None

    def result_for(self, source: str) -> Optional[SourceResult]:
        return next((r for r in self.results if r.source == source), None)

    def to_dict(self) -> Dict[str, Any]:
        score = self.combined_score
        return {
            "ip": self.ip,
            "combined_score": round(score, 1) if score is not None else None,
            "verdict": self.verdict.value,
            "country": self.country,
            "isp": self.isp,
            "tags": self.all_tags,
            "generated_at": self.generated_at.isoformat(),
            "sources": {r.source: r.to_dict() for r in self.results},
        }


@dataclass
class ThreatSummary:
    """Top-level result containing reports for all queried IPs."""

    reports: List[IPThreatReport] = field(default_factory=list)
    generated_at: datetime = field(default_factory=datetime.utcnow)
    sources_used: List[str] = field(default_factory=list)

    @property
    def malicious(self) -> List[IPThreatReport]:
        return [r for r in self.reports if r.verdict == Verdict.MALICIOUS]

    @property
    def likely_malicious(self) -> List[IPThreatReport]:
        return [r for r in self.reports if r.verdict == Verdict.LIKELY_MALICIOUS]

    @property
    def suspicious(self) -> List[IPThreatReport]:
        return [r for r in self.reports if r.verdict == Verdict.SUSPICIOUS]

    @property
    def clean(self) -> List[IPThreatReport]:
        return [r for r in self.reports if r.verdict == Verdict.CLEAN]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "generated_at": self.generated_at.isoformat(),
            "sources_used": self.sources_used,
            "total_ips": len(self.reports),
            "summary": {
                "malicious": len(self.malicious),
                "likely_malicious": len(self.likely_malicious),
                "suspicious": len(self.suspicious),
                "clean": len(self.clean),
                "unknown": len(self.reports) - len(self.malicious) - len(self.likely_malicious)
                          - len(self.suspicious) - len(self.clean),
            },
            "reports": [r.to_dict() for r in self.reports],
        }
