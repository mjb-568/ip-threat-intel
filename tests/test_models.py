"""Tests for models, enricher logic, and reporters (no live API calls)."""

import json
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

from threat_intel.enricher import (
    ThreatEnricher,
    _extract_ips_from_file,
    _extract_ips_from_log_sentinel,
)
from threat_intel.models import IPThreatReport, SourceResult, ThreatSummary, Verdict
from threat_intel.reporters.exporters import export_csv, export_html, export_json


# ── Verdict scoring ──────────────────────────────────────────────────────────

class TestVerdict:
    def test_score_0_is_clean(self):
        assert Verdict.from_score(0) == Verdict.CLEAN

    def test_score_15_is_clean(self):
        assert Verdict.from_score(15) == Verdict.CLEAN

    def test_score_16_is_suspicious(self):
        assert Verdict.from_score(16) == Verdict.SUSPICIOUS

    def test_score_40_is_suspicious(self):
        assert Verdict.from_score(40) == Verdict.SUSPICIOUS

    def test_score_41_is_likely_malicious(self):
        assert Verdict.from_score(41) == Verdict.LIKELY_MALICIOUS

    def test_score_70_is_likely_malicious(self):
        assert Verdict.from_score(70) == Verdict.LIKELY_MALICIOUS

    def test_score_71_is_malicious(self):
        assert Verdict.from_score(71) == Verdict.MALICIOUS

    def test_score_100_is_malicious(self):
        assert Verdict.from_score(100) == Verdict.MALICIOUS

    def test_score_none_is_unknown(self):
        assert Verdict.from_score(None) == Verdict.UNKNOWN


# ── IPThreatReport aggregation ───────────────────────────────────────────────

def _make_result(source: str, score: float, tags=None, error=None) -> SourceResult:
    return SourceResult(
        source=source, ip="1.2.3.4",
        score=score if error is None else None,
        verdict=Verdict.from_score(score) if error is None else Verdict.UNKNOWN,
        tags=tags or [],
        error=error,
    )


class TestIPThreatReport:
    def test_combined_score_average(self):
        report = IPThreatReport(ip="1.2.3.4", results=[
            _make_result("abuseipdb", 80),
            _make_result("virustotal", 60),
            _make_result("shodan", 20),
        ])
        # Weighted: abuseipdb(80*1.5) + virustotal(60*1.5) + shodan(20*0.8) / (1.5+1.5+0.8)
        assert report.combined_score is not None
        assert 40 < report.combined_score < 80

    def test_errored_sources_excluded_from_score(self):
        report = IPThreatReport(ip="1.2.3.4", results=[
            _make_result("abuseipdb", 90),
            _make_result("virustotal", 0, error="rate limited"),
        ])
        assert report.combined_score == pytest.approx(90.0, abs=1)

    def test_all_errors_yields_none_score(self):
        report = IPThreatReport(ip="1.2.3.4", results=[
            _make_result("abuseipdb", 0, error="no key"),
            _make_result("virustotal", 0, error="no key"),
        ])
        assert report.combined_score is None
        assert report.verdict == Verdict.UNKNOWN

    def test_all_tags_deduped(self):
        report = IPThreatReport(ip="1.2.3.4", results=[
            _make_result("abuseipdb", 50, tags=["scanner", "datacenter"]),
            _make_result("virustotal", 50, tags=["scanner", "malware"]),
        ])
        tags = report.all_tags
        assert tags.count("scanner") == 1
        assert "datacenter" in tags
        assert "malware" in tags

    def test_result_for_returns_correct_source(self):
        r = _make_result("shodan", 30)
        report = IPThreatReport(ip="1.2.3.4", results=[r])
        assert report.result_for("shodan") is r
        assert report.result_for("virustotal") is None

    def test_to_dict_structure(self):
        report = IPThreatReport(ip="1.2.3.4", results=[_make_result("abuseipdb", 85)])
        d = report.to_dict()
        assert d["ip"] == "1.2.3.4"
        assert "combined_score" in d
        assert "verdict" in d
        assert "sources" in d
        assert "abuseipdb" in d["sources"]


# ── ThreatSummary ─────────────────────────────────────────────────────────────

class TestThreatSummary:
    def _summary(self):
        return ThreatSummary(
            sources_used=["abuseipdb", "virustotal"],
            reports=[
                IPThreatReport("1.1.1.1", [_make_result("abuseipdb", 90)]),   # malicious
                IPThreatReport("2.2.2.2", [_make_result("abuseipdb", 50)]),   # likely_malicious
                IPThreatReport("3.3.3.3", [_make_result("abuseipdb", 20)]),   # suspicious
                IPThreatReport("4.4.4.4", [_make_result("abuseipdb", 5)]),    # clean
            ],
        )

    def test_malicious_count(self):
        assert len(self._summary().malicious) == 1

    def test_likely_malicious_count(self):
        assert len(self._summary().likely_malicious) == 1

    def test_suspicious_count(self):
        assert len(self._summary().suspicious) == 1

    def test_clean_count(self):
        assert len(self._summary().clean) == 1

    def test_to_dict_has_summary(self):
        d = self._summary().to_dict()
        assert d["total_ips"] == 4
        assert "summary" in d
        assert d["summary"]["malicious"] == 1


# ── Input extraction ──────────────────────────────────────────────────────────

class TestInputExtraction:
    def test_extract_from_text_file(self, tmp_path):
        f = tmp_path / "ips.txt"
        f.write_text("1.2.3.4\n# comment\n5.6.7.8\n\n9.9.9.9\n")
        result = _extract_ips_from_file(f)
        assert result == ["1.2.3.4", "5.6.7.8", "9.9.9.9"]

    def test_extract_from_log_sentinel_json(self, tmp_path):
        data = {
            "events": [
                {"source_ip": "10.0.0.1", "event_type": "failed_login"},
                {"source_ip": "192.168.1.50", "event_type": "brute_force"},
                {"source_ip": "203.0.113.5", "event_type": "suspicious_agent"},
                {"source_ip": None, "event_type": "failed_login"},
                {"source_ip": "203.0.113.5", "event_type": "sql_injection"},  # duplicate
            ]
        }
        f = tmp_path / "report.json"
        f.write_text(json.dumps(data))
        result = _extract_ips_from_log_sentinel(f)
        # 203.0.113.5 deduplicated
        assert "203.0.113.5" in result
        assert result.count("203.0.113.5") == 1
        # None filtered
        assert None not in result


# ── AbuseIPDB source (mocked) ────────────────────────────────────────────────

class TestAbuseIPDBSource:
    def _mock_response(self, json_data: dict, status: int = 200):
        mock = MagicMock()
        mock.status_code = status
        mock.ok = status < 400
        mock.json.return_value = json_data
        mock.text = str(json_data)
        return mock

    def test_successful_response_high_score(self):
        from threat_intel.sources.abuseipdb import AbuseIPDBSource
        src = AbuseIPDBSource(api_key="testkey")
        resp = self._mock_response({
            "data": {
                "abuseConfidenceScore": 87,
                "countryCode": "CN",
                "isp": "China Telecom",
                "totalReports": 45,
                "numDistinctUsers": 12,
                "usageType": "Data Center/Web Hosting/Transit",
                "isWhitelisted": False,
                "lastReportedAt": "2024-01-15T08:00:00+00:00",
                "hostnames": [],
                "domain": "chinatelecom.com.cn",
            }
        })
        with patch.object(src, "_get", return_value=resp):
            result = src.enrich("1.2.3.4")
        assert result.score == 87.0
        assert result.verdict == Verdict.MALICIOUS
        assert result.country == "CN"
        assert result.isp == "China Telecom"
        assert result.error is None

    def test_missing_api_key_returns_error(self):
        from threat_intel.sources.abuseipdb import AbuseIPDBSource
        src = AbuseIPDBSource(api_key=None)
        result = src.enrich("1.2.3.4")
        assert result.error is not None
        assert result.verdict == Verdict.UNKNOWN

    def test_401_returns_error(self):
        from threat_intel.sources.abuseipdb import AbuseIPDBSource
        src = AbuseIPDBSource(api_key="badkey")
        resp = self._mock_response({}, status=401)
        with patch.object(src, "_get", return_value=resp):
            result = src.enrich("1.2.3.4")
        assert result.error is not None

    def test_rate_limited_returns_error(self):
        from threat_intel.sources.abuseipdb import AbuseIPDBSource
        src = AbuseIPDBSource(api_key="testkey")
        resp = self._mock_response({}, status=429)
        with patch.object(src, "_get", return_value=resp):
            result = src.enrich("1.2.3.4")
        assert result.error is not None


# ── VirusTotal source (mocked) ───────────────────────────────────────────────

class TestVirusTotalSource:
    def _mock_response(self, json_data: dict, status: int = 200):
        mock = MagicMock()
        mock.status_code = status
        mock.ok = status < 400
        mock.json.return_value = json_data
        mock.text = ""
        return mock

    def test_high_malicious_detections(self):
        from threat_intel.sources.virustotal import VirusTotalSource
        src = VirusTotalSource(api_key="testkey")
        resp = self._mock_response({
            "data": {"attributes": {
                "last_analysis_stats": {"malicious": 8, "suspicious": 2, "harmless": 50, "undetected": 10},
                "reputation": -15,
                "country": "RU",
                "as_owner": "Evil Hosting",
                "tags": ["malware"],
            }}
        })
        with patch.object(src, "_get", return_value=resp):
            result = src.enrich("1.2.3.4")
        assert result.score > 0
        assert result.verdict in (Verdict.SUSPICIOUS, Verdict.LIKELY_MALICIOUS, Verdict.MALICIOUS)
        assert "malware" in result.tags

    def test_404_returns_clean(self):
        from threat_intel.sources.virustotal import VirusTotalSource
        src = VirusTotalSource(api_key="testkey")
        resp = self._mock_response({}, status=404)
        with patch.object(src, "_get", return_value=resp):
            result = src.enrich("1.2.3.4")
        assert result.verdict == Verdict.CLEAN
        assert result.error is None

    def test_no_key_returns_error(self):
        from threat_intel.sources.virustotal import VirusTotalSource
        src = VirusTotalSource(api_key=None)
        result = src.enrich("1.2.3.4")
        assert result.error is not None


# ── Shodan source (mocked) ────────────────────────────────────────────────────

class TestShodanSource:
    def _mock_response(self, json_data: dict, status: int = 200):
        mock = MagicMock()
        mock.status_code = status
        mock.ok = status < 400
        mock.json.return_value = json_data
        mock.text = ""
        return mock

    def test_critical_ports_raise_score(self):
        from threat_intel.sources.shodan import ShodanSource
        src = ShodanSource(api_key="testkey")
        resp = self._mock_response({
            "ports": [22, 23, 3389, 445, 80],  # 23, 3389, 445 are critical
            "vulns": {"CVE-2021-44228": {"cvss": 10.0}},  # Shodan returns a dict
            "tags": ["malware"],
            "country_code": "CN",
            "isp": "Bad ISP",
            "hostnames": [],
        })
        with patch.object(src, "_get", return_value=resp):
            result = src.enrich("1.2.3.4")
        assert result.score > 30

    def test_no_record_returns_clean(self):
        from threat_intel.sources.shodan import ShodanSource
        src = ShodanSource(api_key="testkey")
        resp = self._mock_response({}, status=404)
        with patch.object(src, "_get", return_value=resp):
            result = src.enrich("1.2.3.4")
        assert result.verdict == Verdict.CLEAN


# ── Exporter smoke tests ──────────────────────────────────────────────────────

class TestExporters:
    def _sample_summary(self):
        return ThreatSummary(
            sources_used=["abuseipdb", "virustotal"],
            reports=[
                IPThreatReport("1.1.1.1", [
                    _make_result("abuseipdb", 90, tags=["scanner"]),
                    _make_result("virustotal", 80, tags=["malware"]),
                ]),
                IPThreatReport("8.8.8.8", [
                    _make_result("abuseipdb", 0),
                    _make_result("virustotal", 0),
                ]),
            ],
        )

    def test_json_export_valid(self, tmp_path):
        out = tmp_path / "report.json"
        export_json(self._sample_summary(), out)
        data = json.loads(out.read_text())
        assert data["total_ips"] == 2
        assert len(data["reports"]) == 2

    def test_csv_export_has_header(self, tmp_path):
        out = tmp_path / "report.csv"
        export_csv(self._sample_summary(), out)
        lines = out.read_text().splitlines()
        assert lines[0].startswith("ip,")
        assert len(lines) == 3  # header + 2 rows

    def test_html_export_contains_ip(self, tmp_path):
        out = tmp_path / "report.html"
        export_html(self._sample_summary(), out)
        html = out.read_text()
        assert "1.1.1.1" in html
        assert "8.8.8.8" in html
        assert "<!DOCTYPE html>" in html
