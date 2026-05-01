"""Tests for risk assessment and scan-diff modules."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from netdiscover.core import Host, OpenPort
from netdiscover.agents import fingerprint_host
from netdiscover.risk import (
    assess, overall_risk_score, _assess_smb_signing, _assess_smb_v1,
    _assess_eol_os, _assess_unencrypted_protocols, _assess_anonymous_smb,
    _assess_database_exposure, _assess_msp_gaps,
)
from netdiscover.diff import diff_reports, write_diff_html, _diff_payloads


# ---------------------------------------------------------------------------
# Risk assessment rules
# ---------------------------------------------------------------------------

class TestRiskRules:
    def test_eol_windows_10_flagged_as_eol(self):
        # Windows 10 EoS October 2025; today is April 2026 → ~6 months past
        h = Host(ip="10.1.1.1", os_guess="Windows 10 Pro")
        findings = _assess_eol_os([h.to_dict()])
        assert len(findings) >= 1
        assert findings[0].severity in ("medium", "high", "critical")

    def test_eol_2008_flagged_critical(self):
        # Server 2008 EoS January 2020 → 6+ years past, should be critical
        h = Host(ip="10.1.1.100", os_guess="Windows Server 2008")
        findings = _assess_eol_os([h.to_dict()])
        assert findings[0].severity == "critical"

    def test_eol_2019_not_flagged(self):
        # Server 2019 still in support
        h = Host(ip="10.1.1.5", os_guess="Windows Server 2019 Standard")
        findings = _assess_eol_os([h.to_dict()])
        assert findings == []

    def test_smb_signing_not_required(self):
        h = Host(ip="10.1.1.5",
                 smb={"signing_required": False})
        findings = _assess_smb_signing([h.to_dict()])
        assert len(findings) == 1
        assert findings[0].severity == "high"
        assert "CVE-2025-33073" in " ".join(findings[0].references)

    def test_smb_signing_enabled_no_finding(self):
        h = Host(ip="10.1.1.5",
                 smb={"signing_required": True})
        assert _assess_smb_signing([h.to_dict()]) == []

    def test_smbv1_critical(self):
        h = Host(ip="10.1.1.99",
                 smb={"dialect": "0x0001"})
        findings = _assess_smb_v1([h.to_dict()])
        assert len(findings) == 1
        assert findings[0].severity == "critical"
        assert findings[0].cvss >= 9.0

    def test_telnet_unencrypted(self):
        h = Host(ip="10.1.1.10",
                 open_ports=[OpenPort(port=23, service="Telnet")])
        findings = _assess_unencrypted_protocols([h.to_dict()])
        telnet = [f for f in findings if "Telnet" in f.title]
        assert len(telnet) == 1
        assert telnet[0].severity == "high"

    def test_anonymous_smb_finding(self):
        h = Host(ip="10.1.1.5",
                 smb={"anonymous_login": True})
        findings = _assess_anonymous_smb([h.to_dict()])
        assert len(findings) == 1
        assert findings[0].severity == "high"

    def test_mongodb_exposure_high(self):
        h = Host(ip="10.1.1.20",
                 open_ports=[OpenPort(port=27017, service="MongoDB")])
        findings = _assess_database_exposure([h.to_dict()])
        assert findings[0].severity == "high"

    def test_no_rmm_opportunity(self):
        h = Host(ip="10.1.1.5")
        h.agent_findings = []
        findings = _assess_msp_gaps([h.to_dict()])
        # All four "no X detected" findings since nothing was found
        titles = [f.title for f in findings]
        assert any("RMM" in t for t in titles)
        assert any("EDR" in t for t in titles)
        assert any("backup" in t.lower() for t in titles)

    def test_with_rmm_no_rmm_opportunity(self):
        h = Host(ip="10.1.1.5")
        h.agent_findings = [{"category": "RMM", "product": "Datto RMM"}]
        findings = _assess_msp_gaps([h.to_dict()])
        # RMM finding should NOT appear
        assert not any("RMM" in f.title and "No" in f.title for f in findings)


class TestRiskScore:
    def test_score_with_no_findings_is_100(self):
        result = overall_risk_score([])
        assert result["score"] == 100
        assert result["grade"] == "A"

    def test_score_with_critical_finding_low(self):
        from netdiscover.risk import Finding
        f = Finding(title="x", severity="critical", category="legacy")
        result = overall_risk_score([f])
        assert result["score"] == 80  # 100 - 20
        assert result["grade"] == "B"

    def test_score_floor_at_zero(self):
        from netdiscover.risk import Finding
        many_critical = [Finding(title=str(i), severity="critical", category="x")
                         for i in range(20)]
        result = overall_risk_score(many_critical)
        assert result["score"] == 0
        assert result["grade"] == "F"

    def test_counts_by_severity(self):
        from netdiscover.risk import Finding
        findings = [
            Finding(title="x", severity="critical", category="x"),
            Finding(title="y", severity="high", category="x"),
            Finding(title="z", severity="high", category="x"),
            Finding(title="w", severity="medium", category="x"),
        ]
        result = overall_risk_score(findings)
        counts = result["counts_by_severity"]
        assert counts["critical"] == 1
        assert counts["high"] == 2
        assert counts["medium"] == 1


class TestAssessIntegration:
    def test_full_assess_on_realistic_environment(self):
        """End-to-end: feed a realistic mixed environment, expect findings."""
        hosts = [
            Host(ip="10.1.1.1", hostname="dc.acme.lan", os_guess="Windows Server 2019",
                 smb={"signing_required": True, "dialect": "0x0311"}),
            Host(ip="10.1.1.100", hostname="legacy", os_guess="Windows Server 2008",
                 open_ports=[OpenPort(port=21), OpenPort(port=23)],
                 smb={"signing_required": False}),
            Host(ip="10.1.1.50", hostname="printer",
                 snmp={"community": "public"}),
        ]
        for h in hosts:
            h.agent_findings = fingerprint_host(h)

        findings = assess(hosts)
        assert len(findings) >= 5  # EoL, FTP, Telnet, SMB signing, no RMM, etc.

        titles = [f.title for f in findings]
        # Critical findings come first
        assert findings[0].severity == "critical"
        # Specific expected findings
        assert any("End-of-life" in t for t in titles)
        assert any("SMB signing" in t for t in titles)
        assert any("FTP" in t or "Telnet" in t for t in titles)


# ---------------------------------------------------------------------------
# Diff
# ---------------------------------------------------------------------------

class TestDiff:
    def _payload(self, hosts: list[dict], risk_grade: str = "B", risk_score: int = 80) -> dict:
        return {
            "generated_at": "2026-04-26T10:00:00+00:00",
            "meta": {"risk": {"grade": risk_grade, "score": risk_score,
                              "counts_by_severity": {}, "total_findings": 0}},
            "hosts": hosts,
        }

    def test_added_host(self):
        prev = self._payload([])
        curr = self._payload([{"ip": "10.1.1.5", "hostname": "new", "open_ports": []}])
        diff = _diff_payloads(prev, curr)
        assert diff["summary"]["added"] == 1
        assert diff["summary"]["removed"] == 0

    def test_removed_host(self):
        prev = self._payload([{"ip": "10.1.1.5", "hostname": "old", "open_ports": []}])
        curr = self._payload([])
        diff = _diff_payloads(prev, curr)
        assert diff["summary"]["removed"] == 1
        assert diff["summary"]["added"] == 0

    def test_port_changed(self):
        prev = self._payload([{"ip": "10.1.1.5", "open_ports": [{"port": 22}]}])
        curr = self._payload([{"ip": "10.1.1.5", "open_ports": [{"port": 22}, {"port": 443}]}])
        diff = _diff_payloads(prev, curr)
        assert diff["summary"]["changed"] == 1
        # The change description mentions the new port
        change_text = " ".join(diff["diffs"][0]["changes"])
        assert "443" in change_text

    def test_unchanged_host_no_diff(self):
        host = {"ip": "10.1.1.5", "hostname": "stable",
                "open_ports": [{"port": 22}],
                "agent_findings": [],
                "device_type": "Linux/Unix Host"}
        prev = self._payload([host])
        curr = self._payload([host])
        diff = _diff_payloads(prev, curr)
        assert diff["summary"]["changed"] == 0
        assert diff["summary"]["unchanged"] == 1

    def test_risk_delta(self):
        prev = self._payload([], risk_grade="C", risk_score=70)
        curr = self._payload([], risk_grade="B", risk_score=85)
        diff = _diff_payloads(prev, curr)
        assert diff["risk_change"]["prev_score"] == 70
        assert diff["risk_change"]["curr_score"] == 85

    def test_diff_reports_from_files(self, tmp_path):
        prev = self._payload([{"ip": "10.1.1.5", "hostname": "h1", "open_ports": []}])
        curr = self._payload([{"ip": "10.1.1.5", "hostname": "h1", "open_ports": [{"port": 80}]},
                               {"ip": "10.1.1.6", "hostname": "h2", "open_ports": []}])
        (tmp_path / "p.json").write_text(json.dumps(prev))
        (tmp_path / "c.json").write_text(json.dumps(curr))

        d = diff_reports(tmp_path / "p.json", tmp_path / "c.json")
        assert d["summary"]["added"] == 1
        assert d["summary"]["changed"] == 1

        # HTML output
        write_diff_html(d, tmp_path / "diff.html")
        assert (tmp_path / "diff.html").stat().st_size > 0
        text = (tmp_path / "diff.html").read_text()
        assert "10.1.1.6" in text  # added host
        assert "10.1.1.5" in text  # changed host
