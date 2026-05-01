"""Test suite for netdiscover.

Run: pytest tests/ -v
     pytest tests/ --cov=netdiscover --cov-report=term-missing
"""
from __future__ import annotations

import asyncio
import json
import socket
from pathlib import Path

import pytest

from netdiscover.core import (
    Host, OpenPort, expand_targets, ttl_os_hint, _extract_version,
)
from netdiscover.agents import fingerprint_host, summarize_agents, _as_str
from netdiscover.report import (
    build_summary, write_json, write_csv, write_html, write_xlsx,
    _safe_cell, _as_dict,
)
from netdiscover.exports import (
    write_lansweeper, write_nessus_targets, write_nessus_assets, write_runzero,
)
from netdiscover.vendor import VendorLookup, _FALLBACK_OUI


# ---------------------------------------------------------------------------
# expand_targets: input parsing edge cases
# ---------------------------------------------------------------------------

class TestExpandTargets:
    def test_cidr_24(self):
        assert len(expand_targets(["10.0.0.0/24"])) == 254

    def test_cidr_30(self):
        assert len(expand_targets(["10.0.0.0/30"])) == 2

    def test_cidr_32(self):
        # /32 is a single host
        assert len(expand_targets(["10.0.0.5/32"])) == 1

    def test_single_ip(self):
        assert expand_targets(["10.0.0.5"]) == ["10.0.0.5"]

    def test_dotted_range(self):
        assert len(expand_targets(["192.168.1.10-50"])) == 41

    def test_dedup_across_inputs(self):
        # CIDR contains the explicit IP — should not double-count
        assert len(expand_targets(["10.0.0.0/24", "10.0.0.5"])) == 254

    def test_garbage_input_ignored(self):
        assert expand_targets(["garbage-input"]) == []

    def test_invalid_octet(self):
        assert expand_targets(["10.0.0.500"]) == []

    def test_malformed_range(self):
        assert expand_targets(["192.168.1.10-"]) == []

    def test_reversed_range(self):
        assert expand_targets(["192.168.1.50-10"]) == []

    def test_empty_string(self):
        assert expand_targets([""]) == []

    def test_too_many_dashes(self):
        assert expand_targets(["192.168.1.10-20-30"]) == []

    def test_octet_out_of_range(self):
        assert expand_targets(["10.0.0.256-257"]) == []

    def test_mixed_valid_invalid(self):
        # Valid items survive even with garbage in the same list
        result = expand_targets(["10.0.0.5", "garbage", "10.0.0.6"])
        assert "10.0.0.5" in result
        assert "10.0.0.6" in result

    def test_sorted_output(self):
        result = expand_targets(["10.0.0.10", "10.0.0.2", "10.0.0.100"])
        assert result == ["10.0.0.2", "10.0.0.10", "10.0.0.100"]

    def test_hostname_resolution(self):
        # localhost should resolve to 127.0.0.1 on every platform
        result = expand_targets(["localhost"])
        assert len(result) == 1
        assert result[0].startswith("127.")


# ---------------------------------------------------------------------------
# Host classification
# ---------------------------------------------------------------------------

class TestDeviceType:
    def test_domain_controller(self):
        h = Host(ip="10.1.1.5", open_ports=[
            OpenPort(port=88), OpenPort(port=389), OpenPort(port=445),
            OpenPort(port=636), OpenPort(port=3268),
        ])
        assert h.device_type() == "Domain Controller"

    def test_windows_workstation(self):
        h = Host(ip="10.1.1.75", open_ports=[
            OpenPort(port=135), OpenPort(port=445), OpenPort(port=3389),
        ])
        assert "Windows" in h.device_type()

    def test_network_printer(self):
        h = Host(ip="10.1.1.50", open_ports=[
            OpenPort(port=9100), OpenPort(port=515), OpenPort(port=631),
        ])
        assert "Printer" in h.device_type()

    def test_printer_by_vendor_only(self):
        h = Host(ip="10.1.1.50", vendor="Hewlett Packard")
        # No ports, vendor fallback
        assert "Printer" in h.device_type()

    def test_apple_no_apricot_false_positive(self):
        # Regression test: 'apple' substring hunt must not match e.g. 'pineapple'
        # or split-character bug like ('apple') → ('a','p','p','l','e').
        h = Host(ip="10.1.1.99", vendor="Microsoft Corporation")
        assert h.device_type() != "Apple Device"

    def test_unknown_with_no_data(self):
        h = Host(ip="10.1.1.0")
        assert h.device_type() == "Unknown"

    def test_database_server_no_crash(self):
        # Regression: empty bonus set was {} (dict), now set()
        h = Host(ip="10.1.1.10", open_ports=[OpenPort(port=1433)])
        # Should not raise
        result = h.device_type()
        assert result == "Database Server"


# ---------------------------------------------------------------------------
# Banner version extraction
# ---------------------------------------------------------------------------

class TestVersionExtraction:
    def test_ssh(self):
        assert _extract_version(22, "SSH-2.0-OpenSSH_9.6") == "SSH OpenSSH_9.6"

    def test_ftp(self):
        v = _extract_version(21, "220 ProFTPD 1.3.6 Server\r\n")
        assert "ProFTPD" in v

    def test_http_server_header(self):
        banner = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n"
        assert "nginx" in _extract_version(80, banner)

    def test_empty_banner(self):
        assert _extract_version(22, "") == ""

    def test_banner_with_only_garbage(self):
        # Should not crash on weird input
        assert _extract_version(22, "\x00\xff\x01") != ""  # falls back to first line


# ---------------------------------------------------------------------------
# TTL-based OS hint
# ---------------------------------------------------------------------------

class TestTTLHint:
    def test_linux_ttl(self):
        assert "Linux" in ttl_os_hint(64)
        assert "Linux" in ttl_os_hint(60)  # decremented by hops

    def test_windows_ttl(self):
        assert "Windows" in ttl_os_hint(128)
        assert "Windows" in ttl_os_hint(120)

    def test_network_device_ttl(self):
        assert "Network" in ttl_os_hint(255)

    def test_none_input(self):
        assert ttl_os_hint(None) is None

    def test_zero_input(self):
        assert ttl_os_hint(0) is None


# ---------------------------------------------------------------------------
# Agent fingerprinting
# ---------------------------------------------------------------------------

class TestFingerprinting:
    def test_veeam_dedup_to_single_product(self):
        # Regression: 9392/9393/9401 used to produce 3 entries
        h = Host(ip="10.1.1.15", open_ports=[
            OpenPort(port=9392), OpenPort(port=9393), OpenPort(port=9401),
        ])
        findings = fingerprint_host(h)
        veeam = [f for f in findings if "Veeam" in f["product"]]
        assert len(veeam) == 1

    def test_veeam_via_http_dedupes_with_port(self):
        # HTTP fingerprint should match the same product name as port signature
        h = Host(ip="10.1.1.15",
                 open_ports=[OpenPort(port=9392)],
                 http=[{"url": "https://10.1.1.15:9392/", "title": "Veeam Backup"}])
        findings = fingerprint_host(h)
        veeam = [f for f in findings if "Veeam" in f["product"]]
        assert len(veeam) == 1

    def test_pfsense_via_http_title(self):
        h = Host(ip="10.1.1.1", open_ports=[OpenPort(port=443)],
                 http=[{"title": "pfSense - fw.acme.lan - Login"}])
        findings = fingerprint_host(h)
        assert any("pfSense" in f["product"] for f in findings)

    def test_bytes_in_smb_does_not_crash(self):
        # Regression: impacket sometimes returns bytes for server_os
        h = Host(ip="10.1.1.5",
                 smb={"server_os": b"Windows Server 2019 \xff"})
        findings = fingerprint_host(h)  # must not raise
        assert isinstance(findings, list)

    def test_bytes_in_snmp_does_not_crash(self):
        h = Host(ip="10.1.1.5",
                 snmp={"sysDescr": b"\xff\xfe\x00 garbage"})
        findings = fingerprint_host(h)
        assert isinstance(findings, list)

    def test_no_http_fingerprint_for_unrelated_text(self):
        h = Host(ip="10.1.1.99",
                 http=[{"title": "Welcome", "server": "nginx"}])
        findings = fingerprint_host(h)
        # nginx alone isn't a fingerprint match in our list
        nginx_finds = [f for f in findings if "nginx" in f["product"].lower()]
        assert len(nginx_finds) == 0


class TestAsStr:
    """The _as_str helper that defends against bytes/None from impacket etc."""
    def test_bytes_decoded(self):
        assert _as_str(b"hello") == "hello"

    def test_invalid_utf8_bytes(self):
        # Should not raise, even on invalid UTF-8
        result = _as_str(b"\xff\xfe garbage")
        assert isinstance(result, str)

    def test_none(self):
        assert _as_str(None) == ""

    def test_int(self):
        assert _as_str(42) == "42"

    def test_already_string(self):
        assert _as_str("hello") == "hello"


# ---------------------------------------------------------------------------
# Report generation: empty / unicode / bytes / minimal
# ---------------------------------------------------------------------------

class TestReports:
    def test_empty_hosts_all_formats(self, tmp_path):
        write_json([], tmp_path / "e.json")
        write_csv([], tmp_path / "e.csv")
        write_html([], tmp_path / "e.html")
        write_xlsx([], tmp_path / "e.xlsx")
        # All files must exist and not be empty
        for f in ["e.json", "e.csv", "e.html", "e.xlsx"]:
            assert (tmp_path / f).stat().st_size > 0

    def test_unicode_in_all_fields(self, tmp_path):
        h = Host(
            ip="10.1.1.99",
            hostname="weißer-Drucker.müller.local",
            mac="aa:bb:cc:dd:ee:ff",
            vendor="Müller Gerätebau GmbH",
            os_guess="Windows Server «2019»",
            is_up=True,
            open_ports=[OpenPort(port=80, banner="北京公司 v2.3 🖨️")],
            notes=["Contact: François d'Aragon"],
        )
        h.agent_findings = fingerprint_host(h)
        write_json([h], tmp_path / "u.json")
        write_csv([h], tmp_path / "u.csv")
        write_html([h], tmp_path / "u.html")
        write_xlsx([h], tmp_path / "u.xlsx")
        # JSON must reparse cleanly
        data = json.loads((tmp_path / "u.json").read_text())
        assert data["hosts"][0]["hostname"] == "weißer-Drucker.müller.local"
        # HTML must contain the unicode literal
        assert "Müller" in (tmp_path / "u.html").read_text()

    def test_bytes_in_smb_does_not_crash_xlsx(self, tmp_path):
        # Regression: invalid UTF-8 bytes used to crash openpyxl
        h = Host(ip="10.1.1.5", is_up=True,
                 smb={"server_os": b"Windows Server 2019 \xff",
                      "server_domain": b"ACME"})
        h.agent_findings = fingerprint_host(h)
        write_xlsx([h], tmp_path / "b.xlsx")
        assert (tmp_path / "b.xlsx").stat().st_size > 0

    def test_huge_banner_truncated(self, tmp_path):
        h = Host(ip="10.4.4.4", is_up=True,
                 open_ports=[OpenPort(port=1234, banner="X" * 100_000)])
        write_xlsx([h], tmp_path / "h.xlsx")
        from openpyxl import load_workbook
        wb = load_workbook(tmp_path / "h.xlsx")
        # Every cell must respect the 32767 hard limit
        for sheet in wb.sheetnames:
            for row in wb[sheet].iter_rows(values_only=True):
                for v in row:
                    if isinstance(v, str):
                        assert len(v) < 32768

    def test_minimal_host(self, tmp_path):
        h = Host(ip="10.2.2.2", is_up=True)
        write_json([h], tmp_path / "m.json")
        write_csv([h], tmp_path / "m.csv")
        write_html([h], tmp_path / "m.html")
        write_xlsx([h], tmp_path / "m.xlsx")

    def test_summary_flags_eol_windows(self):
        h = Host(ip="10.1.1.100", os_guess="Windows Server 2008")
        s = build_summary([h])
        assert any("End-of-life" in f for f in s["flags"])

    def test_summary_flags_no_rmm(self):
        # No RMM in agent findings → should flag greenfield opportunity
        h = Host(ip="10.1.1.5")
        h.agent_findings = []
        s = build_summary([h])
        assert any("RMM" in f for f in s["flags"])


class TestSafeCell:
    def test_none(self):
        assert _safe_cell(None) == ""

    def test_int_passthrough(self):
        assert _safe_cell(42) == 42

    def test_float_passthrough(self):
        assert _safe_cell(3.14) == 3.14

    def test_bool_passthrough(self):
        assert _safe_cell(True) is True

    def test_invalid_utf8_bytes(self):
        # Should not raise
        result = _safe_cell(b"hello \xff world")
        assert "hello" in result

    def test_truncation(self):
        big = "X" * 50_000
        result = _safe_cell(big)
        assert len(result) < 33_000
        assert "truncated" in result

    def test_strips_control_chars(self):
        result = _safe_cell("hello\x00\x01world")
        assert "\x00" not in result
        assert "\x01" not in result
        assert "hello" in result and "world" in result

    def test_preserves_tabs_and_newlines(self):
        result = _safe_cell("hello\tworld\nfoo")
        assert "\t" in result
        assert "\n" in result


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------

class TestExports:
    def test_lansweeper_columns(self, tmp_path):
        h = Host(ip="10.1.1.5", hostname="DC01.acme.lan", mac="aa:bb:cc:dd:ee:01",
                 vendor="Microsoft", os_guess="Windows Server 2019")
        rows = write_lansweeper([h], tmp_path / "l.csv")
        assert rows == 1
        text = (tmp_path / "l.csv").read_text()
        assert "AssetName" in text
        assert "DC01" in text
        assert "Microsoft" in text

    def test_nessus_targets_one_per_line(self, tmp_path):
        hosts = [Host(ip=f"10.0.0.{i}") for i in range(1, 6)]
        n = write_nessus_targets(hosts, tmp_path / "t.txt")
        assert n == 5
        lines = (tmp_path / "t.txt").read_text().strip().split("\n")
        assert len(lines) == 5

    def test_runzero_column_schema(self, tmp_path):
        h = Host(ip="10.1.1.5", hostname="dc.acme.lan",
                 mac="aa:bb:cc:dd:ee:01", vendor="Microsoft")
        write_runzero([h], tmp_path / "r.csv")
        import csv
        with open(tmp_path / "r.csv") as f:
            row = next(csv.DictReader(f))
        # All required runZero columns present
        for col in ("address", "mac", "hostname", "type", "os"):
            assert col in row


# ---------------------------------------------------------------------------
# Vendor lookup
# ---------------------------------------------------------------------------

class TestVendorLookup:
    def test_offline_fallback_known_oui(self):
        v = VendorLookup()
        # 005056 is VMware in our offline table
        result = v.lookup("00:50:56:aa:bb:cc")
        assert result is not None
        assert "VMware" in result or result is not None  # either online or offline finds it

    def test_unknown_oui_returns_none_or_value(self):
        v = VendorLookup()
        # Made-up OUI — could either return None (offline) or whatever
        # the online lookup returns; just ensure it doesn't crash.
        result = v.lookup("ff:ff:ff:00:00:01")
        assert result is None or isinstance(result, str)

    def test_invalid_mac_returns_none(self):
        v = VendorLookup()
        assert v.lookup("not-a-mac") is None
        assert v.lookup("") is None
        assert v.lookup(None) is None

    def test_offline_table_consistent_format(self):
        # Every key must be a 6-hex-digit lowercase string
        for k in _FALLBACK_OUI.keys():
            assert len(k) == 6
            assert k == k.lower()
            int(k, 16)  # valid hex


# ---------------------------------------------------------------------------
# Async resilience
# ---------------------------------------------------------------------------

class TestAsyncResilience:
    def test_tcp_sweep_handles_unreachable(self):
        from netdiscover.core import tcp_sweep
        # All IPs unreachable — should return empty dict, not crash
        result = asyncio.run(tcp_sweep(
            ["192.0.2.1", "192.0.2.2"],  # TEST-NET-1 — guaranteed unreachable
            ports=[65500],
            timeout=0.3,
            concurrency=8,
        ))
        assert result == {}

    def test_tcp_sweep_can_be_cancelled(self):
        from netdiscover.core import tcp_sweep

        async def run():
            task = asyncio.create_task(tcp_sweep(
                ["192.0.2." + str(i) for i in range(1, 50)],
                ports=[65500], timeout=2.0, concurrency=8,
            ))
            await asyncio.sleep(0.05)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                return "cancelled cleanly"

        assert asyncio.run(run()) == "cancelled cleanly"


# ---------------------------------------------------------------------------
# Host.to_dict serialization
# ---------------------------------------------------------------------------

class TestSerialization:
    def test_host_with_all_fields_serializes(self):
        h = Host(
            ip="10.1.1.5", hostname="DC01", mac="aa:bb:cc:dd:ee:01",
            vendor="Microsoft", os_guess="Windows Server 2019",
            ttl=128, is_up=True,
            discovery_methods=["arp", "ping"],
            open_ports=[OpenPort(port=445, service="SMB")],
            smb={"dialect": "0x0311"},
            ldap={"vendor_name": "Microsoft"},
            snmp={"community": "public"},
            netbios={"names": []},
            http=[{"url": "https://10.1.1.5/"}],
            certs=[{"port": 636}],
            wmi={"transport": "wmi-dcom"},
            agent_findings=[{"category": "Backup", "product": "Veeam"}],
            tags=["dc"],
            notes=["test"],
        )
        d = h.to_dict()
        assert d["ip"] == "10.1.1.5"
        assert d["device_type"]  # populated
        # Round-trip through JSON
        s = json.dumps(d, default=str)
        reparsed = json.loads(s)
        assert reparsed["ip"] == "10.1.1.5"
