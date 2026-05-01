"""Export inventory to formats importable by common MSP/pentest tools.

Each exporter is a plain CSV file because every tool below either accepts
CSV directly or provides a CSV-to-native bridge. The column names match
each tool's documented import schema.

Exporters:
  - Lansweeper asset CSV import
  - Nessus / Tenable target list (simple) + asset CSV
  - runZero (formerly Rumble) asset import CSV

Run after `build_summary()` has populated Host objects.
"""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable


def _as_dict(host) -> dict:
    return host.to_dict() if hasattr(host, "to_dict") else dict(host)


def _best_type(h: dict) -> str:
    return h.get("device_type") or "Unknown"


def _notes(h: dict) -> str:
    notes = list(h.get("notes") or [])
    smb = h.get("smb") or {}
    if smb.get("server_domain"):
        notes.append(f"Domain: {smb['server_domain']}")
    if smb.get("dialect"):
        notes.append(f"SMB dialect {smb['dialect']}")
    agents = [a["product"] for a in h.get("agent_findings") or []]
    if agents:
        notes.append("Products: " + "; ".join(sorted(set(agents))))
    return " | ".join(notes)[:500]


# ---------------------------------------------------------------------------
# Lansweeper
# ---------------------------------------------------------------------------
# Schema reference: Lansweeper "Manual asset import" expects a CSV with
# at least AssetName + one identifier. Extended fields below match the
# standard manual-import template fields.

LANSWEEPER_COLUMNS = [
    "AssetName", "AssetType", "Domain", "IPAddress", "Mac",
    "Manufacturer", "Model", "SerialNumber", "OperatingSystem",
    "OperatingSystemVersion", "Description",
]


def write_lansweeper(hosts: Iterable, path: str | Path) -> int:
    """Write a Lansweeper-compatible CSV. Returns rows written."""
    rows = []
    for h in (_as_dict(x) for x in hosts):
        wmi = (h.get("wmi") or {}).get("summary") or {}

        name = (h.get("hostname") or wmi.get("hostname") or h.get("ip") or "").split(".")[0]
        os_full = wmi.get("os") or h.get("os_guess") or ""
        os_ver = wmi.get("os_version") or ""
        manuf = wmi.get("manufacturer") or h.get("vendor") or ""
        model = wmi.get("model") or ""
        serial = wmi.get("serial") or ""
        domain = wmi.get("domain") or (h.get("smb") or {}).get("server_domain") or ""

        rows.append({
            "AssetName": name,
            "AssetType": _best_type(h),
            "Domain": domain,
            "IPAddress": h.get("ip") or "",
            "Mac": h.get("mac") or "",
            "Manufacturer": manuf,
            "Model": model,
            "SerialNumber": serial,
            "OperatingSystem": os_full,
            "OperatingSystemVersion": os_ver,
            "Description": _notes(h),
        })

    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=LANSWEEPER_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    return len(rows)


# ---------------------------------------------------------------------------
# Nessus / Tenable
# ---------------------------------------------------------------------------
# Two artifacts:
#   1) nessus-targets.txt — one IP per line, ready to paste into a scan
#      definition's "Targets" field.
#   2) nessus-assets.csv — Tenable.sc / Tenable.io "Assets" CSV layout
#      (IP, DNS, NetBIOS, MAC, OS).

NESSUS_ASSET_COLUMNS = [
    "IP Address", "DNS Name", "NetBIOS Name", "MAC Address",
    "Operating System", "Asset Type", "Notes",
]


def write_nessus_targets(hosts: Iterable, path: str | Path) -> int:
    """Plain target list — one IP per line. Handy for `Targets:` fields."""
    count = 0
    with open(path, "w", encoding="utf-8") as f:
        for h in (_as_dict(x) for x in hosts):
            ip = h.get("ip")
            if ip:
                f.write(ip + "\n")
                count += 1
    return count


def write_nessus_assets(hosts: Iterable, path: str | Path) -> int:
    """Tenable-style asset inventory CSV."""
    rows = []
    for h in (_as_dict(x) for x in hosts):
        wmi = (h.get("wmi") or {}).get("summary") or {}
        nb = ""
        for n in (h.get("netbios") or {}).get("names") or []:
            if n.get("type") == "unique" and n.get("suffix") == "0x00":
                nb = n.get("name", "")
                break
        if not nb and wmi.get("hostname"):
            nb = wmi["hostname"]

        rows.append({
            "IP Address": h.get("ip") or "",
            "DNS Name": h.get("hostname") or "",
            "NetBIOS Name": nb,
            "MAC Address": h.get("mac") or "",
            "Operating System": wmi.get("os") or h.get("os_guess") or "",
            "Asset Type": _best_type(h),
            "Notes": _notes(h),
        })

    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=NESSUS_ASSET_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    return len(rows)


# ---------------------------------------------------------------------------
# runZero (formerly Rumble)
# ---------------------------------------------------------------------------
# Schema reference: runZero's "Import assets" accepts a CSV with these
# columns. address_list and mac_list are semicolon-separated.

RUNZERO_COLUMNS = [
    "address", "address_list", "mac", "mac_list", "hostname", "hostnames",
    "type", "os", "os_version", "hw", "hw_vendor", "hw_product",
    "domain", "tags", "comments",
]


def write_runzero(hosts: Iterable, path: str | Path) -> int:
    """runZero-compatible asset CSV."""
    rows = []
    for h in (_as_dict(x) for x in hosts):
        wmi = (h.get("wmi") or {}).get("summary") or {}
        os_full = wmi.get("os") or h.get("os_guess") or ""
        tags = []
        for a in h.get("agent_findings") or []:
            tags.append(a.get("product", ""))
        tags = [t for t in tags if t]

        rows.append({
            "address": h.get("ip") or "",
            "address_list": h.get("ip") or "",
            "mac": h.get("mac") or "",
            "mac_list": h.get("mac") or "",
            "hostname": (h.get("hostname") or "").split(".")[0],
            "hostnames": h.get("hostname") or "",
            "type": _best_type(h),
            "os": os_full,
            "os_version": wmi.get("os_version") or "",
            "hw": wmi.get("model") or "",
            "hw_vendor": wmi.get("manufacturer") or h.get("vendor") or "",
            "hw_product": wmi.get("model") or "",
            "domain": wmi.get("domain") or (h.get("smb") or {}).get("server_domain") or "",
            "tags": ";".join(sorted(set(tags))),
            "comments": _notes(h),
        })

    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=RUNZERO_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    return len(rows)


# ---------------------------------------------------------------------------
# Convenience: write all three
# ---------------------------------------------------------------------------

def write_all_exports(hosts: Iterable, out_dir: str | Path) -> dict:
    """Produce every export in `out_dir/exports/`. Returns {name: path}."""
    out_dir = Path(out_dir) / "exports"
    out_dir.mkdir(parents=True, exist_ok=True)
    hosts = list(hosts)

    paths = {}
    p = out_dir / "lansweeper-assets.csv"
    write_lansweeper(hosts, p); paths["lansweeper"] = str(p)

    p = out_dir / "nessus-targets.txt"
    write_nessus_targets(hosts, p); paths["nessus_targets"] = str(p)

    p = out_dir / "nessus-assets.csv"
    write_nessus_assets(hosts, p); paths["nessus_assets"] = str(p)

    p = out_dir / "runzero-assets.csv"
    write_runzero(hosts, p); paths["runzero"] = str(p)

    return paths
