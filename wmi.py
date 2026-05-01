"""Generate HTML, JSON, CSV, and XLSX reports plus a scoping summary."""
from __future__ import annotations

import csv
import html
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from .agents import summarize_agents


def _as_dict(host) -> dict:
    return host.to_dict() if hasattr(host, "to_dict") else dict(host)


def write_json(hosts: Iterable, path: str | Path, meta: dict | None = None) -> None:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "meta": meta or {},
        "hosts": [_as_dict(h) for h in hosts],
    }
    Path(path).write_text(json.dumps(payload, indent=2, default=str))


def write_csv(hosts: Iterable, path: str | Path) -> None:
    rows = []
    for h in hosts:
        d = _as_dict(h)
        wmi = (d.get("wmi") or {}).get("summary") or {}
        rows.append({
            "ip": d.get("ip", ""),
            "hostname": d.get("hostname") or wmi.get("hostname") or "",
            "mac": d.get("mac") or "",
            "vendor": d.get("vendor") or wmi.get("manufacturer") or "",
            "model": wmi.get("model") or "",
            "serial": wmi.get("serial") or "",
            "device_type": d.get("device_type") or "",
            "os_guess": d.get("os_guess") or wmi.get("os") or "",
            "os_version": wmi.get("os_version") or "",
            "domain": wmi.get("domain") or (d.get("smb") or {}).get("server_domain") or "",
            "memory_gb": wmi.get("memory_gb") or "",
            "cpus": wmi.get("logical_cpus") or "",
            "last_user": wmi.get("last_logged_user") or "",
            "last_boot": wmi.get("last_boot") or "",
            "av_products": "; ".join(wmi.get("av_products") or []),
            "agents_detected": "; ".join(wmi.get("agents_detected") or []),
            "hotfix_count": wmi.get("hotfix_count") or "",
            "latest_hotfix": wmi.get("latest_hotfix") or "",
            "software_count": wmi.get("software_count") or "",
            "open_ports": ",".join(str(p["port"]) for p in d.get("open_ports", [])),
            "services": ",".join(sorted({p.get("service", "") for p in d.get("open_ports", []) if p.get("service")})),
            "smb_os": (d.get("smb") or {}).get("server_os", ""),
            "smb_domain": (d.get("smb") or {}).get("server_domain", ""),
            "notes": " | ".join(d.get("notes", [])),
        })
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else [
            "ip", "hostname", "mac", "vendor", "device_type", "os_guess",
            "open_ports", "services", "smb_os", "smb_domain", "notes",
        ])
        w.writeheader()
        w.writerows(rows)


# ---------------------------------------------------------------------------
# MSP scoping summary
# ---------------------------------------------------------------------------

def build_summary(hosts: Iterable) -> dict:
    hosts = [_as_dict(h) for h in hosts]

    by_type = Counter(h.get("device_type") or "Unknown" for h in hosts)
    by_vendor = Counter(h.get("vendor") or "Unknown" for h in hosts)
    by_os = Counter(h.get("os_guess") or "Unknown" for h in hosts)
    services_seen = Counter()
    for h in hosts:
        for p in h.get("open_ports") or []:
            if p.get("service"):
                services_seen[p["service"]] += 1

    domains = Counter()
    for h in hosts:
        smb = h.get("smb") or {}
        d = smb.get("server_domain")
        if d:
            domains[d] += 1
        ldap = h.get("ldap") or {}
        ctx = ldap.get("naming_contexts") or []
        for n in ctx:
            n = str(n)
            if n.lower().startswith("dc="):
                domains[n] += 1

    # "Red flag" heuristics — things MSPs should flex on during scoping.
    flags: list[str] = []
    if any("windows" in (h.get("os_guess") or "").lower() and
           any(ver in (h.get("os_guess") or "") for ver in ["XP", "7 ", "Server 2003", "Server 2008"])
           for h in hosts):
        flags.append("End-of-life Windows versions detected (XP/7/2003/2008) — require mitigation or replacement.")
    if services_seen.get("SMB", 0) > 0:
        flags.append(f"{services_seen['SMB']} SMB hosts detected — verify SMBv1 is disabled and signing is required.")
    if services_seen.get("Telnet", 0) > 0:
        flags.append(f"{services_seen['Telnet']} hosts running Telnet (unencrypted) — recommend remediation.")
    if services_seen.get("FTP", 0) > 0:
        flags.append(f"{services_seen['FTP']} hosts running FTP — evaluate whether SFTP/HTTPS can replace.")
    if services_seen.get("SNMP", 0) > 0:
        flags.append(f"{services_seen['SNMP']} SNMP agents — confirm community strings aren't defaults (public/private).")
    if services_seen.get("RDP", 0) > 0:
        flags.append(f"{services_seen['RDP']} RDP endpoints — check NLA, MFA, and external exposure.")
    if services_seen.get("VNC", 0) > 0:
        flags.append(f"{services_seen['VNC']} VNC services — typically unencrypted; review or replace.")
    if any((h.get("smb") or {}).get("anonymous_login") for h in hosts):
        flags.append("One or more SMB servers accepted anonymous login — review share permissions.")
    if any((h.get("snmp") or {}).get("community") == "public" for h in hosts):
        flags.append("SNMP with default community 'public' is in use — rotate to SNMPv3 or private strings.")

    # SMB signing not required
    not_signing = [h for h in hosts
                   if (h.get("smb") or {}).get("signing_required") is False]
    if not_signing:
        flags.append(f"{len(not_signing)} SMB server(s) do not require signing — relay-attack exposure.")

    # TLS certs near expiry
    expiring_soon = []
    expired = []
    self_signed = 0
    for h in hosts:
        for c in h.get("certs") or []:
            d = c.get("days_to_expiry")
            if isinstance(d, int):
                if d < 0:
                    expired.append((h.get("ip"), c.get("port"), d))
                elif d <= 30:
                    expiring_soon.append((h.get("ip"), c.get("port"), d))
            if c.get("self_signed"):
                self_signed += 1
    if expired:
        flags.append(f"{len(expired)} TLS certificate(s) are EXPIRED — user-facing trust issues likely.")
    if expiring_soon:
        flags.append(f"{len(expiring_soon)} TLS certificate(s) expire within 30 days — renew during onboarding.")
    if self_signed > 2:
        flags.append(f"{self_signed} self-signed TLS certificate(s) in use — confirm whether this is intentional.")

    # Agent fingerprinting summary
    agents_summary = summarize_agents([_as_host_like(h) for h in hosts])

    # Flag gaps the MSP should quote
    categories_present = set(agents_summary["categories"].keys())
    if not (categories_present & {"RMM", "PSA"}):
        flags.append("No RMM platform detected — likely a greenfield opportunity for RMM/patching tooling.")
    if not (categories_present & {"EDR", "AV"}):
        flags.append("No EDR/AV management console detected on the network — confirm endpoint protection strategy.")
    if not (categories_present & {"Backup"}):
        flags.append("No backup product detected — verify backup posture (could be agentless/cloud).")
    if not (categories_present & {"Monitoring", "Monitoring/SIEM"}):
        flags.append("No on-network monitoring platform detected — quote for RMM/SNMP monitoring.")

    return {
        "total_hosts": len(hosts),
        "by_type": dict(by_type.most_common()),
        "by_vendor": dict(by_vendor.most_common(20)),
        "by_os": dict(by_os.most_common()),
        "by_service": dict(services_seen.most_common(30)),
        "domains": dict(domains.most_common()),
        "flags": flags,
        "agents": agents_summary,
        "certs_expiring_30d": expiring_soon,
        "certs_expired": expired,
    }


def _as_host_like(h_dict: dict):
    """Wrap a dict so agents.summarize_agents can treat it uniformly
    with live Host objects. Keeps attribute access working."""
    class _Shim:
        def __init__(self, d):
            self._d = d
        def __getattr__(self, k):
            return self._d.get(k)
    return _Shim(h_dict)


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

_CSS = """
:root {
  /* Light theme — default for client-facing reports */
  --bg: #ffffff;
  --bg-alt: #f8fafc;
  --fg: #0f172a;
  --fg-muted: #475569;
  --fg-soft: #64748b;
  --card: #ffffff;
  --card-hover: #f1f5f9;
  --border: #e2e8f0;
  --border-strong: #cbd5e1;
  --accent: #2563eb;
  --accent-soft: #dbeafe;

  /* Severity colors — distinct enough to read in print */
  --critical: #b91c1c;
  --critical-bg: #fee2e2;
  --critical-border: #fca5a5;
  --high: #c2410c;
  --high-bg: #ffedd5;
  --high-border: #fdba74;
  --medium: #a16207;
  --medium-bg: #fef3c7;
  --medium-border: #fcd34d;
  --low: #1e40af;
  --low-bg: #dbeafe;
  --low-border: #93c5fd;
  --info: #475569;
  --info-bg: #f1f5f9;
  --info-border: #cbd5e1;
  --good: #15803d;
  --good-bg: #dcfce7;

  /* Grades */
  --grade-a: #15803d;
  --grade-b: #65a30d;
  --grade-c: #ca8a04;
  --grade-d: #ea580c;
  --grade-f: #b91c1c;
}

@media (prefers-color-scheme: dark) {
  :root.auto-theme {
    --bg: #0f172a; --bg-alt: #1e293b; --fg: #e2e8f0;
    --fg-muted: #94a3b8; --fg-soft: #64748b;
    --card: #1e293b; --card-hover: #334155;
    --border: #334155; --border-strong: #475569;
    --accent: #38bdf8; --accent-soft: #075985;
    --critical-bg: #450a0a; --high-bg: #431407; --medium-bg: #422006;
    --low-bg: #1e3a8a; --info-bg: #1e293b;
  }
}

* { box-sizing: border-box; }
html { -webkit-font-smoothing: antialiased; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI",
               Roboto, "Helvetica Neue", Arial, sans-serif;
  background: var(--bg-alt); color: var(--fg);
  font-size: 14px; line-height: 1.5;
}

/* Header */
.report-header {
  background: var(--card);
  padding: 32px 40px;
  border-bottom: 1px solid var(--border);
}
.report-header .brand {
  font-size: 11px; letter-spacing: 0.2em; text-transform: uppercase;
  color: var(--accent); font-weight: 600;
}
.report-header h1 {
  margin: 4px 0 8px; font-size: 28px; font-weight: 700; letter-spacing: -0.01em;
}
.report-header .meta {
  color: var(--fg-soft); font-size: 13px;
  display: flex; flex-wrap: wrap; gap: 16px;
}

/* Main layout */
main {
  max-width: 1280px; margin: 0 auto;
  padding: 32px 40px; display: grid; gap: 24px;
}
.section-title {
  margin: 0 0 16px; font-size: 18px; font-weight: 700;
  color: var(--fg); letter-spacing: -0.01em;
}

/* Cards */
.card {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 12px; padding: 20px 24px;
  box-shadow: 0 1px 2px rgba(0,0,0,0.03);
}
.card h2 {
  margin: 0 0 12px; font-size: 12px; font-weight: 600;
  color: var(--fg-soft); letter-spacing: 0.08em; text-transform: uppercase;
}

/* Executive summary hero */
.exec-summary {
  background: var(--card); border: 1px solid var(--border);
  border-radius: 12px; padding: 32px;
  display: grid; gap: 24px; grid-template-columns: auto 1fr;
  align-items: center;
  box-shadow: 0 1px 2px rgba(0,0,0,0.03);
}
.score-circle {
  width: 140px; height: 140px; border-radius: 50%;
  display: flex; flex-direction: column; align-items: center; justify-content: center;
  font-weight: 700; color: white;
  position: relative;
}
.score-circle .grade { font-size: 56px; line-height: 1; margin-bottom: 4px; }
.score-circle .score { font-size: 13px; opacity: 0.9; letter-spacing: 0.05em; }
.grade-A { background: linear-gradient(135deg, #16a34a, #15803d); }
.grade-B { background: linear-gradient(135deg, #84cc16, #65a30d); }
.grade-C { background: linear-gradient(135deg, #eab308, #ca8a04); }
.grade-D { background: linear-gradient(135deg, #f97316, #ea580c); }
.grade-F { background: linear-gradient(135deg, #ef4444, #b91c1c); }

.exec-stats { display: grid; gap: 8px; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); }
.exec-stat { text-align: left; padding: 10px 14px; border-radius: 8px;
             background: var(--bg-alt); border: 1px solid var(--border); }
.exec-stat .num { font-size: 24px; font-weight: 700; line-height: 1.1; }
.exec-stat .label { font-size: 11px; color: var(--fg-soft); text-transform: uppercase;
                    letter-spacing: 0.05em; margin-top: 4px; font-weight: 500; }
.exec-stat.critical .num { color: var(--critical); }
.exec-stat.high .num { color: var(--high); }
.exec-stat.medium .num { color: var(--medium); }
.exec-stat.low .num { color: var(--low); }

/* Findings */
.finding {
  border: 1px solid var(--border); border-left: 4px solid var(--info-border);
  border-radius: 8px; padding: 16px 20px; margin-bottom: 12px;
  background: var(--card);
}
.finding.critical { border-left-color: var(--critical); background: linear-gradient(90deg, var(--critical-bg) 0%, var(--card) 30%); }
.finding.high     { border-left-color: var(--high);     background: linear-gradient(90deg, var(--high-bg) 0%, var(--card) 30%); }
.finding.medium   { border-left-color: var(--medium);   background: linear-gradient(90deg, var(--medium-bg) 0%, var(--card) 30%); }
.finding.low      { border-left-color: var(--low); }
.finding.info     { border-left-color: var(--info-border); }
.finding-head {
  display: flex; align-items: baseline; gap: 12px; margin-bottom: 8px; flex-wrap: wrap;
}
.finding-head .title { font-size: 15px; font-weight: 600; color: var(--fg); flex: 1; min-width: 200px; }
.sev {
  display: inline-block; padding: 2px 10px; border-radius: 999px;
  font-size: 10px; font-weight: 700; letter-spacing: 0.08em;
  text-transform: uppercase;
}
.sev.critical { background: var(--critical); color: white; }
.sev.high     { background: var(--high); color: white; }
.sev.medium   { background: var(--medium); color: white; }
.sev.low      { background: var(--low); color: white; }
.sev.info     { background: var(--info); color: white; }
.cvss { font-size: 11px; color: var(--fg-soft); font-weight: 500; font-family: ui-monospace, monospace; }
.affected-count { font-size: 12px; color: var(--fg-muted); font-weight: 500; }
.finding-body { margin: 8px 0 0; font-size: 13.5px; color: var(--fg-muted); line-height: 1.55; }
.finding-body strong { color: var(--fg); font-weight: 600; }
.finding-body .label { font-size: 11px; color: var(--fg-soft); text-transform: uppercase;
                       letter-spacing: 0.05em; font-weight: 600;
                       display: block; margin: 10px 0 4px; }
.affected-ips { font-family: ui-monospace, monospace; font-size: 11px;
                color: var(--fg-soft); margin-top: 8px; }

/* Tables */
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 10px 12px;
         border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--fg-soft); font-weight: 600; font-size: 11px;
     text-transform: uppercase; letter-spacing: 0.05em;
     position: sticky; top: 0; background: var(--card); }
tr:hover td { background: var(--card-hover); }

/* Badges */
.badge {
  display: inline-block; padding: 2px 8px; border-radius: 999px;
  font-size: 11px; font-weight: 500; margin-right: 4px; margin-bottom: 2px;
  white-space: nowrap; background: var(--bg-alt); color: var(--fg-muted);
  border: 1px solid var(--border);
}
.badge.svc { background: var(--accent-soft); color: var(--accent);
             border-color: var(--accent-soft); }
.badge.ok  { background: var(--good-bg); color: var(--good); border-color: transparent; }
.badge.bad { background: var(--critical-bg); color: var(--critical); border-color: transparent; }

/* Distribution grid */
.distribution {
  display: grid; gap: 16px;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
}

/* Details / collapsible */
details { margin-top: 8px; }
summary { cursor: pointer; color: var(--accent); font-size: 12px;
          font-weight: 500; user-select: none; }
summary:hover { text-decoration: underline; }
code, pre { font-family: ui-monospace, SFMono-Regular, monospace; font-size: 12px; }
pre { white-space: pre-wrap; word-break: break-word; margin: 6px 0 0;
      padding: 10px 12px; background: var(--bg-alt); border-radius: 6px;
      color: var(--fg-muted); border: 1px solid var(--border); }

/* Scroll containers */
.count { font-variant-numeric: tabular-nums; color: var(--fg-muted); }
.scroll { max-height: 720px; overflow: auto; border: 1px solid var(--border);
          border-radius: 8px; background: var(--card); }

/* Footer */
footer { padding: 24px 40px; text-align: center; color: var(--fg-soft);
         font-size: 12px; border-top: 1px solid var(--border);
         background: var(--card); margin-top: 24px; }

/* Print */
@media print {
  body { background: white; font-size: 11px; }
  main { padding: 16px 24px; gap: 16px; max-width: none; }
  .card, .exec-summary, .finding { break-inside: avoid; box-shadow: none; }
  .scroll { max-height: none; overflow: visible; }
  .report-header { padding: 16px 24px; }
  th { position: static; }
}
"""


def _tag(kind: str, text: str) -> str:
    return f'<span class="badge {kind}">{html.escape(str(text))}</span>'


def _host_row(h: dict) -> str:
    ports_html = ""
    for p in h.get("open_ports") or []:
        label = f"{p['port']}/{p.get('service') or ''}".rstrip("/")
        ports_html += _tag("svc", label)

    details_parts = []
    smb = h.get("smb") or {}
    if smb:
        lines = []
        for k in ("server_name", "server_domain", "server_os", "dialect", "signing_required", "anonymous_login"):
            if k in smb and smb[k] not in (None, ""):
                lines.append(f"{k}: {smb[k]}")
        shares = smb.get("shares") or []
        if shares:
            lines.append("shares: " + ", ".join(s.get("name", "?") for s in shares))
        if lines:
            details_parts.append("<b>SMB</b>\n" + "\n".join(html.escape(l) for l in lines))

    ldap = h.get("ldap") or {}
    if ldap:
        lines = []
        for k in ("vendor_name", "vendor_version", "dnsHostName", "defaultNamingContext",
                  "domainFunctionality_label", "forestFunctionality_label"):
            if ldap.get(k):
                lines.append(f"{k}: {ldap[k]}")
        if lines:
            details_parts.append("<b>LDAP/AD</b>\n" + "\n".join(html.escape(l) for l in lines))

    snmp = h.get("snmp") or {}
    if snmp:
        lines = [f"{k}: {v}" for k, v in snmp.items() if k != "community"]
        details_parts.append("<b>SNMP</b>\n" + "\n".join(html.escape(l) for l in lines))

    http_list = h.get("http") or []
    if http_list:
        lines = []
        for hp in http_list:
            url = hp.get("url", "")
            extra = []
            if hp.get("status"):
                extra.append(str(hp["status"]))
            if hp.get("server"):
                extra.append(hp["server"])
            if hp.get("title"):
                extra.append(hp["title"])
            if hp.get("fingerprints"):
                extra.append("fp=" + ",".join(hp["fingerprints"]))
            lines.append(url + "  " + " | ".join(extra))
        details_parts.append("<b>HTTP</b>\n" + "\n".join(html.escape(l) for l in lines))

    netbios = h.get("netbios") or {}
    if netbios.get("names"):
        lines = [f"{n['name']} {n['suffix']} ({n['type']})" for n in netbios["names"][:10]]
        details_parts.append("<b>NetBIOS</b>\n" + "\n".join(html.escape(l) for l in lines))

    wmi = (h.get("wmi") or {})
    wmi_summary = wmi.get("summary") or {}
    if wmi_summary:
        lines = []
        for key, label in [
            ("hostname", "Hostname"), ("domain", "Domain"),
            ("os", "OS"), ("os_version", "OS version"),
            ("manufacturer", "Manufacturer"), ("model", "Model"),
            ("serial", "Serial"), ("memory_gb", "Memory (GB)"),
            ("logical_cpus", "Logical CPUs"), ("last_logged_user", "Last logged user"),
            ("last_boot", "Last boot"), ("hotfix_count", "Hotfixes"),
            ("latest_hotfix", "Latest hotfix"), ("software_count", "Installed software"),
        ]:
            val = wmi_summary.get(key)
            if val not in (None, "", 0):
                lines.append(f"{label}: {val}")
        if wmi_summary.get("av_products"):
            lines.append("AV/EDR: " + ", ".join(wmi_summary["av_products"]))
        if wmi_summary.get("agents_detected"):
            lines.append("Services (of interest): " + ", ".join(wmi_summary["agents_detected"]))
        if wmi_summary.get("disks"):
            lines.append("Disks: " + "; ".join(wmi_summary["disks"]))
        if wmi.get("transport"):
            lines.append(f"[probed via {wmi['transport']}]")
        if lines:
            details_parts.append("<b>Windows (credentialed)</b>\n"
                                 + "\n".join(html.escape(l) for l in lines))

    notes = h.get("notes") or []
    if notes:
        details_parts.append("<b>Notes</b>\n" + "\n".join(html.escape(n) for n in notes))

    details_html = ""
    if details_parts:
        details_html = "<details><summary>Details</summary><pre>" \
            + "\n\n".join(details_parts) + "</pre></details>"

    return f"""
      <tr>
        <td>{html.escape(h.get('ip', ''))}</td>
        <td>{html.escape(h.get('hostname') or '')}</td>
        <td>{html.escape(h.get('mac') or '')}</td>
        <td>{html.escape(h.get('vendor') or '')}</td>
        <td>{html.escape(h.get('device_type') or '')}</td>
        <td>{html.escape(h.get('os_guess') or '')}</td>
        <td>{ports_html}{details_html}</td>
      </tr>
    """


def write_html(hosts: Iterable, path: str | Path, meta: dict | None = None,
               findings: list | None = None, risk: dict | None = None,
               client_name: str | None = None) -> None:
    """Render a client-presentation-grade HTML report.

    Args:
        hosts: discovered hosts
        path: output path
        meta: scan metadata (targets, duration, version)
        findings: list of risk.Finding objects (or dicts) — if provided,
                  renders a prioritized findings section
        risk: output of risk.overall_risk_score() — drives the executive grade
        client_name: optional client name shown in the header for branding
    """
    hosts = [_as_dict(h) for h in hosts]
    summary = build_summary(hosts)
    findings = findings or []
    # Coerce findings to dicts uniformly
    findings_dicts = [
        f.to_dict() if hasattr(f, "to_dict") else dict(f) for f in findings
    ]
    risk = risk or {}

    # Helper card
    def kv_card(title: str, items: dict) -> str:
        rows = "".join(
            f"<tr><td>{html.escape(str(k))}</td><td class='count'>{v}</td></tr>"
            for k, v in items.items()
        ) or "<tr><td colspan='2' class='count'>—</td></tr>"
        return f"<div class='card'><h2>{html.escape(title)}</h2><table>{rows}</table></div>"

    rows_html = "".join(_host_row(h) for h in sorted(hosts, key=lambda x: tuple(
        int(p) for p in (x.get("ip") or "0.0.0.0").split(".")
    )))

    meta = meta or {}
    meta_bits = []
    if meta.get("targets"):
        meta_bits.append("Targets: " + ", ".join(meta["targets"]))
    if meta.get("duration"):
        meta_bits.append(f"Duration: {meta['duration']:.1f}s")
    meta_bits.append(f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    if meta.get("version"):
        meta_bits.append(f"v{meta['version']}")

    # ----- Executive summary -----
    grade = risk.get("grade", "—")
    score = risk.get("score", 0)
    counts = risk.get("counts_by_severity", {})
    exec_html = f"""
    <section class="exec-summary">
      <div class="score-circle grade-{html.escape(grade)}">
        <div class="grade">{html.escape(grade)}</div>
        <div class="score">SCORE {score}/100</div>
      </div>
      <div>
        <div class="exec-stats">
          <div class="exec-stat"><div class="num">{summary['total_hosts']}</div>
               <div class="label">Hosts discovered</div></div>
          <div class="exec-stat critical"><div class="num">{counts.get('critical', 0)}</div>
               <div class="label">Critical</div></div>
          <div class="exec-stat high"><div class="num">{counts.get('high', 0)}</div>
               <div class="label">High</div></div>
          <div class="exec-stat medium"><div class="num">{counts.get('medium', 0)}</div>
               <div class="label">Medium</div></div>
          <div class="exec-stat low"><div class="num">{counts.get('low', 0)}</div>
               <div class="label">Low / info</div></div>
          <div class="exec-stat"><div class="num">{len(summary.get('agents',{}).get('products',[]))}</div>
               <div class="label">Products identified</div></div>
        </div>
      </div>
    </section>
    """

    # ----- Findings section -----
    findings_html = ""
    if findings_dicts:
        items = []
        for f in findings_dicts:
            sev = f.get("severity", "info")
            cvss = f.get("cvss") or 0.0
            cvss_html = f'<span class="cvss">CVSS {cvss:.1f}</span>' if cvss else ""
            ips = f.get("affected_ips") or []
            count_html = (f'<span class="affected-count">{len(ips)} host(s) affected</span>'
                          if ips else '<span class="affected-count">—</span>')
            ips_html = ""
            if ips:
                shown = ips[:8]
                more = f" +{len(ips) - 8} more" if len(ips) > 8 else ""
                ips_html = (f'<div class="affected-ips">'
                            f'{html.escape(", ".join(shown))}{html.escape(more)}</div>')
            refs = f.get("references") or []
            refs_html = ""
            if refs:
                refs_html = ('<span class="label">References</span>'
                             + html.escape(" · ".join(refs)))
            items.append(f"""
              <div class="finding {html.escape(sev)}">
                <div class="finding-head">
                  <span class="sev {html.escape(sev)}">{html.escape(sev)}</span>
                  <span class="title">{html.escape(f.get('title', ''))}</span>
                  {cvss_html}
                  {count_html}
                </div>
                <div class="finding-body">
                  {html.escape(f.get('description', ''))}
                  <span class="label">Remediation</span>
                  {html.escape(f.get('remediation', ''))}
                  {refs_html}
                  {ips_html}
                </div>
              </div>
            """)
        findings_html = f"""
        <section>
          <h2 class="section-title">Findings ({len(findings_dicts)})</h2>
          {''.join(items)}
        </section>"""

    # ----- Products / agents -----
    agents = summary.get("agents", {})
    products = agents.get("products", [])
    if products:
        prod_rows = "".join(
            f"<tr><td>{html.escape(p['category'])}</td>"
            f"<td><strong>{html.escape(p['product'])}</strong></td>"
            f"<td class='count'>{p['host_count']}</td>"
            f"<td>{html.escape(', '.join(p['hosts'][:5]))}"
            f"{' …' if len(p['hosts']) > 5 else ''}</td>"
            f"<td>{html.escape(p['confidence'])}</td></tr>"
            for p in products
        )
        agents_card = f"""
        <div class='card'>
          <h2>Installed products &amp; agents</h2>
          <table>
            <thead><tr><th>Category</th><th>Product</th><th>Hosts</th>
                       <th>Seen on</th><th>Confidence</th></tr></thead>
            <tbody>{prod_rows}</tbody>
          </table>
        </div>"""
    else:
        agents_card = """<div class='card'><h2>Installed products &amp; agents</h2>
          <p style="color: var(--fg-muted); margin: 0;">
          No third-party products fingerprinted from network signals.
          Agent-only products (EDR/AV without management consoles) won't appear
          here — verify via endpoint inspection.</p></div>"""

    # Branding
    brand_line = "Network Discovery Report"
    if client_name:
        brand_line = f"{html.escape(client_name)} — Network Discovery Report"

    page = f"""<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(brand_line)}</title>
<style>{_CSS}</style>
</head>
<body>
<header class="report-header">
  <div class="brand">netdiscover · network assessment</div>
  <h1>{html.escape(brand_line)}</h1>
  <div class="meta">{html.escape(' · '.join(meta_bits))}</div>
</header>
<main>
  {exec_html}

  {findings_html}

  <section>
    <h2 class="section-title">Network distribution</h2>
    <div class="distribution">
      {kv_card("Devices by type", summary["by_type"])}
      {kv_card("Top vendors", summary["by_vendor"])}
      {kv_card("Operating systems", summary["by_os"])}
      {kv_card("Services exposed", summary["by_service"])}
      {kv_card("Active Directory domains", summary["domains"])}
    </div>
  </section>

  <section>
    <h2 class="section-title">Installed products</h2>
    {agents_card}
  </section>

  <section>
    <h2 class="section-title">Discovered hosts ({summary["total_hosts"]})</h2>
    <div class='card' style="padding: 0;">
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>IP</th><th>Hostname</th><th>MAC</th><th>Vendor</th>
              <th>Device type</th><th>OS</th><th>Ports &amp; details</th>
            </tr>
          </thead>
          <tbody>{rows_html}</tbody>
        </table>
      </div>
    </div>
  </section>
</main>
<footer>
  Generated by netdiscover {meta.get('version', '')} · 
  This report contains observations from a single point in time.
  Findings should be validated before remediation.
</footer>
</body></html>"""
    Path(path).write_text(page, encoding="utf-8")


# ---------------------------------------------------------------------------
# Excel workbook
# ---------------------------------------------------------------------------

def _safe_cell(v):
    """Coerce any value to something openpyxl will accept without crashing.

    Handles:
      - bytes (may contain invalid UTF-8 from impacket) → latin-1 decode
        (lossless round-trip; renders as ?-chars for non-printable bytes)
      - None → empty string
      - ints/floats/bools → passed through (openpyxl handles these natively)
      - anything else → str()

    Also strips Excel-illegal control chars and enforces the 32767-char
    cell limit (truncates with an ellipsis marker).
    """
    if v is None:
        return ""
    if isinstance(v, bytes):
        s = v.decode("latin-1", errors="replace")
    elif isinstance(v, (int, float, bool)):
        return v
    else:
        s = str(v)
    # Excel rejects most control characters; allow \n and \t.
    s = "".join(ch for ch in s if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    # Excel cell hard limit is 32767 chars. Leave a margin.
    if len(s) > 32000:
        s = s[:32000] + "… [truncated]"
    return s


def write_xlsx(hosts: Iterable, path: str | Path, meta: dict | None = None) -> None:
    """Multi-sheet workbook: Summary, Hosts, Open Ports, Products, Flags, Certs.

    Uses openpyxl. Raises ImportError if not installed so the caller can
    decide whether to skip.
    """
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    from openpyxl.utils import get_column_letter

    hosts = [_as_dict(h) for h in hosts]
    summary = build_summary(hosts)

    wb = Workbook()

    # Shared styles
    header_font = Font(name="Arial", bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", start_color="1F3A5F")
    sub_font = Font(name="Arial", bold=True, color="1F3A5F")
    base_font = Font(name="Arial")
    center = Alignment(horizontal="center", vertical="center")
    left = Alignment(horizontal="left", vertical="top", wrap_text=True)
    thin = Side(border_style="thin", color="D0D0D0")
    border = Border(left=thin, right=thin, top=thin, bottom=thin)

    def style_header(ws, row: int, ncols: int) -> None:
        for c in range(1, ncols + 1):
            cell = ws.cell(row=row, column=c)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = center
            cell.border = border

    def autosize(ws, max_width: int = 60) -> None:
        for col_cells in ws.columns:
            try:
                col = col_cells[0].column_letter
            except Exception:
                continue
            length = 10
            for cell in col_cells:
                v = cell.value
                if v is None:
                    continue
                s = str(v)
                if "\n" in s:
                    s = max(s.split("\n"), key=len)
                length = max(length, min(len(s) + 2, max_width))
            ws.column_dimensions[col].width = length

    # -----------------------------------------------------------------
    # Sheet 1: Summary
    # -----------------------------------------------------------------
    ws = wb.active
    ws.title = "Summary"
    ws.sheet_view.showGridLines = False

    ws["A1"] = "Network Discovery Report"
    ws["A1"].font = Font(name="Arial", bold=True, size=16, color="1F3A5F")
    ws.merge_cells("A1:D1")

    info_row = 2
    if meta:
        if meta.get("targets"):
            ws.cell(row=info_row, column=1, value=_safe_cell("Targets:")).font = sub_font
            ws.cell(row=info_row, column=2, value=_safe_cell(", ".join(meta["targets"])))
            info_row += 1
        if meta.get("duration"):
            ws.cell(row=info_row, column=1, value=_safe_cell("Duration:")).font = sub_font
            ws.cell(row=info_row, column=2, value=_safe_cell(f"{meta['duration']:.1f} seconds"))
            info_row += 1
    ws.cell(row=info_row, column=1, value=_safe_cell("Generated:")).font = sub_font
    ws.cell(row=info_row, column=2, value=_safe_cell(datetime.now().strftime("%Y-%m-%d %H:%M")))
    info_row += 1
    ws.cell(row=info_row, column=1, value=_safe_cell("Total hosts:")).font = sub_font
    ws.cell(row=info_row, column=2, value=_safe_cell(summary["total_hosts"]))
    info_row += 2

    def kv_block(ws, start_row: int, title: str, items: dict) -> int:
        ws.cell(row=start_row, column=1, value=_safe_cell(title)).font = sub_font
        start_row += 1
        ws.cell(row=start_row, column=1, value=_safe_cell("Item")).font = header_font
        ws.cell(row=start_row, column=2, value=_safe_cell("Count")).font = header_font
        ws.cell(row=start_row, column=1).fill = header_fill
        ws.cell(row=start_row, column=2).fill = header_fill
        start_row += 1
        for k, v in items.items():
            ws.cell(row=start_row, column=1, value=_safe_cell(str(k))).font = base_font
            ws.cell(row=start_row, column=2, value=_safe_cell(int(v))).font = base_font
            ws.cell(row=start_row, column=2).alignment = Alignment(horizontal="right")
            start_row += 1
        return start_row + 1

    info_row = kv_block(ws, info_row, "Devices by type", summary["by_type"])
    info_row = kv_block(ws, info_row, "Top vendors", summary["by_vendor"])
    info_row = kv_block(ws, info_row, "OS (guessed)", summary["by_os"])
    info_row = kv_block(ws, info_row, "Services seen", summary["by_service"])
    if summary["domains"]:
        info_row = kv_block(ws, info_row, "Domains seen", summary["domains"])

    ws.column_dimensions["A"].width = 38
    ws.column_dimensions["B"].width = 14

    # -----------------------------------------------------------------
    # Sheet 2: Hosts
    # -----------------------------------------------------------------
    ws = wb.create_sheet("Hosts")
    ws.freeze_panes = "A2"

    cols = ["IP", "Hostname", "MAC", "Vendor", "Device type", "OS guess",
            "Open ports", "Services", "SMB OS", "SMB domain", "AD naming context",
            "Discovery methods", "Notes"]
    for i, name in enumerate(cols, 1):
        ws.cell(row=1, column=i, value=_safe_cell(name))
    style_header(ws, 1, len(cols))

    sorted_hosts = sorted(hosts, key=lambda x: tuple(
        int(p) for p in (x.get("ip") or "0.0.0.0").split(".")
    ))
    for r, h in enumerate(sorted_hosts, start=2):
        ports = h.get("open_ports") or []
        smb = h.get("smb") or {}
        ldap = h.get("ldap") or {}
        ctx = ldap.get("naming_contexts") or []
        ctx_str = ", ".join(str(c) for c in ctx) if ctx else ""

        ws.cell(row=r, column=1, value=_safe_cell(h.get("ip", "")))
        ws.cell(row=r, column=2, value=_safe_cell(h.get("hostname") or ""))
        ws.cell(row=r, column=3, value=_safe_cell(h.get("mac") or ""))
        ws.cell(row=r, column=4, value=_safe_cell(h.get("vendor") or ""))
        ws.cell(row=r, column=5, value=_safe_cell(h.get("device_type") or ""))
        ws.cell(row=r, column=6, value=_safe_cell(h.get("os_guess") or ""))
        ws.cell(row=r, column=7, value=_safe_cell(", ".join(str(p["port"]) for p in ports)))
        ws.cell(row=r, column=8, value=_safe_cell(", ".join(sorted({
            p.get("service", "") for p in ports if p.get("service")
        }))))
        ws.cell(row=r, column=9, value=_safe_cell(smb.get("server_os", "")))
        ws.cell(row=r, column=10, value=_safe_cell(smb.get("server_domain", "")))
        ws.cell(row=r, column=11, value=_safe_cell(ctx_str))
        ws.cell(row=r, column=12, value=_safe_cell(", ".join(h.get("discovery_methods") or [])))
        ws.cell(row=r, column=13, value=_safe_cell(" | ".join(h.get("notes") or [])))
        for c in range(1, len(cols) + 1):
            ws.cell(row=r, column=c).font = base_font
            ws.cell(row=r, column=c).alignment = left

    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(sorted_hosts) + 1}"
    autosize(ws, max_width=50)

    # -----------------------------------------------------------------
    # Sheet 3: Open Ports (one row per port — great for pivoting)
    # -----------------------------------------------------------------
    ws = wb.create_sheet("Open Ports")
    ws.freeze_panes = "A2"
    cols = ["IP", "Hostname", "Port", "Proto", "Service", "Version", "Banner", "TLS"]
    for i, name in enumerate(cols, 1):
        ws.cell(row=1, column=i, value=_safe_cell(name))
    style_header(ws, 1, len(cols))

    r = 2
    for h in sorted_hosts:
        for p in h.get("open_ports") or []:
            ws.cell(row=r, column=1, value=_safe_cell(h.get("ip", "")))
            ws.cell(row=r, column=2, value=_safe_cell(h.get("hostname") or ""))
            ws.cell(row=r, column=3, value=_safe_cell(int(p.get("port", 0))))
            ws.cell(row=r, column=4, value=_safe_cell(p.get("proto", "tcp")))
            ws.cell(row=r, column=5, value=_safe_cell(p.get("service", "")))
            ws.cell(row=r, column=6, value=_safe_cell(p.get("version", "")))
            ws.cell(row=r, column=7, value=_safe_cell((p.get("banner") or "")[:300]))
            ws.cell(row=r, column=8, value=_safe_cell("Yes" if p.get("tls") else ""))
            for c in range(1, len(cols) + 1):
                ws.cell(row=r, column=c).font = base_font
                ws.cell(row=r, column=c).alignment = left
            r += 1
    if r > 2:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{r - 1}"
    autosize(ws, max_width=60)

    # -----------------------------------------------------------------
    # Sheet 4: Installed Products & Agents
    # -----------------------------------------------------------------
    ws = wb.create_sheet("Products")
    ws.freeze_panes = "A2"
    cols = ["Category", "Product", "Host count", "Hosts", "Confidence"]
    for i, name in enumerate(cols, 1):
        ws.cell(row=1, column=i, value=_safe_cell(name))
    style_header(ws, 1, len(cols))

    products = summary.get("agents", {}).get("products") or []
    for idx, p in enumerate(products, start=2):
        ws.cell(row=idx, column=1, value=_safe_cell(p["category"]))
        ws.cell(row=idx, column=2, value=_safe_cell(p["product"]))
        ws.cell(row=idx, column=3, value=_safe_cell(p["host_count"]))
        ws.cell(row=idx, column=4, value=_safe_cell(", ".join(p["hosts"])))
        ws.cell(row=idx, column=5, value=_safe_cell(p["confidence"]))
        for c in range(1, len(cols) + 1):
            ws.cell(row=idx, column=c).font = base_font
            ws.cell(row=idx, column=c).alignment = left
    if products:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(products) + 1}"
    autosize(ws, max_width=70)

    # -----------------------------------------------------------------
    # Sheet 5: Scoping Flags
    # -----------------------------------------------------------------
    ws = wb.create_sheet("Scoping Flags")
    ws.cell(row=1, column=1, value=_safe_cell("#")).font = header_font
    ws.cell(row=1, column=2, value=_safe_cell("Finding")).font = header_font
    style_header(ws, 1, 2)
    flags = summary.get("flags") or ["(none)"]
    for i, f in enumerate(flags, start=2):
        ws.cell(row=i, column=1, value=_safe_cell(i - 1))
        ws.cell(row=i, column=2, value=_safe_cell(f))
        ws.cell(row=i, column=1).alignment = center
        ws.cell(row=i, column=2).alignment = left
    ws.column_dimensions["A"].width = 6
    ws.column_dimensions["B"].width = 100

    # -----------------------------------------------------------------
    # Sheet 6: TLS Certificates
    # -----------------------------------------------------------------
    ws = wb.create_sheet("TLS Certs")
    ws.freeze_panes = "A2"
    cols = ["IP", "Port", "Subject", "Issuer", "Valid from", "Valid to",
            "Days to expiry", "Self-signed", "TLS version"]
    for i, name in enumerate(cols, 1):
        ws.cell(row=1, column=i, value=_safe_cell(name))
    style_header(ws, 1, len(cols))

    r = 2
    for h in sorted_hosts:
        for c in h.get("certs") or []:
            ws.cell(row=r, column=1, value=_safe_cell(h.get("ip", "")))
            ws.cell(row=r, column=2, value=_safe_cell(int(c.get("port", 0))))
            ws.cell(row=r, column=3, value=_safe_cell(c.get("subject", "")))
            ws.cell(row=r, column=4, value=_safe_cell(c.get("issuer", "")))
            ws.cell(row=r, column=5, value=_safe_cell(str(c.get("not_before", ""))))
            ws.cell(row=r, column=6, value=_safe_cell(str(c.get("not_after", ""))))
            d = c.get("days_to_expiry")
            ws.cell(row=r, column=7, value=_safe_cell(d if isinstance(d, int) else ""))
            ws.cell(row=r, column=8, value=_safe_cell("Yes" if c.get("self_signed") else ""))
            ws.cell(row=r, column=9, value=_safe_cell(c.get("tls_version", "")))
            # Highlight expiring / expired
            if isinstance(d, int) and d < 0:
                for cc in range(1, len(cols) + 1):
                    ws.cell(row=r, column=cc).fill = PatternFill("solid", start_color="FFC7C7")
            elif isinstance(d, int) and d <= 30:
                for cc in range(1, len(cols) + 1):
                    ws.cell(row=r, column=cc).fill = PatternFill("solid", start_color="FFF3C7")
            for cc in range(1, len(cols) + 1):
                ws.cell(row=r, column=cc).font = base_font
                ws.cell(row=r, column=cc).alignment = left
            r += 1
    if r > 2:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{r - 1}"
    autosize(ws, max_width=60)

    # -----------------------------------------------------------------
    # Sheet 7: Windows (credentialed) — only populated if --creds was used
    # -----------------------------------------------------------------
    wmi_hosts = [h for h in sorted_hosts
                 if (h.get("wmi") or {}).get("summary")]
    if wmi_hosts:
        ws = wb.create_sheet("Windows (WMI)")
        ws.freeze_panes = "A2"
        cols = ["IP", "Hostname", "Domain", "OS", "OS version", "Manufacturer",
                "Model", "Serial", "Memory (GB)", "CPUs", "Last user",
                "Last boot", "AV/EDR products", "Agents detected",
                "Hotfixes", "Latest hotfix", "Software count", "Disks", "Transport"]
        for i, name in enumerate(cols, 1):
            ws.cell(row=1, column=i, value=_safe_cell(name))
        style_header(ws, 1, len(cols))

        for r, h in enumerate(wmi_hosts, start=2):
            wmi = h.get("wmi") or {}
            s = wmi.get("summary") or {}
            ws.cell(row=r, column=1, value=_safe_cell(h.get("ip", "")))
            ws.cell(row=r, column=2, value=_safe_cell(s.get("hostname", "")))
            ws.cell(row=r, column=3, value=_safe_cell(s.get("domain", "")))
            ws.cell(row=r, column=4, value=_safe_cell(s.get("os", "")))
            ws.cell(row=r, column=5, value=_safe_cell(s.get("os_version", "")))
            ws.cell(row=r, column=6, value=_safe_cell(s.get("manufacturer", "")))
            ws.cell(row=r, column=7, value=_safe_cell(s.get("model", "")))
            ws.cell(row=r, column=8, value=_safe_cell(s.get("serial", "")))
            ws.cell(row=r, column=9, value=_safe_cell(s.get("memory_gb", "")))
            ws.cell(row=r, column=10, value=_safe_cell(s.get("logical_cpus", "")))
            ws.cell(row=r, column=11, value=_safe_cell(s.get("last_logged_user", "")))
            ws.cell(row=r, column=12, value=_safe_cell(str(s.get("last_boot", ""))))
            ws.cell(row=r, column=13, value=_safe_cell("; ".join(s.get("av_products") or [])))
            ws.cell(row=r, column=14, value=_safe_cell("; ".join(s.get("agents_detected") or [])))
            ws.cell(row=r, column=15, value=_safe_cell(s.get("hotfix_count", "")))
            ws.cell(row=r, column=16, value=_safe_cell(s.get("latest_hotfix", "")))
            ws.cell(row=r, column=17, value=_safe_cell(s.get("software_count", "")))
            ws.cell(row=r, column=18, value=_safe_cell("; ".join(s.get("disks") or [])))
            ws.cell(row=r, column=19, value=_safe_cell(wmi.get("transport", "")))
            for c in range(1, len(cols) + 1):
                ws.cell(row=r, column=c).font = base_font
                ws.cell(row=r, column=c).alignment = left
        ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(wmi_hosts) + 1}"
        autosize(ws, max_width=50)

    wb.save(str(path))

