"""Scan comparison: diff two netdiscover JSON reports.

This is what makes the tool useful for repeat client visits — track
what changed since last scan: new hosts, removed hosts, port changes,
new TLS issues, software/agent changes.

Usage from CLI:
    netdiscover diff previous-report.json current-report.json -o changes.html

Output is an HTML diff report that can stand alone.
"""
from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator


@dataclass
class HostDiff:
    ip: str
    status: str  # "added", "removed", "changed"
    hostname: str = ""
    changes: list[str] = field(default_factory=list)


def diff_reports(prev_path: str | Path, curr_path: str | Path) -> dict:
    """Compare two report.json files. Returns a structured diff."""
    prev = json.loads(Path(prev_path).read_text())
    curr = json.loads(Path(curr_path).read_text())
    return _diff_payloads(prev, curr)


def _diff_payloads(prev: dict, curr: dict) -> dict:
    prev_hosts = {h["ip"]: h for h in prev.get("hosts", [])}
    curr_hosts = {h["ip"]: h for h in curr.get("hosts", [])}

    added_ips = sorted(set(curr_hosts) - set(prev_hosts))
    removed_ips = sorted(set(prev_hosts) - set(curr_hosts))
    common_ips = sorted(set(prev_hosts) & set(curr_hosts))

    diffs: list[HostDiff] = []

    for ip in added_ips:
        h = curr_hosts[ip]
        diffs.append(HostDiff(
            ip=ip, status="added",
            hostname=h.get("hostname") or "",
            changes=[
                f"New host with type {h.get('device_type', 'Unknown')}",
                f"Vendor: {h.get('vendor') or 'unknown'}",
            ],
        ))

    for ip in removed_ips:
        h = prev_hosts[ip]
        diffs.append(HostDiff(
            ip=ip, status="removed",
            hostname=h.get("hostname") or "",
            changes=[f"Previously seen as {h.get('device_type', 'Unknown')}"],
        ))

    for ip in common_ips:
        p, c = prev_hosts[ip], curr_hosts[ip]
        changes = list(_host_changes(p, c))
        if changes:
            diffs.append(HostDiff(
                ip=ip, status="changed",
                hostname=c.get("hostname") or p.get("hostname") or "",
                changes=changes,
            ))

    # Risk delta
    prev_risk = (prev.get("meta") or {}).get("risk") or {}
    curr_risk = (curr.get("meta") or {}).get("risk") or {}

    return {
        "prev_generated_at": prev.get("generated_at", ""),
        "curr_generated_at": curr.get("generated_at", ""),
        "summary": {
            "added": len(added_ips),
            "removed": len(removed_ips),
            "changed": sum(1 for d in diffs if d.status == "changed"),
            "unchanged": len(common_ips) - sum(1 for d in diffs if d.status == "changed"),
        },
        "risk_change": {
            "prev_grade": prev_risk.get("grade"),
            "curr_grade": curr_risk.get("grade"),
            "prev_score": prev_risk.get("score"),
            "curr_score": curr_risk.get("score"),
        },
        "diffs": [d.__dict__ for d in diffs],
    }


def _host_changes(prev: dict, curr: dict) -> Iterator[str]:
    """Yield human-readable change descriptions for a single host."""
    # Hostname change
    if (prev.get("hostname") or "") != (curr.get("hostname") or "") \
            and curr.get("hostname"):
        yield f"Hostname: '{prev.get('hostname') or '(none)'}' → '{curr.get('hostname')}'"

    # OS change
    if (prev.get("os_guess") or "") != (curr.get("os_guess") or "") \
            and curr.get("os_guess"):
        yield f"OS: '{prev.get('os_guess') or '(unknown)'}' → '{curr.get('os_guess')}'"

    # Device type change
    if prev.get("device_type") != curr.get("device_type"):
        yield f"Device type: '{prev.get('device_type')}' → '{curr.get('device_type')}'"

    # Port changes
    prev_ports = {p["port"] for p in prev.get("open_ports") or []}
    curr_ports = {p["port"] for p in curr.get("open_ports") or []}
    new_ports = sorted(curr_ports - prev_ports)
    closed_ports = sorted(prev_ports - curr_ports)
    if new_ports:
        yield f"New open ports: {', '.join(str(p) for p in new_ports)}"
    if closed_ports:
        yield f"Closed ports: {', '.join(str(p) for p in closed_ports)}"

    # New / removed agent products
    prev_products = {f["product"] for f in prev.get("agent_findings") or []}
    curr_products = {f["product"] for f in curr.get("agent_findings") or []}
    added_prods = sorted(curr_products - prev_products)
    removed_prods = sorted(prev_products - curr_products)
    if added_prods:
        yield f"New products detected: {', '.join(added_prods)}"
    if removed_prods:
        yield f"Products no longer detected: {', '.join(removed_prods)}"

    # TLS cert changes (focus on expiry status changes)
    prev_certs_summary = _cert_summary(prev.get("certs") or [])
    curr_certs_summary = _cert_summary(curr.get("certs") or [])
    if prev_certs_summary != curr_certs_summary and (prev_certs_summary or curr_certs_summary):
        yield f"TLS cert status: {prev_certs_summary or '(none)'} → {curr_certs_summary or '(none)'}"


def _cert_summary(certs: list) -> str:
    if not certs:
        return ""
    bits = []
    for c in certs:
        d = c.get("days_to_expiry")
        if isinstance(d, int):
            if d < 0:
                bits.append(f"port {c.get('port')} expired")
            elif d <= 30:
                bits.append(f"port {c.get('port')} expires in {d}d")
    return ", ".join(bits)


# ---------------------------------------------------------------------------
# Diff report HTML
# ---------------------------------------------------------------------------

_DIFF_CSS = """
body { font-family: ui-sans-serif, system-ui, -apple-system, sans-serif;
       background: #f8fafc; color: #0f172a; margin: 0; font-size: 14px; }
header { background: white; padding: 24px 40px; border-bottom: 1px solid #e2e8f0; }
header h1 { margin: 0; font-size: 22px; }
header .meta { color: #64748b; font-size: 13px; margin-top: 6px; }
main { max-width: 1100px; margin: 0 auto; padding: 24px 40px; }
.summary-row { display: grid; gap: 12px;
               grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
               margin-bottom: 24px; }
.stat { background: white; border: 1px solid #e2e8f0; border-radius: 8px;
        padding: 14px 18px; }
.stat .num { font-size: 24px; font-weight: 700; }
.stat .label { font-size: 11px; color: #64748b; text-transform: uppercase;
               letter-spacing: 0.05em; margin-top: 2px; }
.stat.added .num    { color: #15803d; }
.stat.removed .num  { color: #b91c1c; }
.stat.changed .num  { color: #c2410c; }
.diff-section { background: white; border-radius: 10px;
                border: 1px solid #e2e8f0; padding: 20px 24px; margin-bottom: 16px; }
.diff-section h2 { margin: 0 0 12px; font-size: 14px;
                   text-transform: uppercase; letter-spacing: 0.05em;
                   color: #475569; }
.diff-row { padding: 12px 0; border-bottom: 1px solid #f1f5f9; }
.diff-row:last-child { border-bottom: none; }
.diff-row .ip { font-family: ui-monospace, monospace; font-weight: 600;
                font-size: 13px; }
.diff-row .host { color: #64748b; font-size: 12px; margin-left: 8px; }
.changes { margin: 6px 0 0 0; padding: 0 0 0 16px;
           color: #475569; font-size: 13px; }
.changes li { margin: 2px 0; }
.label-add { display: inline-block; padding: 1px 8px; font-size: 10px;
             border-radius: 999px; background: #dcfce7; color: #166534;
             font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em;
             margin-right: 8px; }
.label-rem { display: inline-block; padding: 1px 8px; font-size: 10px;
             border-radius: 999px; background: #fee2e2; color: #991b1b;
             font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em;
             margin-right: 8px; }
.label-chg { display: inline-block; padding: 1px 8px; font-size: 10px;
             border-radius: 999px; background: #ffedd5; color: #9a3412;
             font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em;
             margin-right: 8px; }
.risk-card { background: white; border: 1px solid #e2e8f0; border-radius: 10px;
             padding: 18px 24px; margin-bottom: 16px; }
.risk-card .arrow { color: #64748b; margin: 0 8px; }
.improved { color: #166534; font-weight: 600; }
.worsened { color: #b91c1c; font-weight: 600; }
"""


def write_diff_html(diff: dict, path: str | Path,
                    client_name: str | None = None) -> None:
    """Render a scan-diff report as standalone HTML."""
    s = diff["summary"]
    rc = diff.get("risk_change") or {}

    def render_diffs(status_filter: str) -> str:
        filtered = [d for d in diff["diffs"] if d["status"] == status_filter]
        if not filtered:
            return f"<p style='color:#64748b;margin:0'>No hosts {status_filter} in this comparison.</p>"
        rows = []
        label_class = {"added": "label-add", "removed": "label-rem",
                       "changed": "label-chg"}[status_filter]
        label_text = {"added": "ADDED", "removed": "REMOVED",
                      "changed": "CHANGED"}[status_filter]
        for d in filtered:
            host_html = (f"<span class='host'>{html.escape(d['hostname'])}</span>"
                         if d.get("hostname") else "")
            changes_html = "".join(
                f"<li>{html.escape(c)}</li>" for c in d.get("changes", [])
            )
            rows.append(
                f"<div class='diff-row'>"
                f"<span class='{label_class}'>{label_text}</span>"
                f"<span class='ip'>{html.escape(d['ip'])}</span>"
                f"{host_html}"
                f"<ul class='changes'>{changes_html}</ul>"
                f"</div>"
            )
        return "".join(rows)

    # Risk change card
    risk_html = ""
    if rc.get("prev_score") is not None and rc.get("curr_score") is not None:
        delta = rc["curr_score"] - rc["prev_score"]
        if delta > 0:
            delta_class = "improved"
            delta_str = f"+{delta} (improved)"
        elif delta < 0:
            delta_class = "worsened"
            delta_str = f"{delta} (worsened)"
        else:
            delta_class = ""
            delta_str = "unchanged"
        risk_html = f"""
        <div class="risk-card">
          <h2 style="margin: 0 0 12px; font-size: 14px; text-transform: uppercase;
                     letter-spacing: 0.05em; color: #475569;">Risk score</h2>
          <div style="font-size: 18px;">
            <strong>{rc['prev_grade']} ({rc['prev_score']}/100)</strong>
            <span class="arrow">→</span>
            <strong>{rc['curr_grade']} ({rc['curr_score']}/100)</strong>
            &nbsp; <span class="{delta_class}">{delta_str}</span>
          </div>
        </div>"""

    title = "Scan Comparison Report"
    if client_name:
        title = f"{html.escape(client_name)} — {title}"

    page = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>{_DIFF_CSS}</style>
</head><body>
<header>
  <h1>{html.escape(title)}</h1>
  <div class="meta">
    Comparing {html.escape(diff.get('prev_generated_at', ''))}
    → {html.escape(diff.get('curr_generated_at', ''))}
    · Generated {datetime.now().strftime('%Y-%m-%d %H:%M')}
  </div>
</header>
<main>
  <div class="summary-row">
    <div class="stat added"><div class="num">{s['added']}</div><div class="label">Added</div></div>
    <div class="stat removed"><div class="num">{s['removed']}</div><div class="label">Removed</div></div>
    <div class="stat changed"><div class="num">{s['changed']}</div><div class="label">Changed</div></div>
    <div class="stat"><div class="num">{s['unchanged']}</div><div class="label">Unchanged</div></div>
  </div>

  {risk_html}

  <div class="diff-section">
    <h2>New hosts ({s['added']})</h2>
    {render_diffs('added')}
  </div>
  <div class="diff-section">
    <h2>Removed hosts ({s['removed']})</h2>
    {render_diffs('removed')}
  </div>
  <div class="diff-section">
    <h2>Changed hosts ({s['changed']})</h2>
    {render_diffs('changed')}
  </div>
</main>
</body></html>"""
    Path(path).write_text(page, encoding="utf-8")
