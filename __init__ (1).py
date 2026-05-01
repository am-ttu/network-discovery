<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Acme Corporation — Network Discovery Report</title>
<style>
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
</style>
</head>
<body>
<header class="report-header">
  <div class="brand">netdiscover · network assessment</div>
  <h1>Acme Corporation — Network Discovery Report</h1>
  <div class="meta">Targets: 10.1.1.0/24 · Duration: 52.3s · Generated 2026-04-26 20:04 · v1.0.0</div>
</header>
<main>
  
    <section class="exec-summary">
      <div class="score-circle grade-F">
        <div class="grade">F</div>
        <div class="score">SCORE 0/100</div>
      </div>
      <div>
        <div class="exec-stats">
          <div class="exec-stat"><div class="num">10</div>
               <div class="label">Hosts discovered</div></div>
          <div class="exec-stat critical"><div class="num">2</div>
               <div class="label">Critical</div></div>
          <div class="exec-stat high"><div class="num">3</div>
               <div class="label">High</div></div>
          <div class="exec-stat medium"><div class="num">6</div>
               <div class="label">Medium</div></div>
          <div class="exec-stat low"><div class="num">0</div>
               <div class="label">Low / info</div></div>
          <div class="exec-stat"><div class="num">6</div>
               <div class="label">Products identified</div></div>
        </div>
      </div>
    </section>
    

  
        <section>
          <h2 class="section-title">Findings (13)</h2>
          
              <div class="finding critical">
                <div class="finding-head">
                  <span class="sev critical">critical</span>
                  <span class="title">End-of-life operating systems detected (Windows Server 2008)</span>
                  <span class="cvss">CVSS 9.0</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 host(s) running operating systems past their vendor end-of-support date. These systems no longer receive security patches, including for vulnerabilities under active exploitation. Examples: Windows Server 2008.
                  <span class="label">Remediation</span>
                  Migrate to a supported OS or, if business-critical legacy apps force the host to remain, isolate it on a segmented VLAN with host-based firewall rules and compensating EDR controls. For Windows 10 specifically, evaluate Extended Security Updates (ESU) as a transition mechanism only — not a long-term plan.
                  <span class="label">References</span>Microsoft lifecycle: https://learn.microsoft.com/lifecycle/ · Windows 10 EoS: October 14, 2025
                  <div class="affected-ips">10.1.1.100</div>
                </div>
              </div>
            
              <div class="finding critical">
                <div class="finding-head">
                  <span class="sev critical">critical</span>
                  <span class="title">SMBv1 in use</span>
                  <span class="cvss">CVSS 9.8</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 host(s) negotiated SMBv1, the protocol exploited by EternalBlue, WannaCry, NotPetya, and several ransomware families. SMBv1 has been deprecated by Microsoft since 2014 and disabled by default since 2017.
                  <span class="label">Remediation</span>
                  Disable the SMBv1 client and server on every Windows host: `Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`. Identify and replace any legacy devices (typically older NAS appliances, multifunction printers, or scan-to-folder targets) that require SMBv1.
                  <span class="label">References</span>MS17-010 · Microsoft &#x27;Stop Using SMB1&#x27; guidance
                  <div class="affected-ips">10.1.1.100</div>
                </div>
              </div>
            
              <div class="finding high">
                <div class="finding-head">
                  <span class="sev high">high</span>
                  <span class="title">SMB signing not required — NTLM relay exposure</span>
                  <span class="cvss">CVSS 8.1</span>
                  <span class="affected-count">2 host(s) affected</span>
                </div>
                <div class="finding-body">
                  2 SMB server(s) accept connections without requiring message signing. This exposes the environment to NTLM relay attacks where an attacker who captures or coerces authentication can replay it against these servers to gain access. CVE-2025-33073 specifically tracks this class of attack against SMB endpoints.
                  <span class="label">Remediation</span>
                  Enable &#x27;Microsoft network server: Digitally sign communications (always)&#x27; via Group Policy on all SMB servers. On domain controllers, enable LDAP signing and channel binding to close the relay path end-to-end. Use Microsoft&#x27;s CVE-2025-55234 audit toggle to inventory unsigned SMB endpoints before enforcement, to avoid breaking legacy clients.
                  <span class="label">References</span>CVE-2025-33073 (NTLM relay) · CVE-2025-55234 (SMB signing audit) · MS Security Baseline — SMB Signing Required
                  <div class="affected-ips">10.1.1.100, 10.1.1.75</div>
                </div>
              </div>
            
              <div class="finding high">
                <div class="finding-head">
                  <span class="sev high">high</span>
                  <span class="title">Expired TLS certificates in service</span>
                  <span class="cvss">CVSS 4.0</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 host(s) presented certificates that have expired. Browsers and modern clients refuse the connection or display warnings, training users to dismiss trust prompts.
                  <span class="label">Remediation</span>
                  Renew the affected certificates. For internal CAs, automate renewal (ACME-internal, Certbot-on-Step-CA, or scripted via PSExec). For public-facing endpoints, use Let&#x27;s Encrypt with a 60-day renewal cron.
                  
                  <div class="affected-ips">10.1.1.50</div>
                </div>
              </div>
            
              <div class="finding high">
                <div class="finding-head">
                  <span class="sev high">high</span>
                  <span class="title">Telnet in use (unencrypted protocol)</span>
                  <span class="cvss">CVSS 7.5</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 host(s) expose Telnet. Cleartext credentials on the wire. Any user with packet capture on the same VLAN can recover login credentials.
                  <span class="label">Remediation</span>
                  Replace with SSH (port 22). Disable Telnet entirely on switches/routers via configuration.
                  
                  <div class="affected-ips">10.1.1.100</div>
                </div>
              </div>
            
              <div class="finding medium">
                <div class="finding-head">
                  <span class="sev medium">medium</span>
                  <span class="title">RDP endpoints accessible on the LAN</span>
                  <span class="cvss">CVSS 4.5</span>
                  <span class="affected-count">3 host(s) affected</span>
                </div>
                <div class="finding-body">
                  3 host(s) accept RDP (TCP 3389). Even on the internal network, broad RDP exposure expands the lateral-movement surface after a single endpoint compromise. RDP brute-force attempts remain one of the most common ransomware initial-access vectors.
                  <span class="label">Remediation</span>
                  Require Network Level Authentication (NLA), enforce MFA at the session-broker layer (Duo, Azure MFA, etc.), and restrict source IPs to a jump host. Disable RDP entirely on workstations that don&#x27;t need inbound administrative access.
                  <span class="label">References</span>MITRE ATT&amp;CK T1021.001
                  <div class="affected-ips">10.1.1.100, 10.1.1.5, 10.1.1.75</div>
                </div>
              </div>
            
              <div class="finding medium">
                <div class="finding-head">
                  <span class="sev medium">medium</span>
                  <span class="title">End-of-life operating systems detected (Windows 10)</span>
                  <span class="cvss">CVSS 5.5</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 host(s) running operating systems past their vendor end-of-support date. These systems no longer receive security patches, including for vulnerabilities under active exploitation. Examples: Windows 10.
                  <span class="label">Remediation</span>
                  Migrate to a supported OS or, if business-critical legacy apps force the host to remain, isolate it on a segmented VLAN with host-based firewall rules and compensating EDR controls. For Windows 10 specifically, evaluate Extended Security Updates (ESU) as a transition mechanism only — not a long-term plan.
                  <span class="label">References</span>Microsoft lifecycle: https://learn.microsoft.com/lifecycle/ · Windows 10 EoS: October 14, 2025
                  <div class="affected-ips">10.1.1.75</div>
                </div>
              </div>
            
              <div class="finding medium">
                <div class="finding-head">
                  <span class="sev medium">medium</span>
                  <span class="title">FTP in use (unencrypted protocol)</span>
                  <span class="cvss">CVSS 5.0</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 host(s) expose FTP. Cleartext credentials and data. Anonymous FTP is also frequently enabled by default.
                  <span class="label">Remediation</span>
                  Migrate to SFTP (over SSH) or FTPS (FTP over TLS). On internal file shares, use SMB with signing enabled instead.
                  
                  <div class="affected-ips">10.1.1.100</div>
                </div>
              </div>
            
              <div class="finding medium">
                <div class="finding-head">
                  <span class="sev medium">medium</span>
                  <span class="title">MSSQL accessible on the network</span>
                  <span class="cvss">CVSS 5.5</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  MSSQL on 1 host(s) reachable from the LAN. Database servers should be reachable only from application tiers, not the general LAN.
                  <span class="label">Remediation</span>
                  Restrict the database port via host firewall to known application servers. Verify authentication is enabled and uses strong credentials. Audit accounts with admin rights.
                  
                  <div class="affected-ips">10.1.1.100</div>
                </div>
              </div>
            
              <div class="finding medium">
                <div class="finding-head">
                  <span class="sev medium">medium</span>
                  <span class="title">SNMP responding to default community strings</span>
                  <span class="cvss">CVSS 5.3</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 host(s) responded to SNMP queries using the default community &#x27;public&#x27; or &#x27;private&#x27;. SNMPv1/v2c communities are sent in cleartext and grant read (and sometimes write) access to device configuration.
                  <span class="label">Remediation</span>
                  Migrate to SNMPv3 with authentication (SHA) and encryption (AES). Where v3 isn&#x27;t supported (legacy hardware), rotate communities to long random strings and restrict source IPs to the monitoring server.
                  <span class="label">References</span>NIST SP 800-53 IA-5
                  <div class="affected-ips">10.1.1.50</div>
                </div>
              </div>
            
              <div class="finding medium">
                <div class="finding-head">
                  <span class="sev medium">medium</span>
                  <span class="title">TLS certificates expiring within 30 days</span>
                  <span class="cvss">CVSS 3.0</span>
                  <span class="affected-count">1 host(s) affected</span>
                </div>
                <div class="finding-body">
                  1 certificate(s) expire in the next 30 days.
                  <span class="label">Remediation</span>
                  Renew before expiry. Set up monitoring with 60/30/14/7-day alerts.
                  
                  <div class="affected-ips">10.1.1.6</div>
                </div>
              </div>
            
              <div class="finding info">
                <div class="finding-head">
                  <span class="sev info">info</span>
                  <span class="title">No EDR/AV management platform detected</span>
                  
                  <span class="affected-count">—</span>
                </div>
                <div class="finding-body">
                  No endpoint protection management console was identified on the network. Endpoint-only EDR (no console) won&#x27;t show here; verify by inspecting workstations directly.
                  <span class="label">Remediation</span>
                  Confirm endpoint protection coverage via a sample of workstations. If absent or fragmented, recommend modern EDR (CrowdStrike, SentinelOne, Defender for Business, Huntress, etc.) with central management.
                  
                  
                </div>
              </div>
            
              <div class="finding info">
                <div class="finding-head">
                  <span class="sev info">info</span>
                  <span class="title">No on-network monitoring platform detected</span>
                  
                  <span class="affected-count">—</span>
                </div>
                <div class="finding-body">
                  No SNMP/network monitoring stack was fingerprinted. RMM agents handle endpoint monitoring but rarely cover switches, firewalls, UPS, environmental sensors.
                  <span class="label">Remediation</span>
                  Quote network monitoring (PRTG, Auvik, Domotz, LibreNMS, or your RMM&#x27;s network module) for switches, APs, firewalls, and infrastructure.
                  
                  
                </div>
              </div>
            
        </section>

  <section>
    <h2 class="section-title">Network distribution</h2>
    <div class="distribution">
      <div class='card'><h2>Devices by type</h2><table><tr><td>Host (generic)</td><td class='count'>3</td></tr><tr><td>Firewall/UTM</td><td class='count'>1</td></tr><tr><td>Domain Controller</td><td class='count'>1</td></tr><tr><td>Web Server</td><td class='count'>1</td></tr><tr><td>Network Printer</td><td class='count'>1</td></tr><tr><td>Router/Switch</td><td class='count'>1</td></tr><tr><td>Linux/Unix Host</td><td class='count'>1</td></tr><tr><td>NAS / Storage</td><td class='count'>1</td></tr></table></div>
      <div class='card'><h2>Top vendors</h2><table><tr><td>VMware</td><td class='count'>3</td></tr><tr><td>Microsoft</td><td class='count'>3</td></tr><tr><td>Microsoft (Hyper-V)</td><td class='count'>1</td></tr><tr><td>HP</td><td class='count'>1</td></tr><tr><td>Dell</td><td class='count'>1</td></tr><tr><td>Synology</td><td class='count'>1</td></tr></table></div>
      <div class='card'><h2>Operating systems</h2><table><tr><td>Unknown</td><td class='count'>5</td></tr><tr><td>Linux/Unix/macOS (TTL≈64)</td><td class='count'>1</td></tr><tr><td>Windows Server 2019 Standard</td><td class='count'>1</td></tr><tr><td>Windows Server 2016</td><td class='count'>1</td></tr><tr><td>Windows 10 Pro</td><td class='count'>1</td></tr><tr><td>Windows Server 2008</td><td class='count'>1</td></tr></table></div>
      <div class='card'><h2>Services exposed</h2><table><tr><td>SMB</td><td class='count'>7</td></tr><tr><td>SSH</td><td class='count'>3</td></tr><tr><td>HTTP</td><td class='count'>3</td></tr><tr><td>HTTPS</td><td class='count'>3</td></tr><tr><td>RDP</td><td class='count'>3</td></tr><tr><td>IKE/IPsec</td><td class='count'>1</td></tr><tr><td>DNS</td><td class='count'>1</td></tr><tr><td>Kerberos</td><td class='count'>1</td></tr><tr><td>MS-RPC (EPM)</td><td class='count'>1</td></tr><tr><td>LDAP</td><td class='count'>1</td></tr><tr><td>LDAPS</td><td class='count'>1</td></tr><tr><td>GC-LDAP</td><td class='count'>1</td></tr><tr><td>SMTP</td><td class='count'>1</td></tr><tr><td>SNMP</td><td class='count'>1</td></tr><tr><td>JetDirect-Print</td><td class='count'>1</td></tr><tr><td>FTP</td><td class='count'>1</td></tr><tr><td>Telnet</td><td class='count'>1</td></tr><tr><td>MSSQL</td><td class='count'>1</td></tr><tr><td>SIP</td><td class='count'>1</td></tr><tr><td>NFS</td><td class='count'>1</td></tr></table></div>
      <div class='card'><h2>Active Directory domains</h2><table><tr><td>ACME</td><td class='count'>1</td></tr></table></div>
    </div>
  </section>

  <section>
    <h2 class="section-title">Installed products</h2>
    
        <div class='card'>
          <h2>Installed products &amp; agents</h2>
          <table>
            <thead><tr><th>Category</th><th>Product</th><th>Hosts</th>
                       <th>Seen on</th><th>Confidence</th></tr></thead>
            <tbody><tr><td>Backup</td><td><strong>Veeam Backup &amp; Replication</strong></td><td class='count'>1</td><td>10.1.1.15</td><td>high</td></tr><tr><td>Firewall</td><td><strong>pfSense</strong></td><td class='count'>1</td><td>10.1.1.1</td><td>high</td></tr><tr><td>Mail</td><td><strong>Microsoft Exchange OWA</strong></td><td class='count'>1</td><td>10.1.1.6</td><td>high</td></tr><tr><td>NAS</td><td><strong>Synology DSM</strong></td><td class='count'>1</td><td>10.1.1.210</td><td>high</td></tr><tr><td>RMM</td><td><strong>ConnectWise (Automate/Manage/Control)</strong></td><td class='count'>1</td><td>10.1.1.20</td><td>high</td></tr><tr><td>RMM</td><td><strong>ConnectWise ScreenConnect/Control</strong></td><td class='count'>1</td><td>10.1.1.20</td><td>high</td></tr></tbody>
          </table>
        </div>
  </section>

  <section>
    <h2 class="section-title">Discovered hosts (10)</h2>
    <div class='card' style="padding: 0;">
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>IP</th><th>Hostname</th><th>MAC</th><th>Vendor</th>
              <th>Device type</th><th>OS</th><th>Ports &amp; details</th>
            </tr>
          </thead>
          <tbody>
      <tr>
        <td>10.1.1.1</td>
        <td>fw.acme.lan</td>
        <td>00:0c:29:ab:cd:02</td>
        <td>VMware</td>
        <td>Firewall/UTM</td>
        <td>Linux/Unix/macOS (TTL≈64)</td>
        <td><span class="badge svc">22/SSH</span><span class="badge svc">80/HTTP</span><span class="badge svc">443/HTTPS</span><span class="badge svc">500/IKE/IPsec</span><details><summary>Details</summary><pre><b>HTTP</b>
https://10.1.1.1/  pfSense - fw.acme.lan | fp=pfSense</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.5</td>
        <td>DC01.acme.lan</td>
        <td>00:15:5d:aa:bb:01</td>
        <td>Microsoft (Hyper-V)</td>
        <td>Domain Controller</td>
        <td>Windows Server 2019 Standard</td>
        <td><span class="badge svc">53/DNS</span><span class="badge svc">88/Kerberos</span><span class="badge svc">135/MS-RPC (EPM)</span><span class="badge svc">389/LDAP</span><span class="badge svc">445/SMB</span><span class="badge svc">636/LDAPS</span><span class="badge svc">3268/GC-LDAP</span><span class="badge svc">3389/RDP</span><details><summary>Details</summary><pre><b>SMB</b>
server_domain: ACME
server_os: Windows Server 2019 Standard
dialect: 0x0311
signing_required: True</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.6</td>
        <td>EX01.acme.lan</td>
        <td>00:15:5d:aa:bb:02</td>
        <td>Microsoft</td>
        <td>Web Server</td>
        <td>Windows Server 2016</td>
        <td><span class="badge svc">25/SMTP</span><span class="badge svc">80/HTTP</span><span class="badge svc">443/HTTPS</span><span class="badge svc">445/SMB</span><details><summary>Details</summary><pre><b>HTTP</b>
  Outlook Web App | fp=exchange</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.15</td>
        <td>BACKUP01.acme.lan</td>
        <td></td>
        <td>Microsoft</td>
        <td>Host (generic)</td>
        <td></td>
        <td><span class="badge svc">445/SMB</span><span class="badge svc">9392</span><details><summary>Details</summary><pre><b>HTTP</b>
  Veeam Backup Enterprise Manager | fp=veeam</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.20</td>
        <td>support.acme.lan</td>
        <td></td>
        <td>Microsoft</td>
        <td>Host (generic)</td>
        <td></td>
        <td><span class="badge svc">443/HTTPS</span><span class="badge svc">445/SMB</span><details><summary>Details</summary><pre><b>HTTP</b>
  ScreenConnect - ConnectWise Control | fp=connectwise,screenconnect</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.50</td>
        <td>HP-LJ-M404.acme.lan</td>
        <td>6c:c2:17:12:34:56</td>
        <td>HP</td>
        <td>Network Printer</td>
        <td></td>
        <td><span class="badge svc">80/HTTP</span><span class="badge svc">161/SNMP</span><span class="badge svc">9100/JetDirect-Print</span><details><summary>Details</summary><pre><b>SNMP</b>
sysDescr: HP LaserJet M404dn</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.75</td>
        <td>ws-jsmith.acme.lan</td>
        <td>f0:1f:af:99:aa:bb</td>
        <td>Dell</td>
        <td>Host (generic)</td>
        <td>Windows 10 Pro</td>
        <td><span class="badge svc">445/SMB</span><span class="badge svc">3389/RDP</span><details><summary>Details</summary><pre><b>SMB</b>
server_os: Windows 10 Pro
signing_required: False</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.100</td>
        <td>legacy.acme.lan</td>
        <td></td>
        <td>VMware</td>
        <td>Router/Switch</td>
        <td>Windows Server 2008</td>
        <td><span class="badge svc">21/FTP</span><span class="badge svc">23/Telnet</span><span class="badge svc">445/SMB</span><span class="badge svc">3389/RDP</span><span class="badge svc">1433/MSSQL</span><details><summary>Details</summary><pre><b>SMB</b>
server_os: Windows Server 2008
dialect: 0x0001
signing_required: False</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.200</td>
        <td>pbx.acme.lan</td>
        <td></td>
        <td>VMware</td>
        <td>Linux/Unix Host</td>
        <td></td>
        <td><span class="badge svc">22/SSH</span><span class="badge svc">5060/SIP</span><details><summary>Details</summary><pre><b>HTTP</b>
  FreePBX Administration</pre></details></td>
      </tr>
    
      <tr>
        <td>10.1.1.210</td>
        <td>NAS01.acme.lan</td>
        <td></td>
        <td>Synology</td>
        <td>NAS / Storage</td>
        <td></td>
        <td><span class="badge svc">22/SSH</span><span class="badge svc">445/SMB</span><span class="badge svc">2049/NFS</span><details><summary>Details</summary><pre><b>HTTP</b>
  Synology DSM | fp=synology</pre></details></td>
      </tr>
    </tbody>
        </table>
      </div>
    </div>
  </section>
</main>
<footer>
  Generated by netdiscover 1.0.0 · 
  This report contains observations from a single point in time.
  Findings should be validated before remediation.
</footer>
</body></html>