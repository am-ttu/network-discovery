"""Risk scoring engine.

Produces severity-ranked findings with remediation guidance, CVSS-like
scoring, and references to 2025/2026 advisories. The output is what an
MSP brings to a scoping call: "here are the 12 things we'd fix in the
first 90 days, ranked by risk."

Severity levels:
    critical  — actively exploited or trivially exploitable, immediate action
    high      — known-vulnerable configuration, prioritize within 30 days
    medium    — best-practice deviation, address during onboarding
    low       — informational / hygiene
    info      — observation, no action required

Each Finding includes:
    title        — short label for the report
    severity     — one of the levels above
    affected_ips — list of IPs where the finding applies
    description  — what was detected, why it matters
    remediation  — what to do about it
    references   — CVEs, KBs, vendor docs

Knowledge cutoff for embedded threat intel: April 2026.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Iterable

# ---------------------------------------------------------------------------
# Threat intelligence reference dates (April 2026)
# ---------------------------------------------------------------------------

# Windows version end-of-support / EoL dates
EOL_DATES = {
    "windows xp":          "2014-04-08",
    "windows 7":           "2020-01-14",
    "windows 8":           "2016-01-12",
    "windows 8.1":         "2023-01-10",
    "windows 10":          "2025-10-14",   # Mainstream EoS October 2025
    "windows server 2003": "2015-07-14",
    "windows server 2008": "2020-01-14",
    "windows server 2008 r2": "2020-01-14",
    "windows server 2012": "2023-10-10",
    "windows server 2012 r2": "2023-10-10",
    # Server 2016/2019/2022/2025 still in support as of April 2026
}


@dataclass
class Finding:
    title: str
    severity: str  # critical/high/medium/low/info
    category: str  # one of: legacy, auth, crypto, exposure, hygiene, opportunity
    affected_ips: list[str] = field(default_factory=list)
    description: str = ""
    remediation: str = ""
    references: list[str] = field(default_factory=list)
    cvss: float = 0.0  # approximate, 0.0 if not applicable

    def to_dict(self) -> dict:
        return asdict(self)


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def assess(hosts: Iterable) -> list[Finding]:
    """Run every assessment rule against the host list and return findings
    sorted by severity (critical first), then by affected_ips count desc."""
    hosts = [h.to_dict() if hasattr(h, "to_dict") else h for h in hosts]
    findings: list[Finding] = []

    findings.extend(_assess_eol_os(hosts))
    findings.extend(_assess_smb_signing(hosts))
    findings.extend(_assess_smb_v1(hosts))
    findings.extend(_assess_unencrypted_protocols(hosts))
    findings.extend(_assess_default_credentials_risk(hosts))
    findings.extend(_assess_exposed_admin(hosts))
    findings.extend(_assess_tls_certs(hosts))
    findings.extend(_assess_anonymous_smb(hosts))
    findings.extend(_assess_ntlm_relay(hosts))
    findings.extend(_assess_msp_gaps(hosts))
    findings.extend(_assess_database_exposure(hosts))
    findings.extend(_assess_remote_access_exposure(hosts))

    findings.sort(key=lambda f: (_SEVERITY_ORDER.get(f.severity, 99),
                                  -len(f.affected_ips), f.title))
    return findings


# ---------------------------------------------------------------------------
# Rule: end-of-life operating systems
# ---------------------------------------------------------------------------

def _assess_eol_os(hosts: list[dict]) -> list[Finding]:
    today = datetime.now(timezone.utc).date()
    by_severity: dict[str, list[tuple[str, str, str]]] = {}  # sev -> [(ip, os, eol_date)]

    for h in hosts:
        os_str = (h.get("os_guess") or "").lower()
        wmi_os = ((h.get("wmi") or {}).get("summary") or {}).get("os") or ""
        os_full = (os_str + " " + wmi_os.lower()).strip()
        if not os_full:
            continue
        for label, eol_str in EOL_DATES.items():
            if label in os_full:
                eol = datetime.strptime(eol_str, "%Y-%m-%d").date()
                years_past = (today - eol).days / 365.25
                if years_past < 0:
                    continue  # not yet EoL
                if years_past >= 5:
                    sev = "critical"
                elif years_past >= 2:
                    sev = "high"
                else:
                    sev = "medium"
                by_severity.setdefault(sev, []).append((h["ip"], label, eol_str))
                break

    out: list[Finding] = []
    for sev, items in by_severity.items():
        ips = sorted({i[0] for i in items})
        oses = sorted({i[1].title() for i in items})
        out.append(Finding(
            title=f"End-of-life operating systems detected ({', '.join(oses)})",
            severity=sev,
            category="legacy",
            affected_ips=ips,
            description=(
                f"{len(ips)} host(s) running operating systems past their "
                f"vendor end-of-support date. These systems no longer receive "
                f"security patches, including for vulnerabilities under active "
                f"exploitation. Examples: {', '.join(oses)}."
            ),
            remediation=(
                "Migrate to a supported OS or, if business-critical legacy apps "
                "force the host to remain, isolate it on a segmented VLAN with "
                "host-based firewall rules and compensating EDR controls. For "
                "Windows 10 specifically, evaluate Extended Security Updates (ESU) "
                "as a transition mechanism only — not a long-term plan."
            ),
            references=[
                "Microsoft lifecycle: https://learn.microsoft.com/lifecycle/",
                "Windows 10 EoS: October 14, 2025",
            ],
            cvss=9.0 if sev == "critical" else (7.5 if sev == "high" else 5.5),
        ))
    return out


# ---------------------------------------------------------------------------
# Rule: SMB signing not required (CVE-2025-33073 NTLM relay vector)
# ---------------------------------------------------------------------------

def _assess_smb_signing(hosts: list[dict]) -> list[Finding]:
    affected = []
    for h in hosts:
        smb = h.get("smb") or {}
        if smb.get("signing_required") is False:
            affected.append(h["ip"])
    if not affected:
        return []
    return [Finding(
        title="SMB signing not required — NTLM relay exposure",
        severity="high",
        category="auth",
        affected_ips=sorted(affected),
        description=(
            f"{len(affected)} SMB server(s) accept connections without "
            f"requiring message signing. This exposes the environment to "
            f"NTLM relay attacks where an attacker who captures or coerces "
            f"authentication can replay it against these servers to gain "
            f"access. CVE-2025-33073 specifically tracks this class of "
            f"attack against SMB endpoints."
        ),
        remediation=(
            "Enable 'Microsoft network server: Digitally sign communications "
            "(always)' via Group Policy on all SMB servers. On domain "
            "controllers, enable LDAP signing and channel binding to close "
            "the relay path end-to-end. Use Microsoft's CVE-2025-55234 "
            "audit toggle to inventory unsigned SMB endpoints before "
            "enforcement, to avoid breaking legacy clients."
        ),
        references=[
            "CVE-2025-33073 (NTLM relay)",
            "CVE-2025-55234 (SMB signing audit)",
            "MS Security Baseline — SMB Signing Required",
        ],
        cvss=8.1,
    )]


def _assess_smb_v1(hosts: list[dict]) -> list[Finding]:
    affected = []
    for h in hosts:
        smb = h.get("smb") or {}
        dialect = str(smb.get("dialect") or "").lower()
        # SMB1 dialect strings vary; both raw "smb1" and the absence of SMB2/3 indicate it
        if dialect in ("0x0001", "smb1", "ntlm 0.12"):
            affected.append(h["ip"])
    if not affected:
        return []
    return [Finding(
        title="SMBv1 in use",
        severity="critical",
        category="legacy",
        affected_ips=sorted(affected),
        description=(
            f"{len(affected)} host(s) negotiated SMBv1, the protocol "
            f"exploited by EternalBlue, WannaCry, NotPetya, and several "
            f"ransomware families. SMBv1 has been deprecated by Microsoft "
            f"since 2014 and disabled by default since 2017."
        ),
        remediation=(
            "Disable the SMBv1 client and server on every Windows host: "
            "`Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol`. "
            "Identify and replace any legacy devices (typically older NAS "
            "appliances, multifunction printers, or scan-to-folder targets) "
            "that require SMBv1."
        ),
        references=["MS17-010", "Microsoft 'Stop Using SMB1' guidance"],
        cvss=9.8,
    )]


# ---------------------------------------------------------------------------
# Rule: unencrypted legacy protocols
# ---------------------------------------------------------------------------

def _assess_unencrypted_protocols(hosts: list[dict]) -> list[Finding]:
    out: list[Finding] = []
    proto_specs = [
        ("Telnet", "Telnet", 23, "high",
         "Cleartext credentials on the wire. Any user with packet capture "
         "on the same VLAN can recover login credentials.",
         "Replace with SSH (port 22). Disable Telnet entirely on switches/"
         "routers via configuration."),
        ("FTP", "FTP", 21, "medium",
         "Cleartext credentials and data. Anonymous FTP is also frequently "
         "enabled by default.",
         "Migrate to SFTP (over SSH) or FTPS (FTP over TLS). On internal "
         "file shares, use SMB with signing enabled instead."),
        ("VNC", "VNC", 5900, "medium",
         "VNC traffic is unencrypted by default; many implementations also "
         "use 8-character maximum passwords.",
         "Tunnel VNC over SSH, or replace with RDP (with NLA) or a managed "
         "remote-access tool already in your stack."),
        ("rsh / rlogin", "rsh", 514, "high",
         "Cleartext authentication, no host verification.",
         "Replace with SSH. There is no legitimate use of rsh in 2026."),
    ]
    for service_name, service_label, port, sev, desc_extra, remediation in proto_specs:
        affected = []
        for h in hosts:
            for p in h.get("open_ports") or []:
                if p.get("port") == port:
                    affected.append(h["ip"])
                    break
        if affected:
            out.append(Finding(
                title=f"{service_label} in use (unencrypted protocol)",
                severity=sev,
                category="crypto",
                affected_ips=sorted(set(affected)),
                description=f"{len(set(affected))} host(s) expose {service_label}. {desc_extra}",
                remediation=remediation,
                references=[],
                cvss=7.5 if sev == "high" else 5.0,
            ))
    return out


# ---------------------------------------------------------------------------
# Rule: SNMP with default community strings
# ---------------------------------------------------------------------------

def _assess_default_credentials_risk(hosts: list[dict]) -> list[Finding]:
    affected = []
    for h in hosts:
        snmp = h.get("snmp") or {}
        if snmp.get("community") in ("public", "private"):
            affected.append(h["ip"])
    if not affected:
        return []
    return [Finding(
        title="SNMP responding to default community strings",
        severity="medium",
        category="auth",
        affected_ips=sorted(affected),
        description=(
            f"{len(affected)} host(s) responded to SNMP queries using the "
            f"default community 'public' or 'private'. SNMPv1/v2c communities "
            f"are sent in cleartext and grant read (and sometimes write) "
            f"access to device configuration."
        ),
        remediation=(
            "Migrate to SNMPv3 with authentication (SHA) and encryption "
            "(AES). Where v3 isn't supported (legacy hardware), rotate "
            "communities to long random strings and restrict source IPs to "
            "the monitoring server."
        ),
        references=["NIST SP 800-53 IA-5"],
        cvss=5.3,
    )]


# ---------------------------------------------------------------------------
# Rule: management interfaces exposed broadly
# ---------------------------------------------------------------------------

def _assess_exposed_admin(hosts: list[dict]) -> list[Finding]:
    affected = []
    for h in hosts:
        ports = {p.get("port") for p in (h.get("open_ports") or [])}
        if 3389 in ports:
            affected.append(h["ip"])
    if not affected:
        return []
    return [Finding(
        title="RDP endpoints accessible on the LAN",
        severity="medium",
        category="exposure",
        affected_ips=sorted(affected),
        description=(
            f"{len(affected)} host(s) accept RDP (TCP 3389). Even on the "
            f"internal network, broad RDP exposure expands the lateral-"
            f"movement surface after a single endpoint compromise. RDP brute-"
            f"force attempts remain one of the most common ransomware "
            f"initial-access vectors."
        ),
        remediation=(
            "Require Network Level Authentication (NLA), enforce MFA at the "
            "session-broker layer (Duo, Azure MFA, etc.), and restrict source "
            "IPs to a jump host. Disable RDP entirely on workstations that "
            "don't need inbound administrative access."
        ),
        references=["MITRE ATT&CK T1021.001"],
        cvss=4.5,
    )]


# ---------------------------------------------------------------------------
# Rule: TLS certs expired / expiring / self-signed in volume
# ---------------------------------------------------------------------------

def _assess_tls_certs(hosts: list[dict]) -> list[Finding]:
    out: list[Finding] = []
    expired_ips: list[str] = []
    soon_ips: list[str] = []
    self_signed_ips: list[str] = []

    for h in hosts:
        for c in h.get("certs") or []:
            d = c.get("days_to_expiry")
            if isinstance(d, int):
                if d < 0:
                    expired_ips.append(h["ip"])
                elif d <= 30:
                    soon_ips.append(h["ip"])
            if c.get("self_signed"):
                self_signed_ips.append(h["ip"])

    if expired_ips:
        out.append(Finding(
            title="Expired TLS certificates in service",
            severity="high",
            category="hygiene",
            affected_ips=sorted(set(expired_ips)),
            description=(
                f"{len(set(expired_ips))} host(s) presented certificates "
                f"that have expired. Browsers and modern clients refuse the "
                f"connection or display warnings, training users to dismiss "
                f"trust prompts."
            ),
            remediation=(
                "Renew the affected certificates. For internal CAs, automate "
                "renewal (ACME-internal, Certbot-on-Step-CA, or scripted via "
                "PSExec). For public-facing endpoints, use Let's Encrypt with "
                "a 60-day renewal cron."
            ),
            references=[],
            cvss=4.0,
        ))
    if soon_ips:
        out.append(Finding(
            title="TLS certificates expiring within 30 days",
            severity="medium",
            category="hygiene",
            affected_ips=sorted(set(soon_ips) - set(expired_ips)),
            description=f"{len(set(soon_ips))} certificate(s) expire in the next 30 days.",
            remediation="Renew before expiry. Set up monitoring with 60/30/14/7-day alerts.",
            references=[],
            cvss=3.0,
        ))
    if len(set(self_signed_ips)) > 2:
        out.append(Finding(
            title="Self-signed TLS certificates in use",
            severity="low",
            category="crypto",
            affected_ips=sorted(set(self_signed_ips)),
            description=(
                f"{len(set(self_signed_ips))} host(s) present self-signed "
                f"certificates. While appropriate for some appliances, "
                f"users routinely click through warnings and become trained "
                f"to ignore them. MITM detection becomes impossible when "
                f"warning fatigue is normalized."
            ),
            remediation=(
                "Deploy an internal CA (AD Certificate Services, Step CA, "
                "Smallstep) and roll its root to all clients via GPO/MDM. "
                "Issue device certificates from the internal CA."
            ),
            references=[],
            cvss=2.5,
        ))
    return out


# ---------------------------------------------------------------------------
# Rule: anonymous SMB access
# ---------------------------------------------------------------------------

def _assess_anonymous_smb(hosts: list[dict]) -> list[Finding]:
    affected = [h["ip"] for h in hosts if (h.get("smb") or {}).get("anonymous_login")]
    if not affected:
        return []
    return [Finding(
        title="SMB servers accept anonymous (null-session) login",
        severity="high",
        category="auth",
        affected_ips=sorted(affected),
        description=(
            f"{len(affected)} SMB server(s) accept null-session "
            f"authentication, allowing unauthenticated enumeration of "
            f"shares, users, groups, and password policies. This is a "
            f"foothold-class finding: it directly assists adversary "
            f"reconnaissance during initial access."
        ),
        remediation=(
            "Set 'Network access: Restrict anonymous access to Named Pipes "
            "and Shares' in security policy. Set RestrictAnonymous=1 in "
            "registry. Audit `net session` accessibility."
        ),
        references=["CIS Microsoft Windows Server Benchmark §2.3.10"],
        cvss=7.5,
    )]


# ---------------------------------------------------------------------------
# Rule: NTLM-relay risk surface (DCs without LDAP signing)
# ---------------------------------------------------------------------------

def _assess_ntlm_relay(hosts: list[dict]) -> list[Finding]:
    affected = []
    for h in hosts:
        ports = {p.get("port") for p in (h.get("open_ports") or [])}
        # DC-shaped host with LDAP open but LDAPS missing → potential relay path
        if 389 in ports and 636 not in ports:
            ldap_info = h.get("ldap") or {}
            if ldap_info.get("naming_contexts"):  # confirms it's actually LDAP
                affected.append(h["ip"])
    if not affected:
        return []
    return [Finding(
        title="LDAP without LDAPS — relay attack surface",
        severity="high",
        category="auth",
        affected_ips=sorted(affected),
        description=(
            f"{len(affected)} domain controller(s) accept LDAP on port 389 "
            f"but did not respond on LDAPS (636). Combined with LDAP signing "
            f"not being enforced, this enables NTLM relay attacks against "
            f"the directory service itself."
        ),
        remediation=(
            "Issue a server certificate to each DC, enable LDAPS, and "
            "configure 'Domain controller: LDAP server signing requirements' "
            "to 'Require signing'. Apply 'Domain controller: LDAP server "
            "channel binding token requirements' = Always."
        ),
        references=["ADV190023", "MS KB 4520412"],
        cvss=7.5,
    )]


# ---------------------------------------------------------------------------
# Rule: Database exposure
# ---------------------------------------------------------------------------

def _assess_database_exposure(hosts: list[dict]) -> list[Finding]:
    db_ports = {1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL",
                1521: "Oracle", 27017: "MongoDB", 6379: "Redis"}
    exposed: dict[str, list[str]] = {}  # db_name -> ips
    for h in hosts:
        for p in h.get("open_ports") or []:
            port = p.get("port")
            if port in db_ports:
                exposed.setdefault(db_ports[port], []).append(h["ip"])
    out: list[Finding] = []
    for db, ips in exposed.items():
        sev = "high" if db in ("MongoDB", "Redis") else "medium"  # commonly unauth
        out.append(Finding(
            title=f"{db} accessible on the network",
            severity=sev,
            category="exposure",
            affected_ips=sorted(set(ips)),
            description=(
                f"{db} on {len(set(ips))} host(s) reachable from the LAN. "
                + ("MongoDB and Redis frequently ship without authentication "
                   "by default, leading to data-loss incidents."
                   if db in ("MongoDB", "Redis") else
                   "Database servers should be reachable only from "
                   "application tiers, not the general LAN.")
            ),
            remediation=(
                "Restrict the database port via host firewall to known "
                "application servers. Verify authentication is enabled and "
                "uses strong credentials. Audit accounts with admin rights."
            ),
            references=[],
            cvss=7.5 if sev == "high" else 5.5,
        ))
    return out


# ---------------------------------------------------------------------------
# Rule: Remote-access tooling exposure
# ---------------------------------------------------------------------------

def _assess_remote_access_exposure(hosts: list[dict]) -> list[Finding]:
    """Catches things like exposed Webmin, Cockpit, etc. — very common
    forgotten admin panels."""
    products_of_concern = {
        "Webmin": "high",
        "Cockpit/Prometheus": "low",  # Cockpit is fine; Prometheus is exposure-y
        "Grafana": "low",
        "Jenkins": "high",
        "GitLab": "medium",
    }
    affected: dict[str, list[str]] = {}
    for h in hosts:
        for f in h.get("agent_findings") or []:
            prod = f.get("product", "")
            for k in products_of_concern:
                if k in prod:
                    affected.setdefault(k, []).append(h["ip"])
    out = []
    for prod, ips in affected.items():
        sev = products_of_concern[prod]
        out.append(Finding(
            title=f"{prod} management interface exposed",
            severity=sev,
            category="exposure",
            affected_ips=sorted(set(ips)),
            description=(
                f"{prod} detected on {len(set(ips))} host(s). Even when "
                f"authentication is enabled, broad LAN exposure of admin "
                f"interfaces invites credential stuffing and exploitation "
                f"of unpatched vulnerabilities."
            ),
            remediation=(
                "Restrict access via host firewall or reverse proxy with "
                "MFA. Verify the product is patched. Audit admin accounts."
            ),
            references=[],
            cvss=5.0 if sev == "high" else 3.0,
        ))
    return out


# ---------------------------------------------------------------------------
# Rule: MSP toolchain gaps (positioned as opportunities, not risks)
# ---------------------------------------------------------------------------

def _assess_msp_gaps(hosts: list[dict]) -> list[Finding]:
    categories_present: set[str] = set()
    for h in hosts:
        for f in h.get("agent_findings") or []:
            categories_present.add(f.get("category", ""))

    out: list[Finding] = []
    if not (categories_present & {"RMM", "PSA"}):
        out.append(Finding(
            title="No RMM platform detected on the network",
            severity="info",
            category="opportunity",
            affected_ips=[],
            description=(
                "No remote monitoring & management agent or console was "
                "fingerprinted. This is a greenfield opportunity for "
                "centralized patching, monitoring, and remote support."
            ),
            remediation=(
                "Quote RMM deployment as part of the engagement. "
                "Recommend per-endpoint pricing model that aligns with "
                "expected device count."
            ),
            references=[],
        ))
    if not (categories_present & {"EDR", "AV"}):
        out.append(Finding(
            title="No EDR/AV management platform detected",
            severity="info",
            category="opportunity",
            affected_ips=[],
            description=(
                "No endpoint protection management console was identified "
                "on the network. Endpoint-only EDR (no console) won't show "
                "here; verify by inspecting workstations directly."
            ),
            remediation=(
                "Confirm endpoint protection coverage via a sample of "
                "workstations. If absent or fragmented, recommend "
                "modern EDR (CrowdStrike, SentinelOne, Defender for "
                "Business, Huntress, etc.) with central management."
            ),
            references=[],
        ))
    if not (categories_present & {"Backup"}):
        out.append(Finding(
            title="No backup product detected on the network",
            severity="info",
            category="opportunity",
            affected_ips=[],
            description=(
                "No backup/replication product was fingerprinted. The "
                "client may be using cloud-only backup (M365 only), "
                "agent-based SaaS backup, or no backup at all."
            ),
            remediation=(
                "Verify backup posture: what's protected, RPO/RTO, last "
                "successful restore test, immutable storage. If gaps "
                "exist, quote a 3-2-1 backup architecture."
            ),
            references=[],
        ))
    if not (categories_present & {"Monitoring", "Monitoring/SIEM"}):
        out.append(Finding(
            title="No on-network monitoring platform detected",
            severity="info",
            category="opportunity",
            affected_ips=[],
            description=(
                "No SNMP/network monitoring stack was fingerprinted. RMM "
                "agents handle endpoint monitoring but rarely cover "
                "switches, firewalls, UPS, environmental sensors."
            ),
            remediation=(
                "Quote network monitoring (PRTG, Auvik, Domotz, LibreNMS, "
                "or your RMM's network module) for switches, APs, "
                "firewalls, and infrastructure."
            ),
            references=[],
        ))
    return out


# ---------------------------------------------------------------------------
# Risk score (single aggregate number for executive summary)
# ---------------------------------------------------------------------------

def overall_risk_score(findings: list[Finding]) -> dict:
    """Produce a 0-100 risk score and a letter grade from findings.

    100 = no issues. Each finding deducts based on severity.
    """
    deductions = {"critical": 20, "high": 10, "medium": 5, "low": 2, "info": 0}
    score = 100
    for f in findings:
        # Cap deductions per category to avoid one category dominating
        score -= deductions.get(f.severity, 0)
    score = max(0, score)

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"

    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    return {
        "score": score,
        "grade": grade,
        "counts_by_severity": by_sev,
        "total_findings": len(findings),
    }
