"""Fingerprint management, security, and backup agents from network signals.

The goal is to answer "what's already installed here?" before quoting:
- RMM platforms (ConnectWise, Datto RMM, N-able, Kaseya, NinjaOne, Atera, …)
- EDR / AV (CrowdStrike, SentinelOne, Sophos, ESET, Defender ATP, …)
- Backup (Veeam, Datto, Acronis, Unitrends, Cohesity, Rubrik, …)
- Monitoring (PRTG, Nagios, Zabbix, LibreNMS, Auvik, Domotz, …)
- Patching (WSUS, ManageEngine Patch Manager, PDQ Deploy, Action1, …)
- Productivity / LOB servers (Exchange, SharePoint, QuickBooks DB, Sage, …)

Each signal is either a distinctive port, a banner / HTTP title match, or
a combination. We keep the detection conservative — false positives on
"is Datto already here?" would be worse than a silent miss.
"""
from __future__ import annotations

from typing import Iterable

# Port -> (category, product, confidence)
# Confidence: "high" (port is vendor-specific), "medium" (port needs HTTP confirm)
PORT_SIGNATURES: dict[int, list[tuple[str, str, str]]] = {
    # Backup
    9392:  [("Backup",       "Veeam Backup & Replication",           "high")],
    9393:  [("Backup",       "Veeam Backup & Replication",           "high")],
    9401:  [("Backup",       "Veeam Backup & Replication",           "high")],
    10000: [("Backup",       "Veritas Backup Exec / Webmin",         "medium")],
    10001: [("Backup",       "Veritas Backup Exec Agent",            "medium")],
    10051: [("Monitoring",   "Zabbix Server/Proxy",                  "high")],
    10050: [("Monitoring",   "Zabbix Agent",                         "high")],
    5671:  [("Backup",       "Rubrik / AMQPS",                       "medium")],
    13720: [("Backup",       "Veritas NetBackup",                    "high")],
    13724: [("Backup",       "Veritas NetBackup",                    "high")],
    13782: [("Backup",       "Veritas NetBackup",                    "high")],
    13783: [("Backup",       "Veritas NetBackup",                    "high")],
    8014:  [("Backup",       "Datto SIRIS / BDR Web",                "medium")],

    # RMM
    5723:  [("Management",   "SCCM/SCOM Agent",                      "high")],
    8040:  [("RMM",          "Kaseya VSA (legacy)",                  "medium")],
    5222:  [("RMM / Chat",   "ConnectWise Control / XMPP",           "medium")],
    8006:  [("Virt/RMM",     "Proxmox / Various",                    "medium")],
    15000: [("RMM",          "NinjaOne Agent (approx.)",             "medium")],

    # Patching / Update
    8530:  [("Patching",     "Microsoft WSUS",                       "high")],
    8531:  [("Patching",     "Microsoft WSUS",                       "high")],
    3132:  [("Patching",     "Ivanti Patch / LANDesk",               "medium")],

    # EDR / AV management consoles (medium confidence unless HTTP confirms)
    4444:  [("EDR",          "CrowdStrike / Misc",                   "medium")],
    8008:  [("EDR",          "Symantec Endpoint Protection Manager", "medium")],
    6888:  [("EDR",          "Sophos (Heartbeat)",                   "medium")],

    # Productivity / LOB
    55000: [("LOB",          "QuickBooks DB Server Manager",         "medium")],
    55363: [("LOB",          "QuickBooks DB Server Manager",         "medium")],
    55378: [("LOB",          "QuickBooks DB Server Manager",         "medium")],

    # Monitoring / observability
    3000:  [("Monitoring",   "Grafana",                              "medium")],
    9000:  [("Monitoring",   "SonarQube / Portainer",                "medium")],
    9090:  [("Monitoring",   "Prometheus / Cockpit",                 "medium")],
    8086:  [("Monitoring",   "InfluxDB",                             "high")],
    8089:  [("Monitoring",   "Splunk",                               "high")],
    8140:  [("Config Mgmt",  "Puppet",                               "high")],
}


# HTTP title / server / x-powered-by keywords → (category, product)
HTTP_FINGERPRINTS: list[tuple[str, tuple[str, str]]] = [
    # RMM
    ("connectwise",            ("RMM", "ConnectWise (Automate/Manage/Control)")),
    ("labtech",                ("RMM", "ConnectWise Automate (LabTech)")),
    ("screenconnect",          ("RMM", "ConnectWise ScreenConnect/Control")),
    ("kaseya",                 ("RMM", "Kaseya VSA")),
    ("datto rmm",              ("RMM", "Datto RMM")),
    ("autotask",               ("PSA", "Datto Autotask PSA")),
    ("ninjarmm",               ("RMM", "NinjaOne (NinjaRMM)")),
    ("ninjaone",               ("RMM", "NinjaOne")),
    ("atera",                  ("RMM", "Atera")),
    ("n-central",              ("RMM", "N-able N-central")),
    ("n-able",                 ("RMM", "N-able")),
    ("solarwinds",             ("RMM/Mon", "SolarWinds")),
    ("pulseway",               ("RMM", "Pulseway")),
    ("syncro",                 ("RMM", "SyncroMSP")),
    ("manageengine",           ("RMM/Patching", "ManageEngine")),
    ("action1",                ("Patching", "Action1")),
    ("pdq deploy",             ("Patching", "PDQ Deploy")),
    ("pdq inventory",          ("Patching", "PDQ Inventory")),

    # EDR / AV consoles
    ("crowdstrike",            ("EDR", "CrowdStrike Falcon")),
    ("sentinelone",            ("EDR", "SentinelOne")),
    ("sophos",                 ("EDR", "Sophos Central/SEPM")),
    ("eset",                   ("AV",  "ESET PROTECT")),
    ("kaspersky",              ("AV",  "Kaspersky Security Center")),
    ("bitdefender",            ("EDR", "Bitdefender GravityZone")),
    ("trend micro",            ("EDR", "Trend Micro")),
    ("webroot",                ("AV",  "Webroot")),
    ("malwarebytes",           ("EDR", "Malwarebytes Nebula")),
    ("huntress",               ("EDR", "Huntress")),
    ("carbon black",           ("EDR", "VMware Carbon Black")),
    ("cylance",                ("EDR", "BlackBerry Cylance")),

    # Backup
    ("veeam",                  ("Backup", "Veeam Backup & Replication")),
    ("datto",                  ("Backup", "Datto")),
    ("acronis",                ("Backup", "Acronis Cyber Protect")),
    ("unitrends",              ("Backup", "Unitrends")),
    ("cohesity",               ("Backup", "Cohesity")),
    ("rubrik",                 ("Backup", "Rubrik")),
    ("backup exec",            ("Backup", "Veritas Backup Exec")),
    ("netbackup",              ("Backup", "Veritas NetBackup")),
    ("altaro",                 ("Backup", "Altaro / Hornetsecurity")),
    ("arcserve",               ("Backup", "Arcserve")),
    ("storagecraft",           ("Backup", "StorageCraft / Arcserve ShadowXafe")),
    ("macrium",                ("Backup", "Macrium")),
    ("msp360",                 ("Backup", "MSP360 / CloudBerry")),
    ("nakivo",                 ("Backup", "NAKIVO")),

    # Monitoring
    ("prtg",                   ("Monitoring", "Paessler PRTG")),
    ("nagios",                 ("Monitoring", "Nagios")),
    ("icinga",                 ("Monitoring", "Icinga")),
    ("zabbix",                 ("Monitoring", "Zabbix")),
    ("librenms",               ("Monitoring", "LibreNMS")),
    ("observium",              ("Monitoring", "Observium")),
    ("auvik",                  ("Monitoring", "Auvik")),
    ("domotz",                 ("Monitoring", "Domotz")),
    ("grafana",                ("Monitoring", "Grafana")),
    ("prometheus",             ("Monitoring", "Prometheus")),
    ("splunk",                 ("Monitoring/SIEM", "Splunk")),
    ("graylog",                ("Monitoring/SIEM", "Graylog")),

    # Productivity / collab / LOB
    ("exchange",               ("Mail", "Microsoft Exchange")),
    ("outlook web app",        ("Mail", "Microsoft Exchange OWA")),
    ("sharepoint",             ("Collab", "Microsoft SharePoint")),
    ("owncloud",               ("Collab", "ownCloud")),
    ("nextcloud",              ("Collab", "Nextcloud")),
    ("gitlab",                 ("DevOps", "GitLab")),
    ("jenkins",                ("DevOps", "Jenkins")),
    ("sonarqube",              ("DevOps", "SonarQube")),
    ("portainer",              ("DevOps", "Portainer")),
    ("proxmox",                ("Virt",  "Proxmox VE")),
    ("vmware",                 ("Virt",  "VMware")),
    ("esxi",                   ("Virt",  "VMware ESXi")),
    ("vcenter",                ("Virt",  "VMware vCenter")),
    ("synology",               ("NAS",   "Synology DSM")),
    ("qnap",                   ("NAS",   "QNAP QTS")),
    ("truenas",                ("NAS",   "TrueNAS")),
    ("freenas",                ("NAS",   "FreeNAS")),
    ("unraid",                 ("NAS",   "Unraid")),

    # Networking
    ("pfsense",                ("Firewall", "pfSense")),
    ("opnsense",               ("Firewall", "OPNsense")),
    ("fortigate",              ("Firewall", "Fortinet FortiGate")),
    ("sonicwall",              ("Firewall", "SonicWall")),
    ("sophos firewall",        ("Firewall", "Sophos XG/UTM")),
    ("watchguard",             ("Firewall", "WatchGuard")),
    ("cisco",                  ("Network",  "Cisco")),
    ("meraki",                 ("Network",  "Cisco Meraki")),
    ("unifi",                  ("Network",  "Ubiquiti UniFi")),
    ("mikrotik",               ("Network",  "MikroTik RouterOS")),

    # Patching / RMM web
    ("wsus",                   ("Patching", "Microsoft WSUS")),
    ("sccm",                   ("Patching", "Microsoft SCCM / MECM")),

    # LOB apps
    ("quickbooks",             ("LOB", "QuickBooks")),
    ("sage",                   ("LOB", "Sage")),
    ("dynamics",               ("LOB", "Microsoft Dynamics")),
    ("tigerpaw",               ("LOB", "Tigerpaw")),
]


def fingerprint_host(host) -> list[dict]:
    """Return list of {category, product, source, confidence} for a host.

    `host` is the Host dataclass instance from core.py; duck-typed so we
    don't create a cross-module import cycle.
    """
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(cat: str, product: str, source: str, confidence: str) -> None:
        key = (cat, product)
        if key in seen:
            return
        seen.add(key)
        findings.append({
            "category": cat, "product": product,
            "source": source, "confidence": confidence,
        })

    # Port-based signatures
    for p in getattr(host, "open_ports", []):
        port = p.port if hasattr(p, "port") else p.get("port")
        sigs = PORT_SIGNATURES.get(port, [])
        for cat, product, conf in sigs:
            if conf == "high":
                add(cat, product, f"port {port}", conf)
            # medium-confidence port signals are promoted only when confirmed
            # by an HTTP fingerprint below — avoids false positives like "443
            # means CrowdStrike."

    # HTTP fingerprints
    for hp in getattr(host, "http", []) or []:
        hay_parts = [
            hp.get("server", ""),
            hp.get("x_powered_by", ""),
            hp.get("title", ""),
        ]
        hay = " ".join(str(x) for x in hay_parts).lower()
        for needle, (cat, product) in HTTP_FINGERPRINTS:
            if needle in hay:
                add(cat, product, f"HTTP {hp.get('url', '')}", "high")

    # SMB / LDAP signals
    smb = getattr(host, "smb", None) or {}
    os_str = _as_str(smb.get("server_os")).lower()
    if "exchange" in os_str:
        add("Mail", "Microsoft Exchange", "SMB server string", "high")

    # SNMP sysDescr sometimes names the vendor platform
    snmp = getattr(host, "snmp", None) or {}
    sysdescr = _as_str(snmp.get("sysDescr")).lower()
    for needle, (cat, product) in HTTP_FINGERPRINTS:
        if needle in sysdescr:
            add(cat, product, "SNMP sysDescr", "high")

    return findings


def _as_str(v) -> str:
    """Coerce anything impacket/wmi/snmp might return into a string.

    Bytes get decoded (replacing invalid sequences), None becomes '', and
    everything else goes through str(). Used before .lower() / substring
    checks to defend against upstream libraries returning raw bytes.
    """
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    return str(v)


def summarize_agents(hosts: Iterable) -> dict:
    """Aggregate findings across all hosts into a summary for the report."""
    by_product: dict[str, dict] = {}
    by_category: dict[str, set[str]] = {}
    for h in hosts:
        for f in getattr(h, "agent_findings", []) or []:
            key = f["product"]
            entry = by_product.setdefault(key, {
                "category": f["category"], "product": key,
                "hosts": set(), "confidences": set(),
            })
            entry["hosts"].add(getattr(h, "ip", h.get("ip") if isinstance(h, dict) else ""))
            entry["confidences"].add(f["confidence"])
            by_category.setdefault(f["category"], set()).add(key)

    products = []
    for p in by_product.values():
        products.append({
            "category": p["category"],
            "product": p["product"],
            "host_count": len(p["hosts"]),
            "hosts": sorted(p["hosts"]),
            "confidence": "high" if "high" in p["confidences"] else "medium",
        })
    products.sort(key=lambda x: (x["category"], -x["host_count"], x["product"]))

    categories = {c: sorted(products_set) for c, products_set in by_category.items()}
    return {"products": products, "categories": categories}
