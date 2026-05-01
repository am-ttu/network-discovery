"""Host discovery, port scanning, and service identification."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
import platform
import subprocess
from dataclasses import dataclass, field, asdict
from typing import Optional, Iterable

# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------

# Ports scanned by default. Tuned for enterprise discovery.
COMMON_PORTS: list[int] = sorted({
    21, 22, 23, 25, 53, 67, 69, 80, 81, 88, 110, 111, 123, 135, 137, 139,
    143, 161, 162, 389, 443, 445, 465, 500, 515, 548, 554, 587, 593, 623,
    631, 636, 687, 873, 902, 993, 995, 1025, 1080, 1194, 1433, 1434, 1521,
    1701, 1723, 1812, 1883, 1900, 2049, 2082, 2083, 2086, 2087, 2222, 2375,
    2376, 2483, 2484, 3000, 3128, 3260, 3268, 3269, 3283, 3306, 3389, 3478,
    3690, 3702, 4443, 4786, 5000, 5001, 5040, 5060, 5222, 5353, 5357, 5432,
    5555, 5601, 5672, 5800, 5900, 5984, 5985, 5986, 6000, 6379, 6443, 6667,
    7000, 7001, 7547, 7680, 8000, 8008, 8020, 8080, 8081, 8086, 8089, 8090,
    8140, 8443, 8500, 8530, 8531, 8728, 8888, 9000, 9001, 9042, 9090, 9100,
    9200, 9418, 9443, 9999, 10000, 10443, 11211, 27017, 32400, 47808, 49152,
    50000, 54321,
})

# Port -> canonical service name. Deliberately short; banners give specifics.
PORT_SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    67: "DHCP-Server", 69: "TFTP", 80: "HTTP", 81: "HTTP-Alt",
    88: "Kerberos", 110: "POP3", 111: "RPCbind", 123: "NTP",
    135: "MS-RPC (EPM)", 137: "NetBIOS-NS", 139: "NetBIOS-SSN",
    143: "IMAP", 161: "SNMP", 162: "SNMP-Trap", 389: "LDAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 500: "IKE/IPsec",
    515: "LPD-Print", 548: "AFP", 554: "RTSP", 587: "SMTP-Submission",
    593: "RPC-over-HTTP", 623: "IPMI", 631: "IPP-Print", 636: "LDAPS",
    873: "rsync", 902: "VMware-Auth", 993: "IMAPS", 995: "POP3S",
    1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1434: "MSSQL-Monitor",
    1521: "Oracle-DB", 1701: "L2TP", 1723: "PPTP", 1812: "RADIUS",
    1883: "MQTT", 1900: "SSDP/UPnP", 2049: "NFS", 2222: "SSH-Alt",
    2375: "Docker", 2376: "Docker-TLS", 2483: "Oracle-TNS", 2484: "Oracle-TNS-SSL",
    3128: "HTTP-Proxy", 3260: "iSCSI", 3268: "GC-LDAP", 3269: "GC-LDAPS",
    3306: "MySQL", 3389: "RDP", 3478: "STUN/TURN", 3690: "SVN",
    4443: "HTTPS-Alt", 5060: "SIP", 5222: "XMPP", 5353: "mDNS",
    5357: "WSD", 5432: "PostgreSQL", 5555: "ADB/FreeCiv",
    5800: "VNC-HTTP", 5900: "VNC", 5984: "CouchDB",
    5985: "WinRM-HTTP", 5986: "WinRM-HTTPS", 6000: "X11", 6379: "Redis",
    6443: "Kube-API", 6667: "IRC", 7547: "TR-069", 8000: "HTTP-Alt",
    8008: "HTTP-Alt", 8080: "HTTP-Proxy/Alt", 8081: "HTTP-Alt",
    8086: "InfluxDB", 8089: "Splunk", 8140: "Puppet", 8443: "HTTPS-Alt",
    8530: "WSUS", 8531: "WSUS-SSL", 8728: "MikroTik-API", 8888: "HTTP-Alt",
    9000: "HTTP-Alt", 9090: "Cockpit/Prometheus", 9100: "JetDirect-Print",
    9200: "Elasticsearch", 9443: "HTTPS-Alt", 10000: "Webmin",
    11211: "Memcached", 27017: "MongoDB", 32400: "Plex",
    47808: "BACnet", 50000: "SAP",
}

# Signature ports that strongly imply a device role.
ROLE_SIGNATURES: list[tuple[str, set[int], set[int]]] = [
    # (label, must_have_any, bonus_if_any)
    ("Domain Controller",   {88, 389},   {445, 636, 3268, 3269, 464}),
    ("Windows Server/Host", {445, 135},  {3389, 5985, 139}),
    ("ESXi / vCenter",      {902},       {443, 8000, 8080}),
    ("Network Printer",     {9100},      {515, 631, 161, 80}),
    ("Printer (IPP/LPD)",   {631},       {515, 80}),
    ("Router/Switch",       {23},        {161, 22, 80, 443, 8728, 2000}),
    ("Firewall/UTM",        {500},       {443, 4443, 8443, 161}),
    ("Linux/Unix Host",     {22},        {111, 2049}),
    ("macOS Host",          {548},       {22, 5353, 445}),
    ("NAS / Storage",       {2049},      {445, 548, 111, 139, 22}),
    ("Hypervisor (libvirt)", {16509},    {22, 5900}),
    ("VoIP / PBX",          {5060},      {5061, 5222, 80, 443}),
    ("IP Camera / NVR",     {554},       {80, 443, 8000, 8080}),
    ("IoT Device",          {1883},      {8883, 5683}),
    ("Web Server",          {80},        {443, 8080, 8443}),
    ("Database Server",     {1433},      set()),
    ("Database Server",     {3306},      set()),
    ("Database Server",     {5432},      set()),
    ("Database Server",     {1521},      set()),
    ("Database Server",     {27017},     set()),
]


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class OpenPort:
    port: int
    proto: str = "tcp"
    service: str = ""
    banner: str = ""
    version: str = ""
    tls: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Host:
    ip: str
    mac: Optional[str] = None
    hostname: Optional[str] = None
    vendor: Optional[str] = None
    os_guess: Optional[str] = None
    ttl: Optional[int] = None
    is_up: bool = False
    discovery_methods: list[str] = field(default_factory=list)
    open_ports: list[OpenPort] = field(default_factory=list)
    smb: dict = field(default_factory=dict)
    ldap: dict = field(default_factory=dict)
    snmp: dict = field(default_factory=dict)
    netbios: dict = field(default_factory=dict)
    http: list[dict] = field(default_factory=list)
    mdns: dict = field(default_factory=dict)
    ssdp: dict = field(default_factory=dict)
    certs: list[dict] = field(default_factory=list)
    wmi: dict = field(default_factory=dict)
    agent_findings: list[dict] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def open_port_set(self) -> set[int]:
        return {p.port for p in self.open_ports}

    def device_type(self) -> str:
        """Best-guess device classification from collected signals."""
        ports = self.open_port_set()

        # Stronger signals first
        if {88, 389, 445}.issubset(ports):
            return "Domain Controller"

        # OS guess can override vague port-only matches
        if self.os_guess:
            og = self.os_guess.lower()
            if "windows server" in og and "domain" in " ".join(self.notes).lower():
                return "Domain Controller"

        best = None
        best_score = 0
        for label, must, bonus in ROLE_SIGNATURES:
            if must.issubset(ports):
                score = 10 + len(bonus & ports)
                if score > best_score:
                    best = label
                    best_score = score
        if best:
            return best

        # Vendor-based fallbacks for devices with no/few ports
        v = (self.vendor or "").lower()
        if any(k in v for k in ("hewlett", "hp inc", "lexmark", "brother", "xerox", "canon", "kyocera", "ricoh")):
            return "Printer (likely)"
        if any(k in v for k in ("cisco", "juniper", "aruba", "mikrotik", "ubiquiti", "arista", "netgear", "tp-link", "d-link", "ruckus")):
            return "Network Equipment"
        if "apple" in v:
            return "Apple Device"
        if "raspberry" in v:
            return "Raspberry Pi / SBC"
        if any(k in v for k in ("axis", "hikvision", "dahua")):
            return "IP Camera"
        if any(k in v for k in ("sonos", "nest", "amazon", "roku", "lifi")):
            return "IoT / Consumer Device"

        if ports:
            return "Host (generic)"
        return "Unknown"

    def summary(self) -> str:
        parts = [self.ip]
        if self.hostname:
            parts.append(self.hostname)
        if self.mac:
            parts.append(self.mac)
        if self.vendor:
            parts.append(f"[{self.vendor}]")
        return " — ".join(parts)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["open_ports"] = [p.to_dict() if isinstance(p, OpenPort) else p for p in self.open_ports]
        d["device_type"] = self.device_type()
        return d


# ---------------------------------------------------------------------------
# Network interface / CIDR helpers
# ---------------------------------------------------------------------------

def get_local_networks() -> list[dict]:
    """Return list of local IPv4 networks as dicts with iface/ip/netmask/cidr/gateway."""
    nets: list[dict] = []
    try:
        import psutil  # type: ignore
    except ImportError:
        return nets

    gateways = {}
    try:
        # psutil 5.7+: net_if_stats; gateways need a different approach per-OS.
        if platform.system() == "Windows":
            gateways = _windows_gateways()
        else:
            gateways = _posix_gateways()
    except Exception:
        gateways = {}

    stats = psutil.net_if_stats()
    for iface, addrs in psutil.net_if_addrs().items():
        if iface in stats and not stats[iface].isup:
            continue
        for addr in addrs:
            if addr.family != socket.AF_INET:
                continue
            ip = addr.address
            mask = addr.netmask
            if not ip or ip.startswith("127.") or ip.startswith("169.254."):
                continue
            if not mask:
                continue
            try:
                net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
            except ValueError:
                continue
            if net.prefixlen < 16:  # skip silly-huge networks
                continue
            nets.append({
                "iface": iface,
                "ip": ip,
                "netmask": mask,
                "cidr": str(net),
                "gateway": gateways.get(iface),
            })
    return nets


def _posix_gateways() -> dict:
    result = {}
    try:
        # parse /proc/net/route (Linux)
        with open("/proc/net/route") as f:
            next(f)  # header
            for line in f:
                parts = line.strip().split()
                if len(parts) < 4:
                    continue
                iface, dest, gw = parts[0], parts[1], parts[2]
                if dest == "00000000":
                    gw_ip = ".".join(str(int(gw[i:i+2], 16)) for i in (6, 4, 2, 0))
                    result[iface] = gw_ip
    except FileNotFoundError:
        pass
    return result


def _windows_gateways() -> dict:
    """Best-effort gateway lookup on Windows via `route print` parsing."""
    result = {}
    try:
        out = subprocess.run(["route", "print", "-4"], capture_output=True, text=True, timeout=8)
        # parsing 'route print' cleanly is painful; we skip iface mapping and
        # just return an empty dict — gateway info is nice-to-have, not critical.
        _ = out.stdout
    except Exception:
        pass
    return result


def expand_targets(targets: Iterable[str]) -> list[str]:
    """Expand a mix of IPs / CIDRs / ranges into a sorted unique IP list.

    Accepts:
        - CIDRs: "10.0.0.0/24"
        - Single IPs: "10.0.0.5"
        - Dotted ranges: "10.0.0.10-50"
        - Hostnames: "server.lan" (resolved to an IP)

    Malformed inputs are silently skipped — the caller sees them reflected
    in the returned count rather than a crash mid-scan.
    """
    out: set[str] = set()
    for t in targets:
        t = t.strip()
        if not t:
            continue
        # CIDR
        if "/" in t:
            try:
                net = ipaddress.ip_network(t, strict=False)
                if net.num_addresses <= 2:
                    for a in (net.network_address, net.broadcast_address):
                        out.add(str(a))
                else:
                    for h in net.hosts():
                        out.add(str(h))
            except ValueError:
                continue
            continue

        # Dotted range: 192.168.1.10-50
        if "-" in t and t.count(".") == 3:
            try:
                base, rng = t.rsplit(".", 1)
                parts = rng.split("-")
                if len(parts) != 2:
                    raise ValueError("range must be N-M")
                lo, hi = int(parts[0]), int(parts[1])
                if not (0 <= lo <= hi <= 255):
                    raise ValueError("octet range out of bounds")
                # Validate the base octets
                ipaddress.ip_address(f"{base}.{lo}")
                for i in range(lo, hi + 1):
                    out.add(f"{base}.{i}")
                continue
            except (ValueError, IndexError):
                pass  # fall through to single-IP / hostname handling

        # Single IP
        try:
            ipaddress.ip_address(t)
            out.add(t)
            continue
        except ValueError:
            pass

        # Hostname — resolve
        try:
            resolved = socket.gethostbyname(t)
            out.add(resolved)
        except (socket.gaierror, socket.herror):
            continue

    def _sort_key(ip: str):
        try:
            return tuple(int(p) for p in ip.split("."))
        except (ValueError, AttributeError):
            return (999, 0, 0, 0)

    return sorted(out, key=_sort_key)


# ---------------------------------------------------------------------------
# Host discovery
# ---------------------------------------------------------------------------

def arp_scan(cidr: str, timeout: float = 2.0) -> list[tuple[str, str]]:
    """ARP-scan a local subnet. Requires scapy and admin privileges.

    Returns list of (ip, mac). Empty list if scapy unavailable or denied.
    """
    try:
        from scapy.all import ARP, Ether, srp, conf  # type: ignore
    except ImportError:
        return []

    conf.verb = 0
    try:
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=cidr),
            timeout=timeout,
            verbose=False,
        )
    except PermissionError:
        return []
    except Exception:
        return []

    results: list[tuple[str, str]] = []
    for _, rcv in ans:
        results.append((rcv.psrc, rcv.hwsrc.lower()))
    return results


async def _tcp_probe(ip: str, port: int, timeout: float = 1.0) -> bool:
    try:
        fut = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(fut, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def tcp_sweep(ips: list[str], ports: list[int] = None, timeout: float = 1.0,
                    concurrency: int = 512) -> dict[str, list[int]]:
    """Probe each IP on a small set of discovery ports. Hosts with any open
    port are considered 'up'."""
    if ports is None:
        # Common ports that most devices expose in an enterprise LAN.
        ports = [80, 443, 22, 445, 3389, 135, 139, 161, 8080, 8443, 53, 9100]

    sem = asyncio.Semaphore(concurrency)
    results: dict[str, set[int]] = {ip: set() for ip in ips}

    async def one(ip: str, p: int):
        async with sem:
            if await _tcp_probe(ip, p, timeout):
                results[ip].add(p)

    tasks = [one(ip, p) for ip in ips for p in ports]
    for i in range(0, len(tasks), 4096):
        await asyncio.gather(*tasks[i:i + 4096])

    return {ip: sorted(ps) for ip, ps in results.items() if ps}


def icmp_ping(ip: str, timeout_s: int = 1) -> Optional[int]:
    """Ping a single host. Returns TTL if reachable, else None."""
    is_win = platform.system() == "Windows"
    cmd = (
        ["ping", "-n", "1", "-w", str(timeout_s * 1000), ip] if is_win
        else ["ping", "-c", "1", "-W", str(timeout_s), ip]
    )
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s + 2)
        if out.returncode != 0:
            return None
        m = re.search(r"ttl[=:](\d+)", out.stdout, re.IGNORECASE)
        if m:
            return int(m.group(1))
        return 0  # reachable, TTL unknown
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Port scanning
# ---------------------------------------------------------------------------

async def _scan_one(ip: str, port: int, timeout: float) -> Optional[OpenPort]:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
    except Exception:
        return None

    op = OpenPort(port=port, service=PORT_SERVICES.get(port, ""))

    # Banner grab (best-effort)
    try:
        if port in (80, 81, 8000, 8008, 8080, 8081, 8888, 9000, 10000):
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: netdiscover\r\n\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(2048), timeout=timeout)
            op.banner = data.decode("utf-8", errors="replace").strip()[:800]
        elif port in (443, 4443, 8443, 9443, 10443):
            op.tls = True
            # Skip explicit TLS handshake here; handled later in http_probe
        else:
            # Passive wait for greeting (FTP, SSH, SMTP, POP3, IMAP, etc.)
            try:
                data = await asyncio.wait_for(reader.read(1024), timeout=min(timeout, 1.5))
                op.banner = data.decode("utf-8", errors="replace").strip()[:400]
            except asyncio.TimeoutError:
                op.banner = ""
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    # Version extraction from common banners
    op.version = _extract_version(port, op.banner)
    return op


def _extract_version(port: int, banner: str) -> str:
    if not banner:
        return ""
    b = banner.strip()
    # SSH
    m = re.match(r"SSH-\d\.\d-([^\r\n ]+)", b)
    if m:
        return f"SSH {m.group(1)}"
    # FTP
    m = re.search(r"220[- ]([^\r\n]+)", b)
    if m and port == 21:
        return m.group(1).strip()[:120]
    # SMTP
    if port in (25, 465, 587):
        m = re.search(r"220[- ]([^\r\n]+)", b)
        if m:
            return m.group(1).strip()[:120]
    # HTTP
    m = re.search(r"Server:\s*([^\r\n]+)", b, re.IGNORECASE)
    if m:
        return m.group(1).strip()[:120]
    # Generic first line
    return b.splitlines()[0][:120] if b else ""


async def scan_ports(ip: str, ports: list[int], timeout: float = 1.2,
                     concurrency: int = 128) -> list[OpenPort]:
    sem = asyncio.Semaphore(concurrency)

    async def one(p: int):
        async with sem:
            return await _scan_one(ip, p, timeout)

    results = await asyncio.gather(*(one(p) for p in ports))
    return [r for r in results if r is not None]


# ---------------------------------------------------------------------------
# HTTP / HTTPS probe for extra fingerprinting
# ---------------------------------------------------------------------------

def http_probe(ip: str, port: int, use_tls: bool, timeout: float = 3.0) -> dict:
    import requests  # local import to keep startup fast
    scheme = "https" if use_tls else "http"
    url = f"{scheme}://{ip}:{port}/"
    try:
        r = requests.get(url, timeout=timeout, verify=False, allow_redirects=False)
    except Exception as e:
        return {"url": url, "error": str(e)[:120]}

    title = ""
    m = re.search(r"<title[^>]*>([^<]+)</title>", r.text or "", re.IGNORECASE | re.DOTALL)
    if m:
        title = m.group(1).strip()[:160]

    info = {
        "url": url,
        "status": r.status_code,
        "server": r.headers.get("Server", ""),
        "x_powered_by": r.headers.get("X-Powered-By", ""),
        "title": title,
    }
    # Quick product fingerprints
    hay = " ".join([info["server"], info["x_powered_by"], title]).lower()
    products = []
    for p in [
        "iis", "apache", "nginx", "lighttpd", "tomcat", "jetty", "openresty",
        "microsoft-httpapi", "squid", "pfSense", "fortigate", "mikrotik",
        "unifi", "meraki", "vmware", "esxi", "vcenter", "xenserver", "grafana",
        "prometheus", "jenkins", "gitlab", "gitea", "proxmox", "synology",
        "qnap", "truenas", "freenas", "sonicwall", "watchguard", "sophos",
        "ubiquiti", "webmin", "splunk", "wsus", "veeam", "cups", "plex",
    ]:
        if p in hay:
            products.append(p)
    info["fingerprints"] = products
    return info


# ---------------------------------------------------------------------------
# Name resolution
# ---------------------------------------------------------------------------

def reverse_dns(ip: str, timeout: float = 1.0) -> Optional[str]:
    socket.setdefaulttimeout(timeout)
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(None)


def ttl_os_hint(ttl: Optional[int]) -> Optional[str]:
    if not ttl:
        return None
    # Common defaults — crude but often useful
    if ttl <= 64:
        return "Linux/Unix/macOS (TTL≈64)"
    if ttl <= 128:
        return "Windows (TTL≈128)"
    if ttl <= 255:
        return "Network device (TTL≈255)"
    return None


# ---------------------------------------------------------------------------
# TLS certificate extraction
# ---------------------------------------------------------------------------

def tls_cert_info(ip: str, port: int, timeout: float = 4.0) -> Optional[dict]:
    """Fetch and parse the leaf cert from a TLS endpoint.

    Returns subject, issuer, SANs, validity window, days-to-expiry, and
    signature algorithm. None on handshake failure.
    """
    import datetime as _dt
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Negotiate broadly — client certs in MSP scans are rarely in scope
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass

    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=ip) as tls:
                der = tls.getpeercert(binary_form=True)
                cert_parsed = tls.getpeercert()  # may be {} if cert not fully parsed
                tls_version = tls.version() or ""
                cipher = tls.cipher() or ("", "", 0)
    except Exception:
        return None

    info: dict = {"port": port, "tls_version": tls_version, "cipher": cipher[0] if cipher else ""}

    # Try to parse with cryptography for richer data; fall back to ssl.
    try:
        from cryptography import x509  # type: ignore
        from cryptography.hazmat.backends import default_backend  # type: ignore

        cert = x509.load_der_x509_certificate(der, default_backend())
        subject = ", ".join(a.rfc4514_string() for a in cert.subject.rdns)
        issuer = ", ".join(a.rfc4514_string() for a in cert.issuer.rdns)
        not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before
        not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
        now = _dt.datetime.now(_dt.timezone.utc) if not_after.tzinfo else _dt.datetime.utcnow()
        days_to_expiry = (not_after - now).days
        sans: list[str] = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = [str(n.value) for n in ext.value]
        except Exception:
            pass
        info.update({
            "subject": subject, "issuer": issuer,
            "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
            "days_to_expiry": days_to_expiry,
            "sig_algorithm": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "",
            "serial": format(cert.serial_number, "x"),
            "sans": sans[:30],
            "self_signed": subject == issuer,
        })
    except ImportError:
        # Minimal parsing using the stdlib dict if available
        if cert_parsed:
            def _join(rdns):
                return ", ".join(
                    "=".join(a) for rdn in (rdns or []) for a in rdn
                )
            info["subject"] = _join(cert_parsed.get("subject"))
            info["issuer"]  = _join(cert_parsed.get("issuer"))
            info["not_before"] = cert_parsed.get("notBefore", "")
            info["not_after"]  = cert_parsed.get("notAfter", "")
            info["sans"] = [v for (k, v) in cert_parsed.get("subjectAltName", []) if k.lower() == "dns"]
            info["self_signed"] = info["subject"] == info["issuer"]
    except Exception:
        pass

    return info
