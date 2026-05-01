"""Broadcast / multicast discovery.

These find devices that won't show up via ARP or ICMP — Apple gear,
Chromecasts, printers in sleep mode, routers advertising UPnP, etc.

All functions are self-contained UDP senders that join the relevant
multicast group briefly, collect responses, and return structured data.
No third-party dependencies needed for mDNS/SSDP.
"""
from __future__ import annotations

import socket
import struct
import time

# ---------------------------------------------------------------------------
# SSDP / UPnP  (239.255.255.250:1900)
# ---------------------------------------------------------------------------

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900

_SSDP_SEARCHES = [
    "ssdp:all",
    "upnp:rootdevice",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:MediaServer:1",
    "urn:schemas-upnp-org:device:MediaRenderer:1",
    "urn:dial-multiscreen-org:device:dial:1",   # Chromecast / DIAL
]


def ssdp_discover(timeout: float = 3.0) -> list[dict]:
    """Send M-SEARCH for common UPnP targets and return device responses."""
    results: dict[str, dict] = {}

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:
        pass
    sock.settimeout(0.4)

    for st in _SSDP_SEARCHES:
        msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
            'MAN: "ssdp:discover"\r\n'
            "MX: 2\r\n"
            f"ST: {st}\r\n"
            "USER-AGENT: netdiscover/0.2\r\n\r\n"
        ).encode()
        try:
            sock.sendto(msg, (SSDP_ADDR, SSDP_PORT))
        except OSError:
            continue

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        ip = addr[0]
        text = data.decode("utf-8", errors="replace")
        headers = {}
        for line in text.split("\r\n")[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().upper()] = v.strip()

        entry = results.setdefault(ip, {"ip": ip, "servers": set(), "locations": set(),
                                        "sts": set(), "usn": set(), "nt": set()})
        if "SERVER" in headers:
            entry["servers"].add(headers["SERVER"])
        if "LOCATION" in headers:
            entry["locations"].add(headers["LOCATION"])
        if "ST" in headers:
            entry["sts"].add(headers["ST"])
        if "NT" in headers:
            entry["nt"].add(headers["NT"])
        if "USN" in headers:
            entry["usn"].add(headers["USN"])

    try:
        sock.close()
    except OSError:
        pass

    out: list[dict] = []
    for ip, e in results.items():
        out.append({
            "ip": ip,
            "servers": sorted(e["servers"]),
            "locations": sorted(e["locations"])[:6],
            "service_types": sorted(s for s in (e["sts"] | e["nt"]) if s),
        })
    return out


# ---------------------------------------------------------------------------
# mDNS / Bonjour  (224.0.0.251:5353)
# ---------------------------------------------------------------------------

MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353

# Common service types advertised on home and enterprise LANs
_MDNS_SERVICES = [
    "_services._dns-sd._udp.local",     # meta: "what services exist?"
    "_workstation._tcp.local",
    "_smb._tcp.local",
    "_afpovertcp._tcp.local",           # macOS file sharing
    "_airplay._tcp.local",
    "_raop._tcp.local",                 # AirPlay audio
    "_googlecast._tcp.local",
    "_ipp._tcp.local",                  # IPP printers
    "_ipps._tcp.local",
    "_printer._tcp.local",
    "_pdl-datastream._tcp.local",       # JetDirect
    "_device-info._tcp.local",
    "_http._tcp.local",
    "_ssh._tcp.local",
    "_sftp-ssh._tcp.local",
    "_hap._tcp.local",                  # HomeKit
    "_spotify-connect._tcp.local",
    "_sonos._tcp.local",
    "_rfb._tcp.local",                  # VNC
]


def _encode_name(name: str) -> bytes:
    out = b""
    for part in name.strip(".").split("."):
        b = part.encode("utf-8")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def _mdns_query_packet(name: str, qtype: int = 12) -> bytes:
    # DNS header: id=0, flags=0 (standard query, no truncation),
    # qd=1, an=0, ns=0, ar=0
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    question = _encode_name(name) + struct.pack(">HH", qtype, 1)  # QTYPE=PTR, QCLASS=IN
    return header + question


def _parse_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels = []
    jumped = False
    orig = offset
    depth = 0
    while depth < 20:
        depth += 1
        if offset >= len(data):
            break
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                orig = offset + 2
            offset = ptr
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", errors="replace"))
        offset += length
    name = ".".join(labels)
    return name, (orig if jumped else offset)


def _parse_dns_response(data: bytes) -> list[dict]:
    """Extract (type, name, rdata) tuples from an mDNS response packet."""
    if len(data) < 12:
        return []
    _id, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    offset = 12
    for _ in range(qd):  # skip questions
        _, offset = _parse_dns_name(data, offset)
        offset += 4
    records: list[dict] = []
    for _ in range(an + ns + ar):
        if offset >= len(data):
            break
        name, offset = _parse_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        rec: dict = {"name": name, "type": rtype, "ttl": ttl}
        try:
            if rtype == 1 and rdlen == 4:  # A
                rec["rdata"] = ".".join(str(b) for b in rdata)
            elif rtype == 12:  # PTR
                rec["rdata"], _ = _parse_dns_name(data, offset)
            elif rtype == 16:  # TXT
                txts, i = [], 0
                while i < len(rdata):
                    ln = rdata[i]; i += 1
                    txts.append(rdata[i:i + ln].decode("utf-8", errors="replace"))
                    i += ln
                rec["rdata"] = txts
            elif rtype == 33:  # SRV
                if rdlen >= 6:
                    prio, weight, port = struct.unpack(">HHH", rdata[:6])
                    target, _ = _parse_dns_name(data, offset + 6)
                    rec["rdata"] = {"priority": prio, "weight": weight, "port": port, "target": target}
            elif rtype == 28 and rdlen == 16:  # AAAA
                rec["rdata"] = ":".join(f"{rdata[i]:02x}{rdata[i+1]:02x}" for i in range(0, 16, 2))
            else:
                rec["rdata"] = rdata.hex()
        except Exception:
            rec["rdata"] = rdata.hex()
        records.append(rec)
        offset += rdlen
    return records


def mdns_discover(timeout: float = 3.0) -> list[dict]:
    """Probe standard mDNS service types. Returns per-IP summaries."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    except OSError:
        pass
    sock.settimeout(0.4)

    for svc in _MDNS_SERVICES:
        try:
            sock.sendto(_mdns_query_packet(svc, qtype=12), (MDNS_ADDR, MDNS_PORT))
        except OSError:
            continue

    found: dict[str, dict] = {}
    name_to_ip: dict[str, str] = {}
    # First pass — collect A records and PTRs; we'll stitch on a second pass.
    raw_records: list[tuple[str, dict]] = []  # (responder_ip, record)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        ip = addr[0]
        for rec in _parse_dns_response(data):
            raw_records.append((ip, rec))
            if rec["type"] == 1 and isinstance(rec.get("rdata"), str):
                name_to_ip[rec["name"].rstrip(".")] = rec["rdata"]

    try:
        sock.close()
    except OSError:
        pass

    for responder_ip, rec in raw_records:
        # Prefer the A-record IP for the service owner if we saw one;
        # fall back to the responder IP of the packet.
        owner_ip = responder_ip
        if rec["type"] in (12, 33):
            target = rec["rdata"] if rec["type"] == 12 else (rec["rdata"] or {}).get("target", "")
            target = (target or "").rstrip(".")
            if target and target in name_to_ip:
                owner_ip = name_to_ip[target]
        entry = found.setdefault(owner_ip, {"ip": owner_ip, "hostnames": set(),
                                             "services": set(), "txt": []})
        if rec["type"] == 1:
            entry["hostnames"].add(rec["name"].rstrip("."))
        if rec["type"] == 12 and isinstance(rec["rdata"], str):
            # PTR maps service_type -> instance name; keep the service type
            svc = rec["name"].rstrip(".")
            entry["services"].add(svc)
        if rec["type"] == 33 and isinstance(rec["rdata"], dict):
            entry["services"].add(rec["name"].rstrip("."))
        if rec["type"] == 16 and isinstance(rec["rdata"], list):
            # keep short TXT payloads (model, serial, etc.)
            for line in rec["rdata"][:8]:
                if line:
                    entry["txt"].append(line[:160])

    out: list[dict] = []
    for ip, e in found.items():
        out.append({
            "ip": ip,
            "hostnames": sorted(e["hostnames"]),
            "services": sorted(e["services"])[:30],
            "txt": e["txt"][:20],
        })
    return out


# ---------------------------------------------------------------------------
# NBNS broadcast (UDP/137) — catches Windows hosts without ARP
# ---------------------------------------------------------------------------

def nbns_broadcast(broadcast_ip: str, timeout: float = 2.0) -> list[dict]:
    """Send an NBSTAT broadcast and collect responses.

    broadcast_ip: directed broadcast for the subnet, e.g. 192.168.1.255.
    """
    query = (
        b"\x82\x28"
        b"\x00\x00"
        b"\x00\x01"
        b"\x00\x00\x00\x00\x00\x00"
        + b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00"
        + b"\x00\x21"
        + b"\x00\x01"
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.settimeout(0.3)
    try:
        sock.sendto(query, (broadcast_ip, 137))
    except OSError:
        sock.close()
        return []

    out: list[dict] = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            data, addr = sock.recvfrom(4096)
        except socket.timeout:
            continue
        except OSError:
            break
        ip = addr[0]
        try:
            if len(data) < 57:
                continue
            n_names = data[56]
            start = 57
            names = []
            for i in range(n_names):
                off = start + i * 18
                name = data[off:off + 15].decode("ascii", errors="replace").rstrip()
                suffix = data[off + 15]
                flags = int.from_bytes(data[off + 16:off + 18], "big")
                kind = "group" if flags & 0x8000 else "unique"
                names.append({"name": name, "suffix": f"0x{suffix:02x}", "type": kind})
            mac_offset = start + n_names * 18
            mac_bytes = data[mac_offset:mac_offset + 6]
            mac = ":".join(f"{b:02x}" for b in mac_bytes) if len(mac_bytes) == 6 else None
            out.append({"ip": ip, "names": names, "mac": mac})
        except Exception:
            continue

    try:
        sock.close()
    except OSError:
        pass
    return out
