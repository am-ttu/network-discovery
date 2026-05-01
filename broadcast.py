"""Deep enumeration: SMB, LDAP/AD, SNMP, DNS, NetBIOS.

Each function is defensive: missing libs or denied access just return {}."""
from __future__ import annotations

import socket

# ---------------------------------------------------------------------------
# SMB
# ---------------------------------------------------------------------------

def smb_enumerate(ip: str, timeout: float = 4.0) -> dict:
    """Grab SMB dialect, OS and DNS hints via SMB2 negotiate.

    Tries impacket first (richer data, null-session share listing). Falls
    back to a minimal SMB1/SMB2 negotiate over raw sockets.
    """
    info = _smb_negotiate(ip, timeout)

    # Shares via impacket null session (best-effort)
    try:
        from impacket.smbconnection import SMBConnection  # type: ignore
        try:
            conn = SMBConnection(ip, ip, sess_port=445, timeout=int(timeout))
            try:
                conn.login("", "")  # anonymous / null session
                info["anonymous_login"] = True
            except Exception:
                info["anonymous_login"] = False

            try:
                shares = []
                for s in conn.listShares():
                    name = s["shi1_netname"][:-1] if isinstance(s["shi1_netname"], str) else s["shi1_netname"]
                    try:
                        name = name.decode() if isinstance(name, bytes) else name
                    except Exception:
                        pass
                    remark = s.get("shi1_remark", "") or ""
                    try:
                        remark = remark.decode() if isinstance(remark, bytes) else remark
                        remark = remark.rstrip("\x00")
                    except Exception:
                        pass
                    shares.append({"name": str(name).rstrip("\x00"), "comment": str(remark)})
                info["shares"] = shares
            except Exception:
                pass

            try:
                info["server_name"] = conn.getServerName()
                info["server_domain"] = conn.getServerDomain()
                info["server_os"] = conn.getServerOS()
                info["dialect"] = str(conn.getDialect())
            except Exception:
                pass

            try:
                conn.close()
            except Exception:
                pass
        except Exception:
            pass
    except ImportError:
        pass

    return info


def _smb_negotiate(ip: str, timeout: float) -> dict:
    """Minimal SMB2 negotiate to extract server GUID, dialect, security mode."""
    info: dict = {}
    try:
        s = socket.create_connection((ip, 445), timeout=timeout)
    except Exception:
        return info

    try:
        # SMB2 NEGOTIATE with dialects 0x0202, 0x0210, 0x0300, 0x0302, 0x0311
        header = (
            b"\xfeSMB"                 # Protocol ID
            + (64).to_bytes(2, "little")   # StructureSize
            + b"\x00\x00"               # CreditCharge
            + b"\x00\x00\x00\x00"       # Status
            + (0).to_bytes(2, "little")    # Command = NEGOTIATE (0)
            + (1).to_bytes(2, "little")    # Credits
            + b"\x00\x00\x00\x00"       # Flags
            + b"\x00\x00\x00\x00"       # NextCommand
            + b"\x00" * 8               # MessageId
            + b"\x00" * 4               # Reserved
            + b"\x00" * 4               # TreeId
            + b"\x00" * 8               # SessionId
            + b"\x00" * 16              # Signature
        )
        dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
        body = (
            (36).to_bytes(2, "little")       # StructureSize
            + len(dialects).to_bytes(2, "little")
            + b"\x01\x00"                    # SecurityMode = signing enabled
            + b"\x00\x00"                    # Reserved
            + b"\x00" * 4                    # Capabilities
            + b"\x00" * 16                   # ClientGUID
            + b"\x00" * 8                    # ClientStartTime
            + b"".join(d.to_bytes(2, "little") for d in dialects)
        )
        smb_pkt = header + body
        netbios = b"\x00" + len(smb_pkt).to_bytes(3, "big") + smb_pkt
        s.sendall(netbios)

        resp = s.recv(4096)
        if len(resp) < 70:
            return info

        # NetBIOS header is 4 bytes; SMB2 header starts at offset 4
        smb = resp[4:]
        if smb[0:4] != b"\xfeSMB":
            return info
        # SMB2 NEGOTIATE response body starts after 64-byte header
        body = smb[64:]
        if len(body) < 64:
            return info
        dialect = int.from_bytes(body[4:6], "little")
        security_mode = int.from_bytes(body[2:4], "little")
        server_guid = body[8:24].hex()

        info["dialect"] = f"0x{dialect:04x}"
        info["signing_required"] = bool(security_mode & 0x2)
        info["signing_enabled"] = bool(security_mode & 0x1)
        info["server_guid"] = server_guid

        # SMB1 fallback path is noisy; we skip it. Windows 10+ accepts SMB2.
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    return info


# ---------------------------------------------------------------------------
# LDAP / Active Directory
# ---------------------------------------------------------------------------

def ldap_rootdse(ip: str, timeout: float = 4.0, use_ssl: bool = False) -> dict:
    """Anonymous bind, query the rootDSE. Returns naming contexts, domain
    info, forest/domain functional level, etc. Empty dict if denied."""
    try:
        from ldap3 import Server, Connection, ALL, ANONYMOUS  # type: ignore
    except ImportError:
        return {}

    try:
        server = Server(ip, use_ssl=use_ssl, get_info=ALL, connect_timeout=int(timeout))
        conn = Connection(server, authentication=ANONYMOUS, auto_bind=True,
                          receive_timeout=int(timeout))
    except Exception:
        return {}

    info = {}
    try:
        dsa = server.info
        if dsa:
            info["naming_contexts"] = list(dsa.naming_contexts or [])
            info["supported_ldap_versions"] = list(dsa.supported_ldap_versions or [])
            info["vendor_name"] = dsa.vendor_name or ""
            info["vendor_version"] = dsa.vendor_version or ""
            # Extract extra rootDSE attributes
            other = getattr(dsa, "other", {}) or {}
            for k in (
                "defaultNamingContext", "rootDomainNamingContext", "schemaNamingContext",
                "configurationNamingContext", "domainFunctionality", "forestFunctionality",
                "domainControllerFunctionality", "dnsHostName", "ldapServiceName",
                "serverName", "currentTime", "isGlobalCatalogReady",
                "supportedSASLMechanisms", "supportedControl",
            ):
                if k in other:
                    val = other[k]
                    if isinstance(val, list) and len(val) == 1:
                        val = val[0]
                    info[k] = val

        fl_map = {
            "0": "Windows 2000", "1": "Windows Server 2003 Interim",
            "2": "Windows Server 2003", "3": "Windows Server 2008",
            "4": "Windows Server 2008 R2", "5": "Windows Server 2012",
            "6": "Windows Server 2012 R2", "7": "Windows Server 2016",
            "10": "Windows Server 2025",
        }
        for k in ("domainFunctionality", "forestFunctionality", "domainControllerFunctionality"):
            raw = info.get(k)
            if raw is not None:
                info[f"{k}_label"] = fl_map.get(str(raw), f"Level {raw}")
    except Exception:
        pass
    finally:
        try:
            conn.unbind()
        except Exception:
            pass
    return info


def discover_domain_controllers(domain: str, timeout: float = 3.0) -> list[dict]:
    """Use DNS SRV records to find DCs for a domain.

    Looks up _ldap._tcp.dc._msdcs.<domain> and related records."""
    try:
        import dns.resolver  # type: ignore
    except ImportError:
        return []

    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    dcs: list[dict] = []
    seen: set[str] = set()

    queries = [
        f"_ldap._tcp.dc._msdcs.{domain}",
        f"_kerberos._tcp.dc._msdcs.{domain}",
        f"_ldap._tcp.{domain}",
        f"_gc._tcp.{domain}",
    ]
    for q in queries:
        try:
            ans = resolver.resolve(q, "SRV")
        except Exception:
            continue
        for r in ans:
            host = str(r.target).rstrip(".")
            if host in seen:
                continue
            seen.add(host)
            ip = ""
            try:
                ip = socket.gethostbyname(host)
            except Exception:
                pass
            dcs.append({"host": host, "ip": ip, "port": int(r.port), "query": q})
    return dcs


# ---------------------------------------------------------------------------
# SNMP (public community)
# ---------------------------------------------------------------------------

def snmp_probe(ip: str, community: str = "public", timeout: float = 2.0) -> dict:
    """Query a few standard OIDs via SNMPv2c. Returns {} if no agent or
    wrong community."""
    try:
        from pysnmp.hlapi import (  # type: ignore
            getCmd, SnmpEngine, CommunityData, UdpTransportTarget,
            ContextData, ObjectType, ObjectIdentity,
        )
    except ImportError:
        return {}

    oids = {
        "sysDescr":    "1.3.6.1.2.1.1.1.0",
        "sysObjectID": "1.3.6.1.2.1.1.2.0",
        "sysUpTime":   "1.3.6.1.2.1.1.3.0",
        "sysContact":  "1.3.6.1.2.1.1.4.0",
        "sysName":     "1.3.6.1.2.1.1.5.0",
        "sysLocation": "1.3.6.1.2.1.1.6.0",
    }

    out: dict = {}
    engine = SnmpEngine()
    target = UdpTransportTarget((ip, 161), timeout=timeout, retries=0)
    for name, oid in oids.items():
        try:
            iterator = getCmd(
                engine,
                CommunityData(community, mpModel=1),  # SNMPv2c
                target,
                ContextData(),
                ObjectType(ObjectIdentity(oid)),
            )
            err_indication, err_status, _, varBinds = next(iterator)
            if err_indication or err_status:
                continue
            for vb in varBinds:
                val = vb[1].prettyPrint()
                out[name] = val
        except StopIteration:
            break
        except Exception:
            continue
    if out:
        out["community"] = community
    return out


# ---------------------------------------------------------------------------
# NetBIOS Name Service (UDP/137)
# ---------------------------------------------------------------------------

def netbios_query(ip: str, timeout: float = 2.0) -> dict:
    """NBTSTAT-equivalent: send NBSTAT name query, parse names & MAC."""
    query = (
        b"\x82\x28"            # Trans ID
        b"\x00\x00"            # Flags
        b"\x00\x01"            # Questions = 1
        b"\x00\x00\x00\x00\x00\x00"
        + b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00"  # encoded '*'
        + b"\x00\x21"          # Type = NBSTAT
        + b"\x00\x01"          # Class = IN
    )
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(query, (ip, 137))
        data, _ = s.recvfrom(4096)
        s.close()
    except Exception:
        return {}

    # RR name (34) + type(2) + class(2) + TTL(4) + RDLENGTH(2) = 44 bytes of header+question
    # Response answer starts at offset 56 typically; we parse loosely.
    info: dict = {"names": [], "mac": None}
    try:
        # Locate the number of names: one byte right after the fixed header.
        # Simpler: scan the payload for the answer section.
        if len(data) < 57:
            return {}
        # Answer starts after the question section which mirrors the query (34+4=38 bytes)
        # and has its own 12-byte RR header (name ptr is 2 bytes if compressed).
        # We take the conservative approach: look for the last 6 bytes as MAC
        # and parse names from a known offset.
        n_names_offset = 56
        n_names = data[n_names_offset]
        start = n_names_offset + 1
        for i in range(n_names):
            off = start + i * 18
            name = data[off:off + 15].decode("ascii", errors="replace").rstrip()
            suffix = data[off + 15]
            flags = int.from_bytes(data[off + 16:off + 18], "big")
            kind = "group" if flags & 0x8000 else "unique"
            info["names"].append({
                "name": name, "suffix": f"0x{suffix:02x}", "type": kind,
            })
        mac_offset = start + n_names * 18
        mac = data[mac_offset:mac_offset + 6]
        if len(mac) == 6:
            info["mac"] = ":".join(f"{b:02x}" for b in mac)
    except Exception:
        pass
    return info


# ---------------------------------------------------------------------------
# DNS zone transfer attempt (typically denied, but worth a try)
# ---------------------------------------------------------------------------

def try_axfr(dns_server: str, domain: str, timeout: float = 3.0) -> dict:
    try:
        import dns.query  # type: ignore
        import dns.zone   # type: ignore
    except ImportError:
        return {}
    try:
        z = dns.zone.from_xfr(dns.query.xfr(dns_server, domain, timeout=timeout))
        records = []
        for name, node in z.nodes.items():
            for rdataset in node.rdatasets:
                records.append(f"{name} {rdataset}")
        return {"axfr_success": True, "records": records[:500]}
    except Exception as e:
        return {"axfr_success": False, "error": str(e)[:120]}
