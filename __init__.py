"""Credentialed Windows host probing via WMI (DCOM) or WinRM.

Either transport answers the same questions — we just pick whichever the
host allows. Over WMI (135→DCOM→dynamic) this works against nearly every
domain-joined Windows machine. Over WinRM (5985/5986) it works only on
hosts where WinRM has been enabled.

Nothing here modifies the target. Queries pulled:

  - Win32_OperatingSystem      — OS name, version, last boot, install date
  - Win32_ComputerSystem       — domain, manufacturer, model, RAM, current user
  - Win32_BIOS                 — serial number, BIOS version
  - Win32_Processor            — CPU model, cores, sockets
  - Win32_LogicalDisk          — drives, total/free space
  - Win32_Service              — running services (filtered to interesting names)
  - AntiVirusProduct           — registered AV/EDR (SecurityCenter2)
  - Uninstall registry key     — installed software (truncated)
  - Win32_QuickFixEngineering  — installed KBs (count + latest)
  - Win32_UserAccount (local)  — local accounts (for takeover planning)

All results are returned as a flat dict on the Host — missing keys just
mean that piece was denied or timed out.
"""
from __future__ import annotations

import socket

# The queries we run. Each yields a short list of dicts.
# (query_name, WQL, namespace)
_WMI_QUERIES: list[tuple[str, str, str]] = [
    ("os",      "SELECT Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime,CSName FROM Win32_OperatingSystem", "root\\cimv2"),
    ("cs",      "SELECT Name,Domain,Manufacturer,Model,NumberOfLogicalProcessors,TotalPhysicalMemory,UserName,PartOfDomain FROM Win32_ComputerSystem", "root\\cimv2"),
    ("bios",    "SELECT SerialNumber,SMBIOSBIOSVersion,Manufacturer,ReleaseDate FROM Win32_BIOS", "root\\cimv2"),
    ("cpu",     "SELECT Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,Manufacturer FROM Win32_Processor", "root\\cimv2"),
    ("disks",   "SELECT DeviceID,Size,FreeSpace,DriveType,VolumeName,FileSystem FROM Win32_LogicalDisk WHERE DriveType=3", "root\\cimv2"),
    ("services","SELECT Name,DisplayName,State,StartMode,PathName FROM Win32_Service WHERE State='Running'", "root\\cimv2"),
    ("av",      "SELECT displayName,productState,pathToSignedReportingExe FROM AntiVirusProduct", "root\\SecurityCenter2"),
    ("hotfixes","SELECT HotFixID,InstalledOn,Description FROM Win32_QuickFixEngineering", "root\\cimv2"),
    ("users",   "SELECT Name,Disabled,Lockout,PasswordRequired,SID FROM Win32_UserAccount WHERE LocalAccount=TRUE", "root\\cimv2"),
]

# Service names that we specifically care about — filters the raw list down
# to things relevant for MSP scoping. Matched as substrings, case-insensitive.
_SERVICES_OF_INTEREST = [
    # EDR/AV
    "crowdstrike", "csagent", "csfalcon", "sentinelone", "sentinel",
    "sophos", "savservice", "eset", "ekrn", "kavfs", "kaspersky",
    "bitdefender", "epsec", "trendmicro", "ntrtscan", "tmlisten",
    "mcafee", "masvc", "macmnsvc", "mfemms", "webroot", "wrskynet",
    "malwarebytes", "mbamservice", "huntress", "huntmon",
    "carbonblack", "cbdefense", "cbcomms", "cylancesvc",
    "windowsdefender", "wdnissvc", "sense", "mde",
    # RMM
    "labtech", "screenconnect", "connectwise", "cwarmm",
    "kasey", "agentmon", "kaseyaagent",
    "ninjarmm", "nrmm", "ncentral", "solarwindsmsp",
    "atera", "puls", "syncroagent", "managementcenter",
    "manageengine", "zohocorp",
    # Backup
    "veeamvss", "veeamtransport", "veeamdeployer", "veeam",
    "datto", "stc", "storagecraft",
    "acronis", "macrium", "unitrends", "cohesity", "rubrik",
    "backupexec", "symantec", "bkupexec", "netbackup",
    "nakivo", "altaro", "msp360",
    # Patching / Monitoring
    "wsus", "wuauserv", "sccm", "ccmexec",
    "prtg", "nagios", "zabbix", "splunk", "grafana",
    "action1", "pdqdeployrunner",
]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def credentialed_probe(ip: str, username: str, password: str,
                       domain: str = "", timeout: float = 15.0,
                       use_winrm: bool = True) -> dict:
    """Probe a Windows host over WMI, then WinRM if WMI fails.

    Returns a dict with keys matching _WMI_QUERIES plus ``transport``,
    ``error`` if everything failed, and ``summary`` for quick takeaways.
    """
    result: dict = {}

    # --- Attempt 1: WMI over DCOM (works on 135/445, very common) ---
    try:
        result = _wmi_probe_impacket(ip, username, password, domain, timeout)
        if result and not result.get("error"):
            result["transport"] = "wmi-dcom"
            result["summary"] = _summarize(result)
            return result
    except ImportError:
        result = {"error": "impacket not installed"}
    except Exception as e:
        result = {"error": f"WMI: {e}"[:200]}

    # --- Attempt 2: WinRM ---
    if use_winrm:
        try:
            winrm_result = _winrm_probe(ip, username, password, domain, timeout)
            if winrm_result and not winrm_result.get("error"):
                winrm_result["transport"] = "winrm"
                winrm_result["summary"] = _summarize(winrm_result)
                return winrm_result
            else:
                result.setdefault("winrm_error", winrm_result.get("error", "unknown"))
        except ImportError:
            result.setdefault("winrm_error", "pywinrm not installed")
        except Exception as e:
            result.setdefault("winrm_error", f"WinRM: {e}"[:200])

    # Both paths failed — return diagnostic info so the caller can log it
    return result or {"error": "no credential transport available"}


# ---------------------------------------------------------------------------
# Impacket DCOM/WMI implementation
# ---------------------------------------------------------------------------

def _wmi_probe_impacket(ip: str, username: str, password: str,
                        domain: str, timeout: float) -> dict:
    """Run WQL queries via impacket DCOM. Returns {} on total failure."""
    from impacket.dcerpc.v5.dcomrt import DCOMConnection  # type: ignore
    from impacket.dcerpc.v5.dcom.wmi import (  # type: ignore
        CLSID_WbemLevel1Login, IID_IWbemLevel1Login, IWbemLevel1Login,
    )

    dcom = DCOMConnection(
        ip, username, password, domain,
        lmhash="", nthash="", oxidResolver=True, doKerberos=False,
    )
    # Set socket-level timeout on impacket — it defaults to very long.
    try:
        socket.setdefaulttimeout(timeout)
    except Exception:
        pass

    out: dict = {}
    try:
        for name, wql, namespace in _WMI_QUERIES:
            try:
                iInterface = dcom.CoCreateInstanceEx(
                    CLSID_WbemLevel1Login, IID_IWbemLevel1Login
                )
                iWbemLevel1Login = IWbemLevel1Login(iInterface)
                iWbemServices = iWbemLevel1Login.NTLMLogin(namespace, "", None)
                iWbemLevel1Login.RemRelease()

                enumerator = iWbemServices.ExecQuery(wql)
                rows: list[dict] = []
                while True:
                    try:
                        pEnum = enumerator.Next(0xffffffff, 1)[0]
                        rec = pEnum.getProperties()
                        rows.append({k: _normalize(v.get("value")) for k, v in rec.items()})
                    except Exception:
                        break
                out[name] = rows
                iWbemServices.RemRelease()
            except Exception as e:
                out[name] = []
                out.setdefault("_errors", []).append(f"{name}: {str(e)[:120]}")

        # Registry-based installed-software list (faster than Win32_Product,
        # which recomputes MSI installer state and is painfully slow).
        try:
            out["software"] = _uninstall_via_smb_registry(
                ip, username, password, domain, timeout
            )
        except Exception as e:
            out.setdefault("_errors", []).append(f"software: {str(e)[:120]}")
    finally:
        try:
            dcom.disconnect()
        except Exception:
            pass
        try:
            socket.setdefaulttimeout(None)
        except Exception:
            pass

    # Filter services down to ones we actually care about
    out["services_interesting"] = _filter_services(out.get("services") or [])
    return out


def _uninstall_via_smb_registry(ip: str, username: str, password: str,
                                domain: str, timeout: float) -> list[dict]:
    """Enumerate installed programs via the remote registry (RRP over SMB).

    Reads HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall and
    the Wow6432Node equivalent. Much faster and gentler than Win32_Product.
    """
    from impacket.smbconnection import SMBConnection  # type: ignore
    from impacket.dcerpc.v5 import transport, rrp  # type: ignore

    smb = SMBConnection(ip, ip, sess_port=445, timeout=int(timeout))
    smb.login(username, password, domain)

    rpc = transport.SMBTransport(ip, 445, r"\winreg", smb_connection=smb)
    dce = rpc.get_dce_rpc()
    dce.connect()
    dce.bind(rrp.MSRPC_UUID_RRP)

    results: list[dict] = []
    for subkey in (
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ):
        try:
            resp = rrp.hOpenLocalMachine(dce)
            hkey = resp["phKey"]
            resp = rrp.hBaseRegOpenKey(dce, hkey, subkey,
                                       samDesired=rrp.KEY_READ | rrp.KEY_ENUMERATE_SUB_KEYS)
            uninstall_key = resp["phkResult"]
            i = 0
            while True:
                try:
                    sub = rrp.hBaseRegEnumKey(dce, uninstall_key, i)
                    i += 1
                    child_name = sub["lpNameOut"][:-1]
                except Exception:
                    break
                try:
                    sub_resp = rrp.hBaseRegOpenKey(dce, uninstall_key, child_name,
                                                   samDesired=rrp.KEY_READ)
                    sub_hkey = sub_resp["phkResult"]
                    entry: dict = {"key": child_name}
                    for val_name in ("DisplayName", "DisplayVersion", "Publisher", "InstallDate"):
                        try:
                            _, v = rrp.hBaseRegQueryValue(dce, sub_hkey, val_name)
                            if v:
                                entry[val_name] = str(v).rstrip("\x00")
                        except Exception:
                            pass
                    if entry.get("DisplayName"):
                        results.append(entry)
                    rrp.hBaseRegCloseKey(dce, sub_hkey)
                except Exception:
                    continue
            rrp.hBaseRegCloseKey(dce, uninstall_key)
            rrp.hBaseRegCloseKey(dce, hkey)
        except Exception:
            continue

    try:
        dce.disconnect()
    except Exception:
        pass
    try:
        smb.logoff()
    except Exception:
        pass

    # Deduplicate (32/64-bit registries often contain the same entries)
    seen = set()
    deduped = []
    for e in results:
        key = (e.get("DisplayName", ""), e.get("DisplayVersion", ""))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(e)
    deduped.sort(key=lambda x: x.get("DisplayName", "").lower())
    return deduped


# ---------------------------------------------------------------------------
# pywinrm implementation (fallback)
# ---------------------------------------------------------------------------

def _winrm_probe(ip: str, username: str, password: str,
                 domain: str, timeout: float) -> dict:
    import winrm  # type: ignore

    user = f"{domain}\\{username}" if domain else username

    # Try HTTP first (5985), then HTTPS (5986)
    session = None
    for scheme, port in (("http", 5985), ("https", 5986)):
        try:
            url = f"{scheme}://{ip}:{port}/wsman"
            session = winrm.Session(
                url, auth=(user, password),
                transport="ntlm",
                server_cert_validation="ignore",
                operation_timeout_sec=int(timeout),
                read_timeout_sec=int(timeout + 5),
            )
            # Probe with a trivial command
            r = session.run_cmd("hostname")
            if r.status_code == 0:
                break
            session = None
        except Exception:
            session = None
    if session is None:
        return {"error": "WinRM unreachable or auth failed"}

    out: dict = {}

    # Map WMI queries to PowerShell (Get-CimInstance is standard post-2012R2)
    ps_map = {
        "os":       "Get-CimInstance Win32_OperatingSystem | Select Caption,Version,BuildNumber,OSArchitecture,InstallDate,LastBootUpTime,CSName | ConvertTo-Json -Compress",
        "cs":       "Get-CimInstance Win32_ComputerSystem | Select Name,Domain,Manufacturer,Model,NumberOfLogicalProcessors,TotalPhysicalMemory,UserName,PartOfDomain | ConvertTo-Json -Compress",
        "bios":     "Get-CimInstance Win32_BIOS | Select SerialNumber,SMBIOSBIOSVersion,Manufacturer,ReleaseDate | ConvertTo-Json -Compress",
        "cpu":      "Get-CimInstance Win32_Processor | Select Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed,Manufacturer | ConvertTo-Json -Compress",
        "disks":    "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select DeviceID,Size,FreeSpace,VolumeName,FileSystem | ConvertTo-Json -Compress",
        "services": "Get-CimInstance Win32_Service -Filter \"State='Running'\" | Select Name,DisplayName,State,StartMode,PathName | ConvertTo-Json -Compress",
        "av":       "Get-CimInstance -Namespace root\\SecurityCenter2 -ClassName AntiVirusProduct | Select displayName,productState,pathToSignedReportingExe | ConvertTo-Json -Compress",
        "hotfixes": "Get-CimInstance Win32_QuickFixEngineering | Select HotFixID,InstalledOn,Description | ConvertTo-Json -Compress",
        "users":    "Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' | Select Name,Disabled,Lockout,PasswordRequired,SID | ConvertTo-Json -Compress",
        "software": (
            "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, "
            "HKLM:\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* "
            "-ErrorAction SilentlyContinue | Where-Object DisplayName | "
            "Select DisplayName,DisplayVersion,Publisher,InstallDate | "
            "Sort-Object DisplayName -Unique | ConvertTo-Json -Compress"
        ),
    }

    import json as _json
    for name, ps in ps_map.items():
        try:
            r = session.run_ps(ps)
            if r.status_code != 0:
                out[name] = []
                continue
            text = r.std_out.decode("utf-8", errors="replace").strip()
            if not text:
                out[name] = []
                continue
            data = _json.loads(text)
            if not isinstance(data, list):
                data = [data]
            out[name] = data
        except Exception as e:
            out.setdefault("_errors", []).append(f"{name}: {str(e)[:120]}")
            out[name] = []

    out["services_interesting"] = _filter_services(out.get("services") or [])
    return out


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _normalize(v):
    """Coerce impacket-returned values to JSON-safe primitives."""
    if v is None:
        return None
    if isinstance(v, (str, int, float, bool)):
        return v
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8", errors="replace")
        except Exception:
            return v.hex()
    if isinstance(v, list):
        return [_normalize(x) for x in v]
    return str(v)


def _filter_services(services: list[dict]) -> list[dict]:
    kept = []
    for svc in services or []:
        name = str(svc.get("Name") or "").lower()
        display = str(svc.get("DisplayName") or "").lower()
        hay = name + " " + display
        if any(needle in hay for needle in _SERVICES_OF_INTEREST):
            kept.append(svc)
    return kept


def _summarize(probe: dict) -> dict:
    """Boil the raw WMI output down to a short MSP-facing summary."""
    out: dict = {}

    os_info = (probe.get("os") or [{}])[0]
    cs_info = (probe.get("cs") or [{}])[0]
    bios    = (probe.get("bios") or [{}])[0]

    out["hostname"] = cs_info.get("Name") or os_info.get("CSName")
    out["domain"] = cs_info.get("Domain") if cs_info.get("PartOfDomain") else None
    out["os"] = os_info.get("Caption")
    out["os_version"] = os_info.get("Version")
    out["last_boot"] = os_info.get("LastBootUpTime")
    out["manufacturer"] = cs_info.get("Manufacturer")
    out["model"] = cs_info.get("Model")
    out["serial"] = bios.get("SerialNumber")
    mem = cs_info.get("TotalPhysicalMemory")
    if mem:
        try:
            out["memory_gb"] = round(int(mem) / (1024 ** 3), 1)
        except Exception:
            pass
    out["logical_cpus"] = cs_info.get("NumberOfLogicalProcessors")
    out["last_logged_user"] = cs_info.get("UserName")

    # AV summary
    av_list = probe.get("av") or []
    out["av_products"] = [a.get("displayName", "") for a in av_list if a.get("displayName")]

    # Hotfix count + latest
    hotfixes = probe.get("hotfixes") or []
    out["hotfix_count"] = len(hotfixes)
    if hotfixes:
        latest = sorted(hotfixes, key=lambda h: str(h.get("InstalledOn") or ""), reverse=True)
        out["latest_hotfix"] = f"{latest[0].get('HotFixID', '')} ({latest[0].get('InstalledOn', '')})"

    # Interesting services → easy-read labels
    out["agents_detected"] = [
        svc.get("DisplayName") or svc.get("Name")
        for svc in probe.get("services_interesting") or []
    ]

    # Local accounts summary
    users = probe.get("users") or []
    out["local_admin_count"] = sum(1 for u in users if u.get("Disabled") is not True)

    # Installed software count
    out["software_count"] = len(probe.get("software") or [])

    # Disks
    disks = probe.get("disks") or []
    disk_summary = []
    for d in disks:
        try:
            total = int(d.get("Size") or 0) / (1024 ** 3)
            free = int(d.get("FreeSpace") or 0) / (1024 ** 3)
            disk_summary.append(f"{d.get('DeviceID', '')} {total:.0f}GB ({free:.0f}GB free)")
        except Exception:
            pass
    out["disks"] = disk_summary

    return out
