"""MAC OUI → vendor lookup.

Uses the `mac-vendor-lookup` package when available (it caches a local
copy of the IEEE OUI list). Falls back to a tiny built-in map so the tool
still gives useful answers with no internet access on first run.
"""
from __future__ import annotations

from typing import Optional

# Minimal offline fallback — covers the vendors you'll see most often in
# small/mid enterprise environments.
_FALLBACK_OUI: dict[str, str] = {
    "000c29": "VMware",  "005056": "VMware", "001c14": "VMware", "000569": "VMware",
    "00155d": "Microsoft (Hyper-V)",  "0003ff": "Microsoft",
    "080027": "VirtualBox",
    "525400": "QEMU/KVM",
    "001a11": "Google",  "f4f5d8": "Google", "f4f5e8": "Google",
    "fcfbfb": "Cisco",  "00000c": "Cisco", "001562": "Cisco", "001b53": "Cisco",
    "001cf0": "HP",     "0018fe": "HP",    "0025b3": "HP",    "6cc217": "HP",
    "001b78": "Hewlett Packard",
    "accc8e": "Axis Communications",
    "00408c": "Axis Communications",
    "001fe2": "Hikvision",
    "4c11bf": "Hikvision",
    "bcad28": "Hikvision",
    "ecc38a": "Dahua",
    "3ccd5a": "Dahua",
    "000393": "Apple",  "001124": "Apple", "f0f61c": "Apple",  "a4c361": "Apple",
    "d83134": "Apple",  "e0acf1": "Apple", "acde48": "Apple",
    "b827eb": "Raspberry Pi",   "dca632": "Raspberry Pi",
    "e45f01": "Raspberry Pi",   "28cdc1": "Raspberry Pi",
    "74da38": "Edimax",
    "b4fbe4": "Ubiquiti",  "245a4c": "Ubiquiti", "802aa8": "Ubiquiti",
    "24a43c": "Ubiquiti",  "78457b": "Ubiquiti", "18e829": "Ubiquiti",
    "4c5e0c": "MikroTik",  "4cfe7d": "MikroTik", "e48d8c": "MikroTik",
    "000b6b": "Aruba",    "00247a": "Aruba", "d8c7c8": "Aruba",
    "00224b": "Aruba/HPE",
    "0006c1": "Cisco-Linksys",
    "0018e7": "Cisco-Linksys",
    "a4b197": "Synology",  "001132": "Synology",  "00113c": "Synology",
    "244bfe": "QNAP",
    "7c2f80": "Dell",     "f8bc12": "Dell",  "f01faf": "Dell", "b083fe": "Dell",
    "002219": "Dell", "842b2b": "Dell",
    "d4be7d": "Dell",
    "002155": "Lexmark",
    "0021f7": "Brother",
    "0024a5": "Buffalo",
    "801f02": "Epson",
    "0000aa": "Xerox",  "9c934e": "Xerox",
    "0022fb": "Canon",  "002673": "Canon",
    "001e8f": "Canon",
    "002452": "Kyocera",
    "d491af": "Ricoh",  "00267a": "Ricoh",
    "002436": "Sharp",
    "748f3c": "TP-Link",  "60e327": "TP-Link", "84168b": "TP-Link",
    "c025a2": "Netgear",  "304f75": "Netgear",
    "001e58": "Fortinet", "001560": "Fortinet", "080009": "Fortinet",
    "00121e": "Juniper",  "28c0da": "Juniper",
    "000e8f": "Sercomm (ISP gear)",
    "ccd0d0": "Sonos",    "9405bb": "Sonos",
    "18b430": "Nest (Google)",
    "ec71db": "Roku",
    "d0bf9c": "Amazon (Ring)",
    "44650d": "Amazon",  "48a6b8": "Amazon",
    "fc49b5": "Amazon-Echo",
    "70b3d5": "IEEE Registered (varied)",
}


class VendorLookup:
    def __init__(self) -> None:
        self._ext = None
        try:
            from mac_vendor_lookup import MacLookup  # type: ignore
            self._ext = MacLookup()
            # Load whatever local cache exists; don't block if internet is absent.
            try:
                self._ext.load_vendors()
            except Exception:
                pass
        except Exception:
            self._ext = None

    def lookup(self, mac: Optional[str]) -> Optional[str]:
        if not mac:
            return None
        m = mac.lower().replace("-", ":").replace(".", "")
        m = m.replace(":", "")
        if len(m) < 6:
            return None
        key = m[:6]

        if self._ext is not None:
            try:
                return self._ext.lookup(mac)
            except Exception:
                pass
        return _FALLBACK_OUI.get(key)
