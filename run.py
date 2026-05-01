# -*- mode: python ; coding: utf-8 -*-
"""
PyInstaller spec file for netdiscover.

Build:
    pip install pyinstaller
    pyinstaller netdiscover.spec

Output:
    dist/netdiscover          (Linux/macOS)
    dist/netdiscover.exe      (Windows)

On Windows:
    - Install Npcap (https://nmap.org/npcap/) with "WinPcap API-compatible Mode"
      BEFORE running the exe. Scapy's DLLs live in the system; bundling them
      into the exe would violate Npcap's licence.
    - If you want to skip Scapy entirely to produce a smaller binary, pass
      --no-arp at runtime; or edit the `hiddenimports` list below to remove
      scapy entries.
"""

from PyInstaller.utils.hooks import (
    collect_submodules,
    collect_data_files,
    collect_dynamic_libs,
)

block_cipher = None


# ---------------------------------------------------------------------------
# Hidden imports
# ---------------------------------------------------------------------------
# PyInstaller's static analyzer misses dynamically-imported modules. Pre-declare
# every library that uses plugin-style loading.

hiddenimports = []

# Scapy loads dissectors on demand — collect everything under scapy.*
try:
    hiddenimports += collect_submodules("scapy")
except Exception:
    pass

# pysnmp loads MIBs dynamically
try:
    hiddenimports += collect_submodules("pysnmp")
    hiddenimports += collect_submodules("pyasn1")
    hiddenimports += collect_submodules("pysmi")
except Exception:
    pass

# impacket has a large plugin surface — all of dcerpc, smb, ldap, krb5
try:
    hiddenimports += collect_submodules("impacket")
except Exception:
    pass

# ldap3 (auth backends are conditionally imported)
try:
    hiddenimports += collect_submodules("ldap3")
except Exception:
    pass

# dnspython
try:
    hiddenimports += collect_submodules("dns")
except Exception:
    pass

# mac_vendor_lookup (uses pkgutil to find its DB)
try:
    hiddenimports += collect_submodules("mac_vendor_lookup")
except Exception:
    pass

# cryptography / cffi loads shared libs at runtime
try:
    hiddenimports += collect_submodules("cryptography")
except Exception:
    pass

# openpyxl + its deps
try:
    hiddenimports += collect_submodules("openpyxl")
except Exception:
    pass

# pywinrm (optional; will be harmless if not installed)
try:
    hiddenimports += collect_submodules("winrm")
    hiddenimports += collect_submodules("requests_ntlm")
    hiddenimports += collect_submodules("ntlm_auth")
    hiddenimports += collect_submodules("xmltodict")
except Exception:
    pass

# Our own package — belt and suspenders
hiddenimports += collect_submodules("netdiscover")

# A handful of concrete imports that tend to go missing
hiddenimports += [
    "scapy.arch",
    "scapy.layers.all",
    "scapy.contrib",
    "scapy.modules",
    "pysnmp.hlapi",
    "pysnmp.smi.mibs",
    "pysnmp.smi.mibs.instances",
    "pyasn1.codec.ber",
    "pyasn1.codec.der",
    "cryptography.hazmat.bindings._rust",
    "cryptography.hazmat.backends.openssl",
    "encodings.idna",
    "email.mime.multipart",
    "email.mime.text",
]


# ---------------------------------------------------------------------------
# Data files
# ---------------------------------------------------------------------------
# Modules that ship data files (MIB files, OUI lists, CA certs, etc.) need
# collect_data_files so the data gets copied into the bundle.

datas = []
for pkg in (
    "scapy", "pysnmp", "pyasn1", "impacket", "mac_vendor_lookup",
    "certifi", "cryptography", "openpyxl", "pysmi",
):
    try:
        datas += collect_data_files(pkg)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Dynamic libraries
# ---------------------------------------------------------------------------
# cryptography ships OpenSSL .so/.dll files; cffi ships its own extensions.

binaries = []
for pkg in ("cryptography", "cffi"):
    try:
        binaries += collect_dynamic_libs(pkg)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Build configuration
# ---------------------------------------------------------------------------

a = Analysis(
    ["run.py"],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        # Slim the binary by dropping unused heavyweight modules
        "tkinter", "IPython", "jedi", "matplotlib", "numpy",
        "pandas", "PIL", "pytest", "black", "pylint",
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="netdiscover",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,           # UPX + AV = trouble. Leave off.
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,         # netdiscover is a CLI tool
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    # Uncomment and point to an .ico file to brand the Windows binary:
    # icon="netdiscover.ico",
)
