# Building netdiscover as a self-contained binary

You can ship netdiscover as a single executable that runs without Python
on the target machine. **PyInstaller produces OS-specific binaries** —
a Linux binary won't run on Windows, so build on the same OS family
you plan to run on.

---

## Windows (most common MSP scenario)

You build `netdiscover.exe` on a Windows machine with Python installed,
then copy the `.exe` to any Windows machine where you need to run it.

### On the BUILD machine (once)

1. Install **Python 3.10+** from <https://python.org/downloads>
   *Check "Add Python to PATH" during install.*
2. (Recommended) Install **Visual C++ Build Tools** — only matters if
   impacket needs to compile C extensions:
   <https://visualstudio.microsoft.com/visual-cpp-build-tools/>

### Build

Open PowerShell in the project folder and run:

```powershell
.\build-windows.ps1
```

Full options:

```powershell
.\build-windows.ps1                 # normal build
.\build-windows.ps1 -Clean          # wipe venv/build/dist first
.\build-windows.ps1 -SkipImpacket   # smaller exe, no null-session SMB or WMI
```

Build time: 2–5 minutes on modern hardware.
Output: `dist\netdiscover.exe` (~40–60 MB).

### On the RUN machine (each client)

1. Install **Npcap** from <https://nmap.org/npcap/>
   *Check "Install Npcap in WinPcap API-compatible Mode".*
   Scapy needs this for ARP scans. Without Npcap the tool still works
   but loses ARP (falls back to ICMP + TCP sweep + mDNS/SSDP).
2. Copy `netdiscover.exe` to the client machine (or your USB stick).
3. Run from an **Administrator** PowerShell or cmd:
   ```powershell
   .\netdiscover.exe
   .\netdiscover.exe 192.168.1.0/24 --domain client.lan
   .\netdiscover.exe 10.0.0.0/24 --creds svc_it:@ --exports
   ```

### Bundling Npcap with your USB kit

Npcap's licence doesn't allow redistribution inside your .exe, but it's
fine to keep the Npcap installer alongside `netdiscover.exe` on a USB
stick. Typical kit:
```
USB\
├── netdiscover.exe
├── npcap-installer.exe           (latest from nmap.org/npcap)
└── README.txt                    (run Npcap first, then netdiscover)
```

---

## Linux

You build `dist/netdiscover` on a Linux machine. The binary runs on
most modern distros (glibc 2.31+) without Python.

### Prerequisites
- Python 3.10+
- `libpcap-dev` (Debian/Ubuntu) or `libpcap-devel` (RHEL/Rocky/Fedora)

### Build
```bash
./build-unix.sh
./build-unix.sh --clean      # wipe venv first
```

Output: `dist/netdiscover` (~40 MB).

### Run
```bash
sudo ./dist/netdiscover
sudo ./dist/netdiscover 192.168.1.0/24 --domain client.lan
```

### Portability caveat
Binaries built on an older distro tend to run on newer ones but not
vice versa (glibc forward compatibility only). If you need to run on
wildly varying distros, build in an old container (e.g. Ubuntu 20.04)
to maximise compatibility.

---

## macOS

Build script and process are identical to Linux (`./build-unix.sh`),
but the binary only runs on the architecture it was built on:
- Build on Intel Mac → Intel-only binary
- Build on Apple Silicon → ARM64-only binary
- For a universal binary, use PyInstaller's `--target-architecture`
  flag on both platforms and merge with `lipo`.

Note: macOS Gatekeeper will block unsigned binaries by default. Either:
- Sign with your Apple Developer ID: `codesign --sign <ID> dist/netdiscover`
- Or teach Gatekeeper to allow it:
  `xattr -d com.apple.quarantine dist/netdiscover`

---

## Cross-compiling (don't)

PyInstaller does not support cross-compilation. If you need binaries
for multiple OSes:
- Build each on its native OS
- Or use GitHub Actions with matrix runners (Ubuntu + Windows + macOS)
  and collect the artifacts

---

## Troubleshooting

### "Failed to execute script 'run'" / exits immediately on Windows
Run it from a cmd or PowerShell window so you can see the error, rather
than double-clicking the icon.

### "No module named X" at runtime
PyInstaller's static analysis missed a dynamic import. Add X to the
`hiddenimports` list in `netdiscover.spec` and rebuild.

### Windows Defender / SmartScreen flags the binary
Unsigned PyInstaller exes sometimes trigger heuristic AV. Options:
- Sign the binary (Authenticode certificate)
- Submit the binary to Microsoft for analysis:
  <https://www.microsoft.com/wdsi/filesubmission>
- Have the client allowlist it

### "ModuleNotFoundError: No module named 'impacket'"
You built with `-SkipImpacket`. Rebuild without the switch, or accept
that `--creds` (WMI path) and anonymous SMB share enumeration won't work.

### Scapy complains about missing Npcap at runtime
Either install Npcap, or pass `--no-arp` at runtime — ICMP + TCP sweep
+ mDNS + SSDP still give broad coverage without ARP.

### impacket won't install on Windows (compile errors)
Install VC++ Build Tools, or build with `-SkipImpacket`.

### Binary is huge (~40 MB)
Unavoidable with this feature set. Scapy, impacket, and cryptography
pull in a lot of code + libs. You can trim by using `-SkipImpacket` if
you don't need null-session SMB or WMI.
