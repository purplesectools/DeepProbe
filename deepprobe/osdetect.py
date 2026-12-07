"""Work out which OS a memory image belongs to."""

from __future__ import annotations

import re
from typing import Dict, Tuple

from .util import s
from .vol import VolRunner

PROFILE_KEYS = ("windows", "linux", "macos")


def _windows_info(rows) -> Dict[str, str]:
    return {s(r.get("Variable")): s(r.get("Value")) for r in rows or []}


def detect_os(runner: VolRunner, forced: str = "") -> Tuple[str, Dict[str, str]]:
    """
    Returns (profile_key, details).  profile_key is 'windows', 'linux', 'macos'
    or '' if unknown.

    windows.info is fast and decisive on Windows images.  Otherwise
    banners.Banners scans for the Linux/Darwin kernel banner.
    """
    if forced:
        forced = {"mac": "macos", "osx": "macos"}.get(forced.lower(), forced.lower())
        detected, details = detect_os(runner, "")
        details = dict(details)
        details["detected_profile"] = detected or "unknown"
        details["method"] = "forced by --os"
        if detected and detected != forced:
            details["profile_warning"] = (f"--os {forced} was given but the image looks like {detected} "
                                          f"({details.get('NTBuildLab') or details.get('banner') or 'detected'}); "
                                          f"plugins for {forced} will fail or return nothing.")
        elif not detected:
            details["profile_warning"] = f"--os {forced} was given and the OS could not be confirmed from the image."
        return forced, details

    info = runner.run_now("windows.info")
    if info.ok:
        details = _windows_info(info.rows)
        if any(k in details for k in ("NtSystemRoot", "NtMajorVersion", "NtBuildLab", "Is64Bit")):
            details["method"] = "windows.info"
            return "windows", details

    banners = runner.run_now("banners.Banners")
    if banners.ok:
        text = "\n".join(s(r.get("Banner")) for r in banners.rows or [])
        m = re.search(r"Linux version \S+", text)
        if m:
            return "linux", {"method": "banners", "banner": m.group(0)}
        m = re.search(r"Darwin Kernel Version [\d.]+", text)
        if m:
            return "macos", {"method": "banners", "banner": m.group(0)}
    return "", {"method": "none", "error": info.error or banners.error}


_WIN_NAMES = {(5, 0): "Windows 2000", (5, 1): "Windows XP", (5, 2): "Windows Server 2003 / XP x64",
              (6, 0): "Windows Vista / Server 2008", (6, 1): "Windows 7 / Server 2008 R2",
              (6, 2): "Windows 8 / Server 2012", (6, 3): "Windows 8.1 / Server 2012 R2"}


def os_label(os_key: str, d: Dict[str, str]) -> str:
    """Human-readable OS from memory metadata, e.g. 'Windows XP SP3 (5.1, build 2600) x86 PAE'."""
    if os_key != "windows":
        return d.get("banner") or os_key
    try:
        major, minor = int(d.get("NtMajorVersion", "")), int(d.get("NtMinorVersion", ""))
    except ValueError:
        return "Windows (version not recovered)"
    build = ""
    m = re.match(r"(\d+)", d.get("NTBuildLab", "")) or re.search(r"\.(\d+)$", d.get("Major/Minor", ""))
    if m:
        build = m.group(1)
    server = d.get("NtProductType", "") in ("NtProductLanManNt", "NtProductServer")
    if major == 10:
        name = ("Windows Server 2016 or later" if server else
                "Windows 11" if build and int(build) >= 22000 else "Windows 10")
    else:
        name = _WIN_NAMES.get((major, minor), f"Windows NT {major}.{minor}")
        if " / " in name:
            name = name.split(" / ")[1 if server else 0]
    sp = d.get("CSDVersion", "")
    sp = f" SP{sp}" if sp.isdigit() and sp != "0" else ""
    arch = "x64" if d.get("Is64Bit") == "True" else "x86" + (" PAE" if d.get("IsPAE") == "True" else "")
    return f"{name}{sp} ({major}.{minor}{', build ' + build if build else ''}) {arch}"
