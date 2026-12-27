"""
Follow-up analysis of suspicious process memory.

For up to ``max_pids`` processes that hold injected or suspicious executable memory, the
process address space is dumped once with ``windows.memmap --dump``.  From that dump:

  * each flagged region is cut out, hashed (MD5/SHA-1/SHA-256) and, when it starts with
    MZ, parsed with pefile; the result is attached to the region's evidence row
  * the region is scanned with YARA when rules exist in rules/ and a YARA module is
    installed; when not, the evidence says so
  * strings, URLs and IPv4[:port] values are extracted from the process's user memory and
    each hit is tied to the memory region it sits in

Strings found in memory are not network connections.  They are reported as indicators in
memory; matching them against local IOC lists is a separate enrichment step.
Every failure (plugin, extraction, parsing) is recorded on the evidence, never hidden.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from bisect import bisect_right
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from .util import is_external_ip, s, to_int

ASCII_RX = re.compile(rb"[\x20-\x7e]{6,}")
UTF16_RX = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
URL_RX = re.compile(r"\b(?:https?|ftp)://[A-Za-z0-9.\-]{3,253}(?::\d{1,5})?(?:/[^\s\"'<>]{0,200})?", re.I)
IP_RX = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?::(\d{1,5}))?(?![\d.])")
SUSPICIOUS_APIS = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
                   "QueueUserAPC", "SetWindowsHookEx", "InternetOpenUrl", "InternetReadFile", "HttpSendRequest",
                   "HttpOpenRequest", "URLDownloadToFile", "WinHttpSendRequest", "CryptDecrypt", "CryptEncrypt",
                   "GetAsyncKeyState", "OpenProcess", "ReadProcessMemory", "IsDebuggerPresent"]


# ---------------------------------------------------------------------------
# Dump access
# ---------------------------------------------------------------------------

class ProcessDump:
    """Virtual-address access to a ``windows.memmap --dump`` file using its page map rows."""

    def __init__(self, path: Path, rows: List[dict], user_limit: int):
        self.path = path
        pages = []
        for r in rows:
            va, size, off = to_int(r.get("Virtual")), to_int(r.get("Size")), to_int(r.get("Offset in File"))
            if va is None or size is None or off is None or va >= user_limit:
                continue
            pages.append((va, size, off))
        pages.sort()
        self.pages = pages
        self._starts = [p[0] for p in pages]

    def read(self, start: int, end: int, limit: int = 32 * 1024 * 1024) -> Tuple[bytes, int]:
        """Bytes of [start, end] (missing pages zero-filled) and how many bytes were really present."""
        length = min(end - start + 1, limit)
        buf = bytearray(length)
        present = 0
        i = max(0, bisect_right(self._starts, start) - 1)
        with self.path.open("rb") as fh:
            while i < len(self.pages):
                va, size, off = self.pages[i]
                if va >= start + length:
                    break
                lo, hi = max(va, start), min(va + size, start + length)
                if lo < hi:
                    fh.seek(off + (lo - va))
                    chunk = fh.read(hi - lo)
                    buf[lo - start:lo - start + len(chunk)] = chunk
                    present += len(chunk)
                i += 1
        return bytes(buf), present

    def user_chunks(self, chunk: int = 4 * 1024 * 1024) -> Iterable[Tuple[int, bytes]]:
        """(virtual address, bytes) for runs of contiguous user pages."""
        with self.path.open("rb") as fh:
            run_va, run_off, run_len = None, 0, 0
            for va, size, off in self.pages + [(None, 0, 0)]:
                if run_va is not None and va == run_va + run_len and off == run_off + run_len and run_len < chunk:
                    run_len += size
                    continue
                if run_va is not None:
                    fh.seek(run_off)
                    yield run_va, fh.read(run_len)
                run_va, run_off, run_len = va, off, size


# ---------------------------------------------------------------------------
# Content analysis
# ---------------------------------------------------------------------------

def strings_of(data: bytes) -> List[Tuple[int, str]]:
    out = [(m.start(), m.group().decode("ascii")) for m in ASCII_RX.finditer(data)]
    out += [(m.start(), m.group().decode("utf-16le", "ignore")) for m in UTF16_RX.finditer(data)]
    return out


# Dotted numbers that are not IP addresses: certificate/ASN.1 object identifiers (2.5.29.19 = basic
# constraints, 1.2.840.* = RSA/PKCS, 1.3.6.1.* = internet OIDs) and version numbers (6.1.1.9).
_OID_PREFIXES = ("2.5.4.", "2.5.29.", "1.2.840.", "1.3.6.", "1.3.14.", "2.16.840.", "2.23.", "1.0.0.", "0.9.2342.")


def _not_an_address(ip: str, text: str, start: int) -> bool:
    if ip.startswith(_OID_PREFIXES):
        return True
    if all(int(o) < 16 for o in ip.split(".")):
        return True                                   # 6.1.1.9, 2.1.0.2: version strings
    before = text[start - 1] if start > 0 else ""
    return before.isdigit() or before == "."          # tail of a longer dotted number (OID/version)


def network_indicators(text: str) -> List[Tuple[str, str]]:
    """(type, value) for URLs and public IPv4 addresses (with port when present)."""
    hits = [("url", m.group(0)) for m in URL_RX.finditer(text)]
    for m in IP_RX.finditer(text):
        ip, port = m.group(1), m.group(2)
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        if not is_external_ip(ip) or ip.endswith(".0") or ip.endswith(".255"):
            continue
        if _not_an_address(ip, text, m.start()):
            continue
        if port is None and re.search(r"\d+\.\d+\.\d+\.\d+\.\d", text[m.start():m.end() + 2]):
            continue
        if port and not (0 < int(port) < 65536):
            port = None
        hits.append(("ip:port" if port else "ip", f"{ip}:{port}" if port else ip))
    return hits


def _utc(epoch: int) -> str:
    import datetime as _dt
    try:
        return _dt.datetime.fromtimestamp(int(epoch), _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") + \
            " (compile time in the PE header; can be faked)"
    except (ValueError, OverflowError, OSError):
        return str(epoch)


def pe_info(data: bytes) -> Dict[str, Any]:
    if data[:2] != b"MZ":
        return {"PE": "no MZ header"}
    try:
        import pefile
    except ImportError:
        return {"PE": "MZ header present; pefile not installed"}
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        kind = "DLL" if pe.FILE_HEADER.Characteristics & 0x2000 else "EXE"
        imports = sum(len(d.imports) for d in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []))
        info = {"PE": f"valid PE ({kind}, {pefile.MACHINE_TYPE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))})",
                "PECompileTime": _utc(pe.FILE_HEADER.TimeDateStamp), "PESections": pe.FILE_HEADER.NumberOfSections,
                "PEImports": imports, "PEEntryPoint": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}
        try:
            info["PEImphash"] = pe.get_imphash() or ""
        except Exception:
            pass
        return info
    except Exception as e:
        return {"PE": f"MZ header present but PE parsing failed: {e.__class__.__name__}"}


def _yara_scanner(rules_dir: Path):
    """(scan(bytes) -> list[str], status)."""
    files = sorted(list(rules_dir.glob("*.yar")) + list(rules_dir.glob("*.yara"))) if rules_dir.exists() else []
    if not files:
        return None, f"no YARA rules in {rules_dir.name}/"
    try:
        import yara_x
        comp = yara_x.Compiler()
        for f in files:
            comp.add_source(f.read_text(encoding="utf-8", errors="replace"))
        rules = comp.build()
        return (lambda d: [r.identifier for r in rules.scan(d).matching_rules]), f"yara-x, {len(files)} rule file(s)"
    except ImportError:
        pass
    except Exception as e:
        return None, f"YARA rules failed to compile: {e}"
    try:
        import yara
        rules = yara.compile(filepaths={f.stem: str(f) for f in files})
        return (lambda d: [m.rule for m in rules.match(data=d)]), f"yara-python, {len(files)} rule file(s)"
    except ImportError:
        return None, "no YARA module installed (pip install yara-x)"
    except Exception as e:
        return None, f"YARA rules failed to compile: {e}"


def analyse_region(dump: ProcessDump, start: int, end: int, out_file: Path, yara_scan) -> Dict[str, Any]:
    data, present = dump.read(start, end)
    if not present:
        return {"Extraction": "failed: none of the region's pages are present in the dump (paged out)"}
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(data)
    info: Dict[str, Any] = {
        "Extraction": f"ok: {present} of {len(data)} bytes present" + (" (missing pages zero-filled)"
                                                                     if present < len(data) else ""),
        "PayloadFile": str(out_file.name), "MD5": hashlib.md5(data).hexdigest(),
        "SHA1": hashlib.sha1(data).hexdigest(), "SHA256": hashlib.sha256(data).hexdigest()}
    info.update(pe_info(data))
    text = "\n".join(t for _, t in strings_of(data))
    apis = [a for a in SUSPICIOUS_APIS if a in text]
    if apis:
        info["SuspiciousAPIs"] = ", ".join(apis)
    nets = sorted({v for _, v in network_indicators(text)})
    if nets:
        info["NetworkStrings"] = ", ".join(nets[:15]) + (f" (+{len(nets) - 15} more)" if len(nets) > 15 else "")
    if yara_scan:
        try:
            hits = yara_scan(data)
            info["YARA"] = ", ".join(hits) if hits else "no rule matched"
        except Exception as e:
            info["YARA"] = f"scan failed: {e}"
    return info


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

REGION_RULES = ("injected_code_executing", "malfind_injection")


def targets(findings: List[dict], max_pids: int) -> Dict[str, List[dict]]:
    """PID -> region evidence rows to analyse, strongest findings first."""
    by_pid: Dict[str, List[dict]] = {}
    for rid in REGION_RULES:
        for f in findings:
            if f["id"] != rid:
                continue
            for e in f.get("evidence", []):
                pid = s(e.get("pid"))
                if pid and (pid in by_pid or len(by_pid) < max_pids):
                    by_pid.setdefault(pid, []).append(e)
    return by_pid


def run(runner, findings: List[dict], vad_lookup, base_dir: Path, ioc_ips: set,
        max_pids: int = 3, keep_dumps: bool = False, enricher=None,
        max_lookups: int = 40) -> Tuple[List[dict], Dict[str, Any]]:
    """
    Returns (new findings, status).  Region evidence rows of existing findings are
    updated in place with payload details.
    """
    status: Dict[str, Any] = {"pids": {}, "yara": ""}
    plan = targets(findings, max_pids)
    if not plan:
        status["note"] = "no injected or suspicious executable memory to analyse"
        return [], status
    dump_dir = runner.artifacts / "dumps"
    pay_dir = runner.artifacts / "payloads"
    dump_dir.mkdir(parents=True, exist_ok=True)
    yara_scan, status["yara"] = _yara_scanner(base_dir / "rules")
    is64 = any((to_int(e.get("Start")) or 0) > 0xFFFFFFFF for rows in plan.values() for e in rows)
    user_limit = 0x800000000000 if is64 else 0x80000000

    indicators: Dict[Tuple[str, str], dict] = {}
    for pid, rows in plan.items():
        dump_file = dump_dir / f"pid.{pid}.dmp"
        res = runner.run_now("windows.memmap", ["--pid", pid, "--dump"], out_dir=dump_dir,
                             cache=dump_file.exists())
        st = {"memmap": res.status, "error": res.error}
        status["pids"][pid] = st
        if not res.ok or not dump_file.exists():
            reason = res.error or "dump file was not written"
            for e in rows:
                e["Extraction"] = f"failed: windows.memmap --dump did not succeed ({reason[:160]})"
            continue
        dump = ProcessDump(dump_file, res.rows or [], user_limit)
        for e in rows:
            start, end = to_int(e.get("Start")), to_int(e.get("End"))
            if start is None or end is None:
                e["Extraction"] = "failed: region bounds unknown"
                continue
            e.update(analyse_region(dump, start, end, pay_dir / f"pid{pid}_{hex(start)}.bin", yara_scan))
        injected = {(to_int(e.get("Start")), to_int(e.get("End"))) for e in rows}
        proc = s(rows[0].get("process"))
        for va, chunk in dump.user_chunks():
            for off, text in strings_of(chunk):
                for typ, val in network_indicators(text):
                    addr = va + off
                    reg = vad_lookup(pid, addr)
                    if reg is not None and reg.file and re.search(r"\\windows\\", reg.file, re.I):
                        continue   # text inside Windows' own DLLs (help links, certificate URLs)
                    item = indicators.setdefault((pid, val), {
                        "pid": pid, "process": proc, "Indicator": val, "Type": typ,
                        "FirstAddress": hex(addr), "Occurrences": 0, "InFlaggedRegion": False, "Region": ""})
                    item["Occurrences"] += 1
                    inside = any(lo is not None and lo <= addr <= hi for lo, hi in injected)
                    if inside and not item["InFlaggedRegion"]:
                        item["InFlaggedRegion"] = True
                        item["Region"] = ""          # describe the flagged region, not an earlier copy
                        item["FirstAddress"] = hex(addr)
                    if not item["Region"]:
                        if reg is not None:
                            item["Region"] = (f"{hex(reg.start)} {reg.protection} "
                                              f"{'private' if reg.private else 'mapped'}"
                                              f"{' file ' + reg.file.split(chr(92))[-1] if reg.file else ''}")
        st["bytes_scanned"] = sum(p[1] for p in dump.pages)
        if not keep_dumps:
            try:
                dump_file.unlink()
                st["dump"] = "deleted after analysis (use --keep-dumps to keep it)"
            except OSError:
                pass

    new: List[dict] = []
    ev = sorted(indicators.values(), key=lambda x: (not x["InFlaggedRegion"], x["Type"] == "url",
                                                    -x["Occurrences"]))
    looked: Dict[str, Dict[str, Any]] = {}
    for item in ev:
        ip = item["Indicator"].split(":")[0] if item["Type"] != "url" else ""
        item["KnownBad"] = "listed in local IOC files" if ip and ip in ioc_ips else ""
        # Reputation: most relevant addresses first (inside the flagged region, with a port), capped.
        if ip and enricher is not None and (ip in looked or len(looked) < max_lookups):
            if ip not in looked:
                try:
                    looked[ip] = enricher.lookup(ip)
                except Exception as e:
                    looked[ip] = {"reputation": "lookup failed", "osint_sources": str(e)[:80]}
            info = looked[ip]
            item["Reputation"] = info.get("reputation", "")
            item["ReputationSources"] = info.get("osint_sources", "")
            if info.get("osint_labels"):
                item["ReputationMeaning"] = info["osint_labels"]
            if info.get("country") not in (None, "", "N/A"):
                item["Country"] = info["country"]
            if info.get("reputation") == "Malicious" and not item["KnownBad"]:
                item["KnownBad"] = f"reputation: Malicious ({info.get('osint_sources', '')})"
        item["Meaning"] = ("Text found in this process's memory. It may be configuration, a cached page or "
                           "an old connection; it is not proof that a connection was made.")
    status["reputation_lookups"] = len(looked)
    bad = [i for i in ev if i.get("KnownBad") and i["InFlaggedRegion"]]
    if bad:
        new.append({"id": "memory_known_bad_indicator",
                    "title": "Known-bad address inside injected memory",
                    "mitre": ["T1071"], "weight": 12, "evidence": bad,
                    "evidence_fields": ["pid", "process", "Indicator", "KnownBad", "Reputation", "Region"],
                    "narrative": "An IP address listed as malicious by your IOC lists or threat feeds sits inside "
                                 "memory that DeepProbe flagged as injected or suspicious. Malware keeps its "
                                 "command-and-control addresses in its configuration like this."})
    if ev:
        new.append({"id": "memory_network_indicators",
                    "title": "Network addresses in the memory of a suspicious process",
                    "mitre": ["T1071"], "weight": 5, "evidence": ev[:200],
                    "evidence_fields": ["pid", "process", "Indicator", "InFlaggedRegion", "Reputation", "Region"],
                    "narrative": "IP addresses and URLs were found as text in the memory of a process that "
                                 "holds suspicious executable memory. Addresses inside the flagged region are "
                                 "the strongest leads. Strings are not connections: check them in firewall or "
                                 "proxy logs."})
    return new, status
