"""
Process-memory evidence model shared by detection, correlation, scoring and reporting.

One executable memory region is one piece of evidence, however many plugins
point at it (malfind, vadinfo, suspicious_threads).  Each region is assessed
from its own attributes so a finding can say *why* it is suspicious:

  private vs mapped  - private memory has no file behind it
  protection         - executable? writable?
  content            - PE header (MZ), heap-segment signature, mostly zero bytes
  execution          - threads whose start address lies inside the region

and each thread start address is classified before it is used as evidence, so
a null or impossible address is reported as unavailable data, never as code
execution.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .util import s, to_int, truthy

# The first 64 KB of a Windows address space is never mapped (null-pointer guard).
LOWEST_VALID_ADDRESS = 0x10000
HEAP_SIGNATURE = b"\xff\xee\xff\xee"      # _HEAP_SEGMENT / _HEAP signature at offset 8

# Region assessments -> (confidence, tier, plain explanation)
REGION_ASSESSMENTS: Dict[str, Tuple[str, str, str]] = {
    "injected_pe_executing": (
        "high", "confirmed",
        "Private (file-less) executable memory starts with a PE header (MZ) and threads are running from it: "
        "a program image was loaded into this process without a file on disk."),
    "code_executing_unbacked": (
        "high", "suspicious",
        "Threads are running from private executable memory that has no file behind it."),
    "injected_pe": (
        "medium", "suspicious",
        "Private executable memory starts with a PE header (MZ), but no thread was seen starting in it."),
    "executable_private_code": (
        "medium", "suspicious",
        "Private executable memory contains data that is not empty; no PE header and no thread start was seen."),
    "empty_executable_allocation": (
        "low", "context",
        "Executable memory whose first bytes are almost all zero: an allocation with no code in it at capture "
        "time. Common for normal programs on Windows XP."),
    "heap_segment": (
        "low", "context",
        "Mapped (shared) memory with a Windows heap signature: a heap section mapped executable, which is "
        "normal for csrss/winlogon shared heaps on older Windows."),
    "executable_mapped_section": (
        "low", "context",
        "Executable shared section without a file; no PE header and no thread start."),
    "content_unknown": (
        "low", "context",
        "Executable memory whose content was not captured by malfind."),
}

THREAD_UNAVAILABLE = {"missing", "null", "invalid_low", "unmapped"}
THREAD_CLASSES: Dict[str, str] = {
    "missing": "no start address recorded",
    "null": "start address is 0x0 (not recorded or already cleared): no evidence of code execution",
    "invalid_low": "start address lies in the first 64 KB, which Windows never maps: the value is not a real "
                   "code address",
    "unmapped": "start address is not inside any memory region of the process (stale or unreadable value)",
    "in_module": "start address is inside a loaded module",
    "private_executable": "start address is inside private executable memory with no file behind it",
    "executable_unbacked": "start address is inside executable shared memory with no file behind it",
    "non_executable": "start address is inside memory that is not executable",
}


@dataclass
class Region:
    pid: str
    process: str
    start: int
    end: int
    protection: str = ""
    tag: str = ""
    private: bool = False
    file: str = ""
    head: Optional[bytes] = None              # first bytes, from malfind
    malfind: bool = False
    threads: List[dict] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.pid}:{hex(self.start)}"

    @property
    def size(self) -> int:
        return self.end - self.start + 1

    @property
    def executable(self) -> bool:
        return "EXECUTE" in self.protection.upper()

    @property
    def has_mz(self) -> bool:
        return bool(self.head) and self.head[:2] == b"MZ"

    @property
    def zero_ratio(self) -> Optional[float]:
        return (self.head.count(0) / len(self.head)) if self.head else None

    @property
    def heap_signature(self) -> bool:
        return bool(self.head) and len(self.head) >= 12 and self.head[8:12] == HEAP_SIGNATURE


def parse_hexdump(text: Any) -> Optional[bytes]:
    t = s(text)
    if not t:
        return None
    toks = [x for x in t.split() if len(x) == 2]
    try:
        return bytes.fromhex(" ".join(toks))
    except ValueError:
        return None


def assess_region(r: Region) -> str:
    """Assessment key for a region (see REGION_ASSESSMENTS)."""
    running = bool(r.threads)
    zr = r.zero_ratio
    mostly_empty = zr is not None and zr >= 0.9
    if r.private and not r.file:
        if r.has_mz and running:
            return "injected_pe_executing"
        if running and not mostly_empty:
            return "code_executing_unbacked"
        if r.has_mz:
            return "injected_pe"
        if r.head is None:
            return "content_unknown"
        if mostly_empty:
            return "empty_executable_allocation"
        return "executable_private_code"
    if r.heap_signature:
        return "heap_segment"
    if r.head is not None and mostly_empty:
        return "empty_executable_allocation"
    if r.has_mz and running:
        return "injected_pe_executing"
    return "executable_mapped_section" if r.head is not None else "content_unknown"


class MemoryIndex:
    """VADs, malfind content and thread starts, indexed per process."""

    def __init__(self, vad_rows: List[dict], malfind_rows: List[dict], thread_rows: List[dict]):
        self.vads: Dict[str, List[Region]] = {}
        self._starts: Dict[str, List[int]] = {}
        for v in vad_rows:
            start, end = to_int(v.get("Start VPN")), to_int(v.get("End VPN"))
            if start is None or end is None:
                continue
            f = s(v.get("File"))
            self.vads.setdefault(s(v.get("PID")), []).append(Region(
                pid=s(v.get("PID")), process=s(v.get("Process")), start=start, end=end,
                protection=s(v.get("Protection")), tag=s(v.get("Tag")).strip(),
                private=truthy(v.get("PrivateMemory")), file="" if f in ("N/A", "None") else f))
        for m in malfind_rows:
            pid, start = s(m.get("PID")), to_int(m.get("Start VPN", m.get("Start")))
            if start is None:
                continue
            reg = self.region_at(pid, start)
            if reg is None or reg.start != start:
                end = to_int(m.get("End VPN", m.get("End"))) or start
                reg = Region(pid=pid, process=s(m.get("Process")), start=start, end=end,
                             protection=s(m.get("Protection")), tag=s(m.get("Tag")).strip(),
                             private=truthy(m.get("PrivateMemory")))
                self.vads.setdefault(pid, []).append(reg)
                self._starts.pop(pid, None)
            reg.malfind = True
            reg.head = parse_hexdump(m.get("Hexdump"))
            if not reg.protection:
                reg.protection = s(m.get("Protection"))
        # Threads: Volatility lists one row per note; merge by (pid, tid).
        self.threads: Dict[Tuple[str, str], dict] = {}
        for t in thread_rows:
            pid, tid = s(t.get("PID")), s(t.get("TID"))
            item = self.threads.setdefault((pid, tid), {
                "pid": pid, "process": s(t.get("Process")), "tid": tid,
                "address": to_int(t.get("Address")), "notes": []})
            note = s(t.get("Note") or t.get("Notes"))
            if note and note not in item["notes"]:
                item["notes"].append(note)
        for th in self.threads.values():
            cls, reg = self.classify_thread(th)
            th["class"] = cls
            th["region"] = reg.key if reg else ""
            if reg is not None and cls in ("private_executable", "executable_unbacked"):
                reg.threads.append(th)

    def _index(self, pid: str) -> List[int]:
        if pid not in self._starts:
            self.vads.setdefault(pid, []).sort(key=lambda r: r.start)
            self._starts[pid] = [r.start for r in self.vads[pid]]
        return self._starts[pid]

    def region_at(self, pid: str, addr: int) -> Optional[Region]:
        starts = self._index(pid)
        i = bisect_right(starts, addr) - 1
        if i >= 0:
            r = self.vads[pid][i]
            if r.start <= addr <= r.end:
                return r
        return None

    def classify_thread(self, th: dict) -> Tuple[str, Optional[Region]]:
        addr = th.get("address")
        if addr is None:
            return "missing", None
        if addr == 0:
            return "null", None
        if addr < LOWEST_VALID_ADDRESS:
            return "invalid_low", None
        reg = self.region_at(th["pid"], addr)
        if reg is None:
            return "unmapped", None
        if reg.file:
            return "in_module", reg
        if not reg.executable:
            return "non_executable", reg
        return ("private_executable" if reg.private else "executable_unbacked"), reg

    def flagged_regions(self) -> List[Region]:
        """Executable regions worth reporting: seen by malfind or hosting a thread start."""
        out = []
        for regs in self.vads.values():
            for r in regs:
                if r.executable and not r.file and (r.malfind or r.threads):
                    out.append(r)
        return sorted(out, key=lambda r: (int(r.pid) if r.pid.isdigit() else 0, r.start))


def region_evidence(r: Region, peers: Dict[str, List[str]] | None = None) -> Dict[str, Any]:
    """Evidence row for a region with every attribute the assessment used."""
    a = assess_region(r)
    conf, tier, why = REGION_ASSESSMENTS[a]
    zr = r.zero_ratio
    ev = {
        "pid": r.pid, "process": r.process, "Start": hex(r.start), "End": hex(r.end),
        "Size": r.size, "Protection": r.protection, "VadTag": r.tag,
        "Memory": "private" if r.private else "mapped/shared", "FileBacked": bool(r.file),
        "PEHeader": r.has_mz, "ZeroBytes": f"{round(zr * 100)}%" if zr is not None else "not captured",
        "HeapSignature": r.heap_signature,
        "ThreadsStartingHere": ", ".join(f"TID {t['tid']} @ {hex(t['address'])}" for t in r.threads),
        "FirstBytes": r.head[:16].hex(" ") if r.head else "",
        "Assessment": a, "Confidence": conf, "Why": why, "region": r.key,
        "Sources": ", ".join(x for x, on in (("malfind", r.malfind), ("vadinfo", True),
                                             ("suspicious_threads", bool(r.threads))) if on),
    }
    if peers and r.key in peers:
        ev["SamePayloadAs"] = ", ".join(peers[r.key])
    return ev


def shared_payloads(regions: List[Region]) -> Dict[str, List[str]]:
    """
    Regions in different processes whose threads start at two or more identical offsets
    from the region base are very likely the same payload injected into each process.
    """
    offs = {r.key: {t["address"] - r.start for t in r.threads} for r in regions}
    peers: Dict[str, List[str]] = {}
    for i, a in enumerate(regions):
        for b in regions[i + 1:]:
            if a.pid == b.pid:
                continue
            common = offs[a.key] & offs[b.key]
            if len(common) >= 2:
                shown = ", ".join(hex(o) for o in sorted(common)[:4])
                peers.setdefault(a.key, []).append(
                    f"{b.process} (PID {b.pid}) region {hex(b.start)}: same thread entry offsets {shown}")
                peers.setdefault(b.key, []).append(
                    f"{a.process} (PID {a.pid}) region {hex(a.start)}: same thread entry offsets {shown}")
    return peers


def thread_evidence(th: dict) -> Dict[str, Any]:
    addr = th.get("address")
    return {"pid": th["pid"], "name": th["process"], "TID": th["tid"],
            "Address": hex(addr) if addr is not None else "",
            "AddressClass": th["class"], "Meaning": THREAD_CLASSES[th["class"]],
            "region": th.get("region", ""), "Notes": " | ".join(th.get("notes", []))[:300]}
