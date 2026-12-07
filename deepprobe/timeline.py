"""Execution timeline and per-finding timestamps."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Dict, List

from .engines import Ctx, pid_of
from .engines.common import net_rows, processes
from .util import s


def _ts(value) -> str:
    t = s(value)
    return "" if t in ("", "N/A", "None", "null") else t


KEY_MOMENTS_NOTE = ("Events are ordered by their recorded timestamps (UTC). Each timestamp reflects the semantics "
                    "and reliability of its forensic source. Chronological ordering does not by itself establish "
                    "execution, causality or an attack sequence. Only events tied to a confirmed or suspicious "
                    "finding are listed; the memory acquisition time is the last point this image can show.")

# Event classes (review P2).  Each artifact maps to one class; classes say what kind of evidence
# the timestamp is, so a compatibility-cache time is never shown as an execution time.
CLASSES = {
    "execution": "Direct execution evidence",
    "process": "Process creation",
    "network": "Network connection evidence",
    "user": "Historical user-interaction evidence",
    "shimcache": "Historical compatibility-cache observation",
    "persistence": "Persistence configuration",
    "acquisition": "Memory acquisition boundary",
}

# artifact -> (semantics, establishes execution, reliability, class)
#   establishes execution: yes | no | n/a   (no "possible": anything short of yes is not execution)
SEMANTICS = {
    "Process start": ("Process creation time from the kernel process object (EPROCESS). Shows the process was "
                      "created then; says nothing on its own about whether it is malicious.", "yes", "high", "process"),
    "Process exit": ("Process exit time from the kernel process object.", "yes", "high", "process"),
    "Network connection": ("Creation time of a socket/connection object recovered from kernel memory "
                           "(netscan), with its owning process.", "yes", "high", "network"),
    "Shimcache (file modified)": ("The file's own last-modified time stored in the compatibility cache. It is file "
                                  "metadata: it says nothing about when, or whether, the program ran.",
                                  "no", "low", "shimcache"),
    "Shimcache (cache updated)": ("When Windows updated this compatibility-cache entry. On Windows XP entries are "
                                  "updated when a program is looked up for execution, so it is a historical "
                                  "observation near that time, not a confirmed run time. Several entries are "
                                  "several observations, not several executions.", "no", "medium", "shimcache"),
    "UserAssist": ("Last time the user started this item from the Windows shell, with a run count. It is "
                   "user-interaction history kept in the registry, not a process-creation record, and the time is "
                   "the last launch, not every launch.", "no", "medium", "user"),
    "Amcache": ("First-seen or install time recorded by Amcache.", "no", "medium", "shimcache"),
    "Scheduled task run": ("Last run time recorded by Task Scheduler.", "yes", "medium", "execution"),
    "Shell history": ("Command time recorded by the shell history.", "yes", "medium", "execution"),
    "Autostart key written": ("Last time this Run/RunOnce registry key was written. It dates the persistence "
                              "configuration, not an execution.", "no", "medium", "persistence"),
    "Memory acquired": ("System time when the memory image was captured. Nothing after this time can be in the "
                        "image; an earlier timestamp does not by itself mean its artifact was captured intact.",
                        "n/a", "high", "acquisition"),
}
FIELDS = ["Timestamp", "Artifact", "Class", "PID", "PPID", "Path", "Description", "Source", "EventID", "Semantics",
          "EstablishesExecution", "Reliability", "Confidence", "RawTimestamp", "SourceFormat", "Timezone", "Category"]


def normalise_ts(raw: str) -> tuple:
    """
    (UTC ISO 'YYYY-MM-DDTHH:MM:SSZ', source format) from a Volatility timestamp.  Offsets are converted to
    UTC; a timestamp without offset is taken as UTC (Volatility renders kernel FILETIMEs in UTC) and labelled so.
    Returns ("", "unparseable") if the value cannot be read.
    """
    import datetime as _dt
    t = s(raw).strip()
    if not t:
        return "", "missing"
    iso = t.replace(" ", "T", 1) if len(t) > 10 and t[10] == " " else t
    iso = iso[:-1] + "+00:00" if iso.endswith("Z") else iso
    try:
        d = _dt.datetime.fromisoformat(iso)
    except ValueError:
        return "", "unparseable"
    if d.tzinfo is None:
        fmt = "ISO 8601 without offset (assumed UTC)"
        d = d.replace(tzinfo=_dt.timezone.utc)
    else:
        off = d.utcoffset()
        fmt = "ISO 8601, UTC" if not off else f"ISO 8601 with offset {t[-6:]} (converted to UTC)"
        d = d.astimezone(_dt.timezone.utc)
    return d.strftime("%Y-%m-%dT%H:%M:%SZ"), fmt


def _row(ts: str, artifact: str, pid: str, desc: str, source: str, event_id: str = "", ppid: str = "",
         path: str = "") -> Dict[str, str]:
    sem, execu, rel, cls = SEMANTICS[artifact]
    norm, fmt = normalise_ts(ts)
    return {"Timestamp": norm, "Artifact": artifact, "Class": CLASSES[cls], "PID": pid, "PPID": ppid,
            "Path": path, "Description": desc[:400], "Source": source, "EventID": event_id, "Semantics": sem,
            "EstablishesExecution": execu, "Reliability": rel, "Confidence": rel, "RawTimestamp": s(ts),
            "SourceFormat": fmt, "Timezone": "UTC", "Category": cls}


def build_timeline(ctx: Ctx, with_excluded: bool = False):
    """
    Events from several sources, each tagged with its class, what its timestamp means, its reliability, the
    raw timestamp and its source format.  Events after the memory acquisition time are left out of the image
    timeline (returned separately when with_excluded=True).  Only genuinely identical records are merged.
    """
    rows: List[Dict[str, str]] = []
    for p in processes(ctx).values():
        if _ts(p.get("create_time")):
            rows.append(_row(p["create_time"], "Process start", p["pid"],
                             f"{p.get('name', '')} {p.get('cmdline', '')}".strip(), "windows.pslist/psscan"
                             if ctx.os == "windows" else f"{ctx.os}.pslist", f"process:{p['pid']}",
                             p.get("ppid", ""), p.get("path", "")))
        if _ts(p.get("exit_time")):
            rows.append(_row(p["exit_time"], "Process exit", p["pid"], p.get("name", ""), "pslist/psscan",
                             f"process-exit:{p['pid']}", p.get("ppid", ""), p.get("path", "")))
    for i, c in enumerate(net_rows(ctx)):
        if _ts(c.get("created")):
            rows.append(_row(c["created"], "Network connection", c["pid"],
                             f"{c['owner']} {c['laddr']}:{c['lport']} -> {c['faddr']}:{c['fport']} {c['state']}",
                             "netscan (recovered connection object)", f"netscan:{i}"))
    if ctx.os == "windows":
        for r in ctx.rows("windows.info"):
            if s(r.get("Variable")) == "SystemTime" and _ts(r.get("Value")):
                rows.append(_row(s(r.get("Value")), "Memory acquired", "", "memory image captured", "windows.info",
                                 "acquisition"))
        for i, r in enumerate(ctx.rows("windows.shimcachemem")):
            path = s(r.get("File Path"))
            eid = f"shimcache:{s(r.get('Order')) or i}"
            if _ts(r.get("Last Modified")):
                rows.append(_row(s(r.get("Last Modified")), "Shimcache (file modified)", "", path,
                                 "windows.shimcachemem", eid, path=path))
            if _ts(r.get("Last Update")):
                rows.append(_row(s(r.get("Last Update")), "Shimcache (cache updated)", "", path,
                                 "windows.shimcachemem", eid, path=path))
        for i, r in enumerate(ctx.rows("windows.registry.userassist")):
            t = _ts(r.get("Last Updated"))
            if t and s(r.get("Name")):
                rows.append(_row(t, "UserAssist", "", f"{s(r.get('Name'))} (run count {s(r.get('Count'))})",
                                 "windows.registry.userassist", f"userassist:{i}"))
        for i, r in enumerate(ctx.rows("windows.registry.amcache")):
            t = _ts(r.get("LastModifyTime")) or _ts(r.get("InstallTime"))
            if t:
                rows.append(_row(t, "Amcache", "", f"{s(r.get('Path'))} {s(r.get('SHA1'))}".strip(),
                                 "windows.registry.amcache", f"amcache:{i}", path=s(r.get("Path"))))
        for i, r in enumerate(ctx.rows("windows.registry.scheduled_tasks")):
            t = _ts(r.get("Last Run Time"))
            if t:
                rows.append(_row(t, "Scheduled task run", "", f"{s(r.get('Task Name'))}: {s(r.get('Action'))} "
                                                             f"{s(r.get('Action Arguments'))}",
                                 "windows.registry.scheduled_tasks", f"task:{i}"))
        seen_keys = set()
        for key, res in getattr(ctx, "_results", {}).items():
            if not key.startswith("windows.registry.printkey") or not res.ok:
                continue
            for r in res.rows or []:
                k = s(r.get("Key"))
                if "\\run" in k.lower() and _ts(r.get("Last Write Time")) and k not in seen_keys:
                    seen_keys.add(k)
                    rows.append(_row(s(r.get("Last Write Time")), "Autostart key written", "", k,
                                     "windows.registry.printkey", f"regkey:{k[-60:]}"))
    else:
        for i, r in enumerate(ctx.rows("linux.bash" if ctx.os == "linux" else "mac.bash")):
            t = _ts(r.get("CommandTime"))
            if t:
                rows.append(_row(t, "Shell history", s(r.get("PID")), s(r.get("Command")), "bash", f"bash:{i}"))
    # merge only genuinely identical records
    uniq, seen = [], set()
    for r in rows:
        k = (r["RawTimestamp"], r["Artifact"], r["PID"], r["Description"], r["Source"])
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    uniq = [r for r in uniq if r["Timestamp"]] + [r for r in uniq if not r["Timestamp"]]
    acq = next((r["Timestamp"] for r in uniq if r["Artifact"] == "Memory acquired" and r["Timestamp"]), "")
    excluded = [r for r in uniq if acq and r["Timestamp"] and r["Timestamp"] > acq]
    kept = [r for r in uniq if r not in excluded]
    kept.sort(key=lambda r: (r["Timestamp"] or "9999", r["Artifact"] != "Memory acquired"))
    return (kept, excluded) if with_excluded else kept


def write_timeline(rows: List[Dict[str, str]], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)


def stamp_findings(findings: List[dict], ctx: Ctx) -> None:
    """Set time_utc on each finding: the earliest start/creation time among its evidence PIDs."""
    procs = processes(ctx)
    conn_times: Dict[str, str] = {}
    for c in net_rows(ctx):
        if _ts(c.get("created")) and c["pid"]:
            conn_times[c["pid"]] = min(conn_times.get(c["pid"], c["created"]), c["created"])
    for f in findings:
        times = []
        for ev in f.get("evidence", []) or []:
            pid = pid_of(ev)
            if pid and _ts(procs.get(pid, {}).get("create_time")):
                times.append(procs[pid]["create_time"])
            for key in ("Created", "LastRun", "LastWrite", "Time"):
                if _ts(ev.get(key)):
                    times.append(s(ev[key]))
            if pid in conn_times:
                times.append(conn_times[pid])
        f["time_utc"] = min(times) if times else "unknown"


def read_timeline(path: Path) -> List[Dict[str, str]]:
    if not Path(path).exists():
        return []
    with Path(path).open(newline="", encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def key_moments(rows: List[Dict[str, str]], findings: List[dict]) -> List[Dict[str, str]]:
    """
    The few timeline events that matter for this case, in time order, each with why it matters and how
    strong the time evidence is.  An event qualifies when its PID or file name is named by a confirmed or
    suspicious finding; the capture time is always included as the end of the timeline.
    """
    why_pid: Dict[str, List[str]] = {}
    why_path: Dict[str, List[str]] = {}
    for f in findings or []:
        if f.get("tier") not in ("confirmed", "suspicious") or f.get("id", "").startswith("correlation_"):
            continue
        for e in f.get("evidence", []) or []:
            pid = pid_of(e)
            if pid:
                why_pid.setdefault(pid, []).append(f.get("title", f["id"]))
            for k in ("Path", "Decoded", "path"):
                v = s(e.get(k)).lower()
                if v:
                    why_path.setdefault(v.split("\\")[-1].strip('"'), []).append(f.get("title", f["id"]))
    proof = {"yes": "Recorded by the kernel at that time", "no": "Historical record - not a run time",
             "n/a": "Acquisition boundary"}
    out = []
    for r in rows:
        art, pid, desc = r.get("Artifact", ""), r.get("PID", ""), r.get("Description", "")
        reasons: List[str] = []
        if art == "Memory acquired":
            reasons = ["End of the timeline: nothing after this is in the image"]
        elif pid and pid in why_pid and art in ("Process start", "Network connection"):
            reasons = why_pid[pid]
        else:
            name = desc.lower().split("\\")[-1].split(" (")[0].strip()
            if name and name in why_path and art != "Shimcache (file modified)":
                reasons = why_path[name]
        if not reasons:
            continue
        what = {"Process start": f"Process started: {desc}", "Network connection": f"Connection: {desc}",
                "Memory acquired": "Memory image captured"}.get(art, f"{art}: {desc}")
        if art == "Process start" and r.get("PPID"):
            what = f"Process created: {desc} (PID {pid}, parent PID {r['PPID']})"
        out.append({"Time (UTC)": r.get("Timestamp", "")[:19].replace("T", " "),
                    "Event type": r.get("Class", art), "What happened": what[:160],
                    "Why it matters": "; ".join(dict.fromkeys(reasons))[:160],
                    "What the time means": proof.get(r.get("EstablishesExecution", ""), "")
                    + (" (shows creation, not malice)" if art == "Process start" else ""),
                    "Source": r.get("Source", ""), "Event ID": r.get("EventID", "")})
    out.sort(key=lambda x: x["Time (UTC)"])
    return out
