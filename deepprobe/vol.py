"""
Running Volatility 3 plugins.

Every plugin is run with the JSON renderer (``-r json``) and flattened into a
list of dicts keyed by the plugin's real column names, so engines never scrape
text.  stderr is captured separately so warnings cannot corrupt results.

Features:
  * plugin-name aliasing for Volatility 3 >= 2.26 (``windows.malware.*``)
  * a per-plugin timeout
  * parallel execution (each plugin is a separate ``vol`` process)
  * a result cache keyed on the image fingerprint, so re-runs are instant
  * a status manifest (ok / failed / timeout / unsupported / skipped / cached)
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import subprocess
import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import VOLATILITY_VERSION
from .util import log, now_iso

# ---------------------------------------------------------------------------
# Plugin catalog
# ---------------------------------------------------------------------------

# Old or deprecated names -> canonical names in Volatility 3 v2.28.
PLUGIN_ALIASES: Dict[str, str] = {
    "windows.malfind": "windows.malware.malfind",
    "windows.psxview": "windows.malware.psxview",
    "windows.ldrmodules": "windows.malware.ldrmodules",
    "windows.hollowprocesses": "windows.malware.hollowprocesses",
    "windows.suspicious_threads": "windows.malware.suspicious_threads",
    "windows.processghosting": "windows.malware.processghosting",
    "windows.svcdiff": "windows.malware.svcdiff",
    "windows.unhooked_system_calls": "windows.malware.unhooked_system_calls",
    "windows.drivermodule": "windows.malware.drivermodule",
    "windows.pebmasquerade": "windows.malware.pebmasquerade",
    "windows.scheduled_tasks": "windows.registry.scheduled_tasks",
    "windows.registry.shimcache": "windows.shimcachemem",
    "linux.check_syscall": "linux.malware.check_syscall",
    "linux.check_modules": "linux.malware.check_modules",
    "linux.malfind": "linux.malware.malfind",
    "linux.hidden_modules": "linux.malware.hidden_modules",
    "linux.librarylist": "linux.library_list",
}

# Names that do not exist in Volatility 3 (Volatility 2 plugins) or that need
# arguments DeepProbe cannot supply automatically.
UNAVAILABLE_PLUGINS: Dict[str, str] = {
    "windows.apihooks": "Volatility 2 plugin; not in Volatility 3",
    "windows.clipboard": "Volatility 2 plugin; not in Volatility 3",
    "mac.sessions": "not in Volatility 3",
    "mac.volumes": "not in Volatility 3",
    "windows.pedump": "needs --pid/--base; dump on demand instead",
    "windows.statistics": "page-table statistics only; no forensic signal",
}

# Plugins that need extra arguments to run at all.
NEEDS_ARGS: Dict[str, str] = {
    "windows.strings": "--strings-file",
    "linux.strings": "--strings-file",
}


def canonical(name: str) -> str:
    return PLUGIN_ALIASES.get(name, name)


def artifact_stem(name: str, args: Sequence[str] = ()) -> str:
    stem = name.replace(".", "_")
    if args:
        digest = hashlib.sha1("\x00".join(args).encode()).hexdigest()[:8]
        stem += "_" + digest
    return stem


def job_key(name: str, args: Sequence[str] = ()) -> str:
    return name if not args else name + " " + " ".join(args)


# ---------------------------------------------------------------------------
# JSON handling
# ---------------------------------------------------------------------------

def flatten(tree: List[dict], depth: int = 0, parent: Optional[dict] = None) -> List[dict]:
    """Flatten Volatility's nested JSON (``__children``) into a list of rows."""
    rows: List[dict] = []
    for node in tree or []:
        if not isinstance(node, dict):
            continue
        children = node.get("__children") or []
        row = {k: v for k, v in node.items() if k != "__children"}
        row["__depth"] = depth
        rows.append(row)
        if children:
            rows.extend(flatten(children, depth + 1, row))
    return rows


def parse_vol_json(stdout: str) -> List[dict]:
    start = stdout.find("[")
    if start < 0:
        raise ValueError("no JSON array in plugin output")
    return flatten(json.loads(stdout[start:]))


def write_csv(path: Path, rows: List[dict]) -> None:
    cols: List[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols or ["(no rows)"], extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow({k: ("" if v is None else v) for k, v in r.items()})


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

@dataclass
class PluginResult:
    key: str
    plugin: str
    args: List[str] = field(default_factory=list)
    status: str = "pending"      # ok | cached | failed | timeout | unsupported | skipped
    rows: Optional[List[dict]] = None
    seconds: float = 0.0
    error: str = ""
    artifact: str = ""
    finished_utc: str = ""

    @property
    def ok(self) -> bool:
        return self.status in ("ok", "cached")

    def summary(self) -> dict:
        d = asdict(self)
        d.pop("rows")
        d["row_count"] = len(self.rows) if self.rows is not None else None
        return d


def find_vol_binary(candidates: Sequence[str] = ("vol", "volatility3")) -> str:
    for name in candidates:
        path = shutil.which(name)
        if path:
            return path
    return ""


def installed_vol_version() -> str:
    try:
        from importlib.metadata import version
        return version("volatility3")
    except Exception:
        return "unknown"


def image_fingerprint(image: Path) -> str:
    st = image.stat()
    return f"{image.resolve()}|{st.st_size}|{int(st.st_mtime)}"


_UNSUPPORTED_MARKERS = ("Unsatisfied requirement", "A translation layer requirement was not fulfilled",
                        "symbol_table_name", "Unable to validate the plugin requirements",
                        "version of Windows is not supported")


class VolRunner:
    def __init__(self, vol: str, image: Path, outdir: Path, *, jobs: int = 3,
                 timeout: int = 900, use_cache: bool = True, extra_vol_args: Sequence[str] = ()):
        self.vol = vol
        self.image = Path(image)
        self.outdir = Path(outdir)
        self.artifacts = self.outdir / "artifacts"
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.jobs = max(1, jobs)
        self.timeout = timeout
        self.use_cache = use_cache
        self.extra_vol_args = list(extra_vol_args)
        self.fingerprint = image_fingerprint(self.image)
        self.vol_version = installed_vol_version()
        self.results: Dict[str, PluginResult] = {}
        self._pool = ThreadPoolExecutor(max_workers=self.jobs)
        self._manifest_path = self.artifacts / "_manifest.json"
        self._manifest = self._load_manifest()
        if self.vol_version not in ("unknown", VOLATILITY_VERSION):
            log.warning("Volatility %s is installed; DeepProbe is tested against %s",
                        self.vol_version, VOLATILITY_VERSION)

    # -- manifest / cache ---------------------------------------------------
    def _load_manifest(self) -> dict:
        try:
            m = json.loads(self._manifest_path.read_text(encoding="utf-8"))
            if m.get("fingerprint") == self.fingerprint:
                return m
        except Exception:
            pass
        return {"fingerprint": self.fingerprint, "plugins": {}}

    def save_manifest(self) -> None:
        self._manifest.update({
            "fingerprint": self.fingerprint,
            "volatility_version": self.vol_version,
            "updated_utc": now_iso(),
            "plugins": {k: r.summary() for k, r in self.results.items()},
        })
        self._manifest_path.write_text(json.dumps(self._manifest, indent=2), encoding="utf-8")

    def _from_cache(self, name: str, args: Sequence[str]) -> Optional[PluginResult]:
        if not self.use_cache:
            return None
        key = job_key(name, args)
        entry = self._manifest.get("plugins", {}).get(key)
        if not entry or entry.get("status") not in ("ok", "cached"):
            return None
        path = self.artifacts / f"{artifact_stem(name, args)}.json"
        if not path.exists():
            return None
        try:
            rows = flatten(json.loads(path.read_text(encoding="utf-8")))
        except Exception:
            return None
        return PluginResult(key=key, plugin=name, args=list(args), status="cached", rows=rows,
                            artifact=path.name, finished_utc=now_iso())

    # -- execution ----------------------------------------------------------
    def _execute(self, name: str, args: Sequence[str], timeout: Optional[int],
                 out_dir: Optional[Path] = None, cache: bool = True) -> PluginResult:
        key = job_key(name, args)
        res = PluginResult(key=key, plugin=name, args=list(args))
        if name in UNAVAILABLE_PLUGINS:
            res.status, res.error = "skipped", UNAVAILABLE_PLUGINS[name]
            return res
        if name in NEEDS_ARGS and not any(a.startswith(NEEDS_ARGS[name]) for a in args):
            res.status, res.error = "skipped", f"needs {NEEDS_ARGS[name]}"
            return res
        cached = self._from_cache(name, args) if cache else None
        if cached:
            return cached

        print(f"[+] Running plugin: {key}", flush=True)
        out_opt = ["-o", str(out_dir)] if out_dir else []   # where --dump writes files
        cmd = [self.vol, "-q", "-r", "json", "-f", str(self.image), *self.extra_vol_args, *out_opt, name, *args]
        t0 = time.monotonic()
        try:
            proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, errors="replace", timeout=timeout or self.timeout)
        except subprocess.TimeoutExpired:
            res.status, res.error = "timeout", f"exceeded {timeout or self.timeout}s"
            res.seconds = time.monotonic() - t0
            return res
        except OSError as e:
            res.status, res.error = "failed", str(e)
            return res
        res.seconds = round(time.monotonic() - t0, 1)
        stem = artifact_stem(name, args)
        if proc.stderr.strip():
            (self.artifacts / f"{stem}.stderr.txt").write_text(proc.stderr, encoding="utf-8")

        if proc.returncode != 0:
            err = proc.stderr.strip().splitlines()
            tail = " | ".join(err[-3:]) if err else f"exit code {proc.returncode}"
            res.status = "unsupported" if any(m in proc.stderr for m in _UNSUPPORTED_MARKERS) else "failed"
            res.error = tail[:500]
            return res
        try:
            start = proc.stdout.find("[")
            raw = json.loads(proc.stdout[start:]) if start >= 0 else []
            res.rows = flatten(raw)
        except Exception as e:
            res.status, res.error = "failed", f"could not parse JSON output: {e}"
            return res
        (self.artifacts / f"{stem}.json").write_text(json.dumps(raw, indent=1), encoding="utf-8")
        write_csv(self.artifacts / f"{stem}.csv", [{k: v for k, v in r.items() if k != "__depth"}
                                                    for r in res.rows])
        res.status, res.artifact, res.finished_utc = "ok", f"{stem}.csv", now_iso()
        return res

    def submit(self, name: str, args: Sequence[str] = (), timeout: Optional[int] = None,
               out_dir: Optional[Path] = None, cache: bool = True) -> Future:
        return self._pool.submit(self._execute, canonical(name), list(args), timeout, out_dir, cache)

    def record(self, res: PluginResult) -> None:
        self.results[res.key] = res
        n = len(res.rows) if res.rows is not None else 0
        msg = f"[plugin] {res.key}: {res.status} ({n} rows, {res.seconds}s)"
        if res.error:
            msg += f" - {res.error}"
        print(msg, flush=True)

    def run_now(self, name: str, args: Sequence[str] = (), timeout: Optional[int] = None,
                out_dir: Optional[Path] = None, cache: bool = True) -> PluginResult:
        res = self.submit(name, args, timeout, out_dir, cache).result()
        self.record(res)
        return res

    def shutdown(self) -> None:
        self._pool.shutdown(wait=True, cancel_futures=True)
        self.save_manifest()
