"""
Detection-engine registry.

Each engine is a function ``fn(ctx, params) -> list[evidence dict]`` registered
under a name used by ``engine:`` in detections.yaml.  An engine declares the
plugins it needs per OS.  The runner starts an engine as soon as its inputs are
finished, and records why an engine did not run, so "no findings" can never hide
"never ran".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

from ..util import s

EngineFn = Callable[["Ctx", Dict[str, Any]], List[Dict[str, Any]]]


@dataclass
class Engine:
    name: str
    fn: EngineFn
    # os -> list of requirement groups; each group is "a|b" meaning any of a, b
    requires: Dict[str, List[str]] = field(default_factory=dict)
    # optional: os, params -> list of (plugin, args) extra jobs (e.g. printkey --key …)
    jobs: Optional[Callable[[str, Dict[str, Any]], List[tuple]]] = None
    oses: Sequence[str] = ("windows", "linux", "macos")

    def needs(self, os_key: str) -> List[List[str]]:
        groups = self.requires.get(os_key, self.requires.get("*", []))
        return [g.split("|") for g in groups]


REGISTRY: Dict[str, Engine] = {}


def engine(name: str, requires: Dict[str, List[str]] | None = None, jobs=None,
           oses: Sequence[str] = ("windows", "linux", "macos")):
    def deco(fn: EngineFn) -> EngineFn:
        if name in REGISTRY:
            raise RuntimeError(f"engine {name!r} registered twice")
        REGISTRY[name] = Engine(name, fn, requires or {}, jobs, oses)
        return fn
    return deco


class Ctx:
    """What an engine sees: plugin rows, baseline, OS, and shared lookups."""

    def __init__(self, os_key: str, results: Dict[str, Any], baseline: Dict[str, Any]):
        self.os = os_key
        self._results = results          # job key -> PluginResult
        self.baseline = baseline or {}
        self._cache: Dict[str, Any] = {}

    def rows(self, *names: str) -> List[dict]:
        """Rows of the first plugin in ``names`` that ran successfully."""
        from ..vol import canonical
        for n in names:
            r = self._results.get(canonical(n))
            if r is not None and r.ok:
                return r.rows or []
        return []

    def job_rows(self, key: str) -> List[dict]:
        r = self._results.get(key)
        return (r.rows or []) if r is not None and r.ok else []

    def available(self, *names: str) -> tuple:
        """Which of ``names`` have finished successfully (used to key memoised tables)."""
        from ..vol import canonical
        return tuple(n for n in names if (r := self._results.get(canonical(n))) is not None and r.ok)

    def memo(self, key: str, fn: Callable[[], Any], inputs: tuple = ()) -> Any:
        """Cache fn() per key, rebuilding when more input plugins have finished."""
        cached = self._cache.get(key)
        if cached is None or cached[0] != inputs:
            self._cache[key] = (inputs, fn())
        return self._cache[key][1]

    # Baseline lookups -------------------------------------------------------
    def bl(self, dotted: str, default=None):
        cur: Any = self.baseline
        for part in dotted.split("."):
            if not isinstance(cur, dict):
                return default
            cur = cur.get(part)
        return default if cur is None else cur


def load_all() -> Dict[str, Engine]:
    # Importing the modules registers the engines.
    from . import extended, network, patterns, unix, windows  # noqa: F401
    return REGISTRY


def validate_rules(profiles: Dict[str, Any]) -> List[str]:
    """Return a list of problems: rules whose engine is unknown, etc."""
    load_all()
    problems = []
    for os_key, prof in (profiles or {}).items():
        for rule in prof.get("detections", []) or []:
            if not rule.get("enabled", True):
                continue
            eng = rule.get("engine")
            if eng in ("correlated_findings", "network_enrichment"):
                continue
            if eng not in REGISTRY:
                problems.append(f"{os_key}: rule {rule.get('id')!r} uses unknown engine {eng!r}")
            elif os_key not in REGISTRY[eng].oses:
                problems.append(f"{os_key}: engine {eng!r} does not support this OS "
                                f"(rule {rule.get('id')!r})")
    return problems


def pid_of(ev: Dict[str, Any]) -> str:
    """Normalised PID of an evidence item ('' when it has none)."""
    for key in ("pid", "Pid", "requestor_pid"):
        t = s(ev.get(key))
        if t and t not in ("N/A", "None") and t.isdigit():
            return t
    return ""
