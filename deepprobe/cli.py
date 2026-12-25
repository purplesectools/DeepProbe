"""
DeepProbe command-line runner.

    python runner.py --image memory/host.raw --case host1 --outdir out/host1

Flow: validate config -> detect OS -> run plugins in parallel -> run each engine
as soon as its inputs are ready -> enrichment -> correlation -> scoring ->
timeline -> reports.  Every plugin and every rule gets a recorded status in
run_summary.json, so a silent miss is always visible.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from concurrent.futures import as_completed
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml

from . import VOLATILITY_VERSION, __version__
from .correlation import (CONFIDENCE_MULTIPLIER, band_for, best_confidence, correlate, layer_coverage,
                          same_file, score_findings, system_wide)
from . import attack_ids
from .narrative import explain, narrative_text
from .osdetect import os_label
from .identity import annotate_identity
from .engines import REGISTRY, Ctx, load_all, validate_rules
from .engines.common import net_rows, processes
from .enrichment import Enricher, network_enrichment
from .osdetect import detect_os
from .report import generate_pdf_report, render_html
from .timeline import build_timeline, stamp_findings, write_timeline
from .util import now_iso
from .verdict import annotate, decide
from .iocs import extract as extract_iocs, to_csv as iocs_to_csv
from .vol import UNAVAILABLE_PLUGINS, PluginResult, VolRunner, canonical, find_vol_binary, job_key

BASE_DIR = Path(__file__).resolve().parent.parent
SYSTEM_WIDE_WEIGHTS = {2: 10, 3: 15, 4: 15}


def parse_args(argv=None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(description="DeepProbe memory-forensics triage (Volatility 3)")
    ap.add_argument("--image", required=True, help="memory image path")
    ap.add_argument("--case", default="case1")
    ap.add_argument("--detections", default=str(BASE_DIR / "detections.yaml"))
    ap.add_argument("--baseline", default=str(BASE_DIR / "baseline.yaml"))
    ap.add_argument("--outdir", default="out")
    ap.add_argument("--os", default="", choices=["", "windows", "linux", "macos", "mac"],
                    help="skip OS detection")
    ap.add_argument("--jobs", type=int, default=int(os.environ.get("DEEPPROBE_JOBS", "3")),
                    help="plugins to run in parallel (each is a separate vol process; ~1-2 GB RAM each)")
    ap.add_argument("--timeout", type=int, default=900, help="per-plugin timeout in seconds")
    ap.add_argument("--no-cache", action="store_true", help="re-run plugins even if cached results exist")
    ap.add_argument("--offline", action="store_true",
                    help="no online IP reputation lookups; only local IOC lists (also: DEEPPROBE_OFFLINE=1)")
    ap.add_argument("--online-enrichment", action="store_true",
                    help="kept for compatibility: online lookups are now the default")
    ap.add_argument("--api-key", default="", help="AbuseIPDB key for IP reputation (online mode)")
    ap.add_argument("--ioc-file", action="append", default=[],
                    help="local IP blocklist file or folder (repeatable); iocs/ is used by default")
    ap.add_argument("--strings-file", default="", help="strings output for windows.strings IOC matching")
    ap.add_argument("--vol-arg", action="append", default=[],
                    help="extra argument passed to vol before the plugin name (repeatable), e.g. --vol-arg=--offline")
    ap.add_argument("--no-payload-analysis", action="store_true",
                    help="skip dumping and analysing suspicious process memory (memmap --dump)")
    ap.add_argument("--payload-max-pids", type=int, default=3, help="processes to dump for payload analysis")
    ap.add_argument("--keep-dumps", action="store_true", help="keep full process dumps after payload analysis")
    ap.add_argument("--yara-scan-memory", action="store_true",
                    default=os.environ.get("DEEPPROBE_YARA_SCAN_MEMORY", "") == "1",
                    help="scan all process memory with the YARA rules in rules/ (slow on large images)")
    ap.add_argument("--yara-rules", default=str(BASE_DIR / "rules"), help="folder of .yar/.yara files")
    ap.add_argument("--learn-baseline", default="", metavar="OUT.yaml",
                    help="treat the image as known-clean and write a baseline that suppresses what fired")
    args = ap.parse_args(argv)
    # IP reputation is checked online by default (only IP addresses are sent); --offline turns it off.
    args.online_enrichment = not (args.offline or os.environ.get("DEEPPROBE_OFFLINE"))
    return args


def load_yaml(path: str) -> Dict[str, Any]:
    p = Path(path)
    if not p.exists():
        print(f"Error: config file not found: {p}", file=sys.stderr)
        sys.exit(1)
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


# ---------------------------------------------------------------------------

def plan_jobs(profile: Dict[str, Any], rules: List[dict], os_key: str) -> List[Tuple[str, tuple]]:
    """Profile plugins (in priority order) + anything an enabled engine needs + engine extra jobs."""
    jobs: List[Tuple[str, tuple]] = []
    seen = set()

    def add(name: str, args: tuple = ()):
        k = job_key(canonical(name), args)
        if k not in seen:
            seen.add(k)
            jobs.append((canonical(name), tuple(args)))

    for p in profile.get("plugins", []) or []:
        add(p["name"])
    for rule in rules:
        eng = REGISTRY.get(rule.get("engine", ""))
        if not eng:
            continue
        for group in eng.needs(os_key):
            if not any(job_key(canonical(a)) in seen for a in group):
                add(group[0])
        if eng.jobs:
            for name, args in eng.jobs(os_key, rule.get("params") or {}):
                add(name, tuple(args))
    return jobs


def requirement_state(rule: dict, os_key: str, results: Dict[str, PluginResult],
                      planned: set) -> Tuple[str, str]:
    """
    'ready', 'waiting' or 'unavailable' (+ reason) for a rule's engine.

    For an "a|b" group the engine waits until every planned alternative has
    finished (engines may combine them), and needs at least one to succeed.
    """
    eng = REGISTRY[rule["engine"]]
    missing = []
    for group in eng.needs(os_key):
        names = [canonical(a) for a in group if canonical(a) in planned or canonical(a) in results] or \
                [canonical(group[0])]
        rs = [results.get(n) for n in names]
        if any(r is None for r in rs):
            return "waiting", ""
        if not any(r.ok for r in rs):
            missing.append(" / ".join(f"{n} ({r.status})" for n, r in zip(names, rs)))
    if eng.jobs:
        for name, args in eng.jobs(os_key, rule.get("params") or {}):
            if job_key(canonical(name), args) not in results:
                return "waiting", ""
    if missing:
        return "unavailable", "input plugins did not run: " + "; ".join(missing)
    return "ready", ""


def run_engine(rule: dict, ctx: Ctx) -> Tuple[List[dict], str]:
    try:
        ev = REGISTRY[rule["engine"]].fn(ctx, rule.get("params") or {}) or []
        return ev, ""
    except Exception as e:  # an engine bug must not kill the run, but must be visible
        traceback.print_exc(file=sys.stderr)
        return [], f"engine error: {e.__class__.__name__}: {e}"


def _valid_mitre(ids):
    """Only IDs that resolve to a current ATT&CK technique/tactic; with no local map, keep them as given."""
    valid, unknown = attack_ids.validate(ids)
    if unknown and not attack_ids.name("T1055"):
        return list(ids)          # ATT&CK map missing: do not silently drop everything
    return valid


def _dedupe_evidence(fid: str, evidence: List[dict]) -> List[dict]:
    """Drop exact duplicate evidence records and give each remaining record a stable evidence_id."""
    out, seen = [], set()
    for e in evidence:
        key = json.dumps(e, sort_keys=True, default=str) if isinstance(e, dict) else str(e)
        if key in seen:
            continue
        seen.add(key)
        if isinstance(e, dict):
            e = dict(e, evidence_id=f"{fid}#{len(out) + 1}")
        out.append(e)
    return out


def compile_yara_for_vol(rules_dir: Path, out_dir: Path) -> Tuple[str, str]:
    """
    Compile every .yar/.yara file in ``rules_dir`` into one file for Volatility's
    --yara-compiled-file, with the YARA library Volatility itself will load
    (yara-x when installed, otherwise yara-python).  Returns (path, status).
    """
    files = sorted(list(rules_dir.glob("*.yar")) + list(rules_dir.glob("*.yara"))) if rules_dir.exists() else []
    if not files:
        return "", f"no YARA rules in {rules_dir}"
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / "yara_rules.compiled"
    try:
        from volatility3.framework.plugins import yarascan
        use_x = bool(getattr(yarascan, "USE_YARA_X", False))
    except Exception:
        use_x = False
    try:
        if use_x:
            import yara_x
            comp = yara_x.Compiler()
            for f in files:
                comp.new_namespace(f.stem)
                comp.add_source(f.read_text(encoding="utf-8", errors="replace"))
            with open(target, "wb") as fh:
                comp.build().serialize_into(fh)
            return str(target.resolve()), f"{len(files)} rule file(s) compiled with yara-x"
        import yara
        yara.compile(filepaths={f.stem: str(f) for f in files}).save(str(target))
        return str(target.resolve()), f"{len(files)} rule file(s) compiled with yara-python"
    except ImportError:
        return "", "no YARA library installed (pip install yara-python)"
    except Exception as e:
        return "", f"YARA rules failed to compile: {e}"


def make_finding(rule: dict, evidence: List[dict]) -> dict:
    mitre = _valid_mitre(rule.get("mitre", []))
    # Engines that know which technique each record shows (behaviour patterns) narrow the
    # mapping to the techniques actually observed.
    seen = [e.get("technique") for e in evidence if isinstance(e, dict) and e.get("technique")]
    if seen:
        mitre = [t for t in dict.fromkeys(_valid_mitre(seen))]
    f = {"id": rule["id"], "title": rule.get("title", rule["id"]), "mitre": mitre,
         "weight": int(rule.get("weight", 1)), "evidence": _dedupe_evidence(rule["id"], evidence)}
    if rule.get("max_contribution") is not None:
        f["max_contribution"] = int(rule["max_contribution"])
    if rule.get("narrative"):
        f["narrative"] = rule["narrative"]
    return f


# ---------------------------------------------------------------------------

def analyse(args: argparse.Namespace) -> Dict[str, Any]:
    det = load_yaml(args.detections)
    base = load_yaml(args.baseline)

    load_all()
    problems = validate_rules(det.get("os_profiles", {}))
    if problems:
        print("Configuration errors in detections.yaml:", file=sys.stderr)
        for p in problems:
            print("  - " + p, file=sys.stderr)
        sys.exit(2)

    vol = find_vol_binary(det.get("volatility", {}).get("v3_binaries", ["vol", "volatility3"]))
    if not vol:
        print("Volatility 3 ('vol') not found on PATH. Install volatility3==" + VOLATILITY_VERSION, file=sys.stderr)
        sys.exit(3)

    image = Path(args.image)
    if not image.exists():
        print(f"Error: memory image not found: {image}", file=sys.stderr)
        sys.exit(1)
    from .imageformat import sniff
    fmt = sniff(image)
    if not fmt.supported:
        print(f"Error: {image.name} is a {fmt.label}, which Volatility 3 cannot read. {fmt.advice}", file=sys.stderr)
        sys.exit(5)
    print(f"[i] Image format: {fmt.label}" + (f" ({' '.join(fmt.notes)})" if fmt.notes else ""), flush=True)

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    runner = VolRunner(vol, image, outdir, jobs=args.jobs, timeout=args.timeout,
                       use_cache=not args.no_cache, extra_vol_args=args.vol_arg)
    print(f"[i] DeepProbe {__version__} | Volatility {runner.vol_version} | jobs={runner.jobs} "
          f"timeout={args.timeout}s | enrichment={'ONLINE' if args.online_enrichment else 'offline'}", flush=True)

    # Refresh the public MITRE ATT&CK software map while plugins run (no case data is sent).
    from .attack_map import update_in_background
    attack_thread = update_in_background()

    os_key, os_details = detect_os(runner, args.os)
    if not os_key:
        runner.shutdown()
        print("Could not identify the OS of this image (windows.info and banners both failed). "
              "Re-run with --os windows|linux|macos.", file=sys.stderr)
        sys.exit(4)
    print(f"[i] Detected OS profile: {os_key} ({os_details.get('method')})", flush=True)

    profile = det.get("os_profiles", {}).get(os_key) or {}
    rules = [r for r in profile.get("detections", []) or [] if r.get("enabled", True)]
    opt_in_skipped: Dict[str, str] = {}
    # Keep downloaded YARA Forge packages current (weekly).  Done before compiling so this scan
    # uses the newest rules; bounded so an unreachable GitHub never delays a scan by more than 60 s.
    from .yara_rules import refresh_in_background
    yara_rules_dir = Path(getattr(args, "yara_rules", BASE_DIR / "rules"))
    refresh_in_background(yara_rules_dir).join(timeout=60)
    yara_compiled = ""
    if getattr(args, "yara_scan_memory", False) and any(r.get("engine") == "yara_memory_scan" for r in rules):
        yara_compiled, ystatus = compile_yara_for_vol(Path(getattr(args, "yara_rules", BASE_DIR / "rules")),
                                                      outdir / "artifacts")
        print(f"[i] YARA memory scan: {ystatus}", flush=True)
        if not yara_compiled:
            opt_in_skipped["yara_memory_scan"] = ystatus
    for r in rules:
        if args.strings_file and r.get("engine") == "strings_ioc_match":
            r.setdefault("params", {})["_strings_file"] = args.strings_file
        if yara_compiled and r.get("engine") == "yara_memory_scan":
            r.setdefault("params", {})["_yara_compiled"] = yara_compiled
    if not args.strings_file:
        opt_in_skipped.setdefault("strings_ioc_match", "not requested (needs --strings-file)")
    if not yara_compiled:
        opt_in_skipped.setdefault("yara_memory_scan", "not requested (enable 'YARA scan all process memory' "
                                                      "or --yara-scan-memory)")
    skipped_rules = [r for r in rules if r.get("engine") in opt_in_skipped]
    rules = [r for r in rules if r.get("engine") not in opt_in_skipped]
    engine_rules = [r for r in rules if r.get("engine") in REGISTRY]
    enrich_rules = [r for r in rules if r.get("engine") == "network_enrichment"]
    corr_rules = [r for r in rules if r.get("engine") == "correlated_findings"]
    rule_order = {r["id"]: i for i, r in enumerate(profile.get("detections", []) or [])}

    ctx = Ctx(os_key, runner.results, base)
    findings: List[dict] = []
    engine_status: Dict[str, dict] = {}
    for r in profile.get("detections", []) or []:
        if not r.get("enabled", True):
            engine_status[r["id"]] = {"status": "disabled"}
    for r in skipped_rules:
        engine_status[r["id"]] = {"status": "skipped", "reason": opt_in_skipped[r["engine"]]}

    pending = list(engine_rules)
    planned: set = set()

    def run_ready(final: bool = False) -> None:
        for rule in list(pending):
            state, reason = requirement_state(rule, os_key, runner.results, planned)
            if state == "waiting" and not final:
                continue
            pending.remove(rule)
            if state == "unavailable" or state == "waiting":
                engine_status[rule["id"]] = {"status": "skipped", "reason": reason or "inputs never finished"}
                print(f"[i] Skipped detection engine: {rule['id']} - {reason}", flush=True)
                continue
            print(f"[i] Running detection engine: {rule['id']}", flush=True)
            ev, err = run_engine(rule, ctx)
            if err:
                engine_status[rule["id"]] = {"status": "error", "reason": err}
                continue
            engine_status[rule["id"]] = {"status": "ran", "evidence": len(ev)}
            if ev:
                findings.append(make_finding(rule, ev))
                print(f"[finding] {rule['id']}: {len(ev)} evidence item(s), weight {rule.get('weight')}", flush=True)

    # Jobs that already ran during OS detection are not repeated.
    jobs = [(n, a) for n, a in plan_jobs(profile, engine_rules, os_key) if job_key(n, a) not in runner.results]
    for n, _ in jobs:
        if n in UNAVAILABLE_PLUGINS:
            print(f"[i] Plugin {n} skipped: {UNAVAILABLE_PLUGINS[n]}", flush=True)
    planned.update(job_key(n, a) for n, a in jobs)
    print(f"[i] Planned {len(jobs)} plugin jobs", flush=True)
    futures = {runner.submit(n, a): (n, a) for n, a in jobs}
    run_ready()
    _enricher: List[Any] = []

    def get_enricher() -> Enricher:
        """One Enricher per run (feeds are downloaded once), created on first use."""
        if not _enricher:
            ioc_paths = [Path(p) for p in args.ioc_file] or ([BASE_DIR / "iocs"] if (BASE_DIR / "iocs").exists() else [])
            _enricher.append(Enricher(online=args.online_enrichment, api_key=args.api_key, ioc_paths=ioc_paths,
                                      cache_path=outdir.parent / ".osint_feed_cache.json"))
        return _enricher[0]

    try:
        for fut in as_completed(futures):
            runner.record(fut.result())
            run_ready()
        run_ready(final=True)

        # -- payload follow-up: dump suspicious processes, extract and inspect flagged regions --
        payload_status: Dict[str, Any] = {"status": "not run"}
        if os_key == "windows" and not args.no_payload_analysis:
            from .engines.windows import memory_index
            from .payload import run as run_payload
            print("[i] Payload analysis of suspicious process memory...", flush=True)
            try:
                new, payload_status = run_payload(runner, findings, memory_index(ctx).region_at, BASE_DIR,
                                                  get_enricher().feeds.get("local", set()),
                                                  max_pids=args.payload_max_pids, keep_dumps=args.keep_dumps,
                                                  enricher=get_enricher())
                payload_status["status"] = "ran"
                for f in new:
                    findings.append(f)
                    engine_status[f["id"]] = {"status": "ran", "evidence": len(f["evidence"])}
                    print(f"[finding] {f['id']}: {len(f['evidence'])} evidence item(s)", flush=True)
            except Exception as e:   # follow-up must never lose the main results
                traceback.print_exc(file=sys.stderr)
                payload_status = {"status": "error", "error": f"{e.__class__.__name__}: {e}"}
        elif args.no_payload_analysis:
            payload_status = {"status": "disabled by --no-payload-analysis"}
    finally:
        runner.shutdown()

    # -- enrichment -----------------------------------------------------------
    if enrich_rules:
        enricher = get_enricher()
        print("[i] Running network enrichment engine...", flush=True)
        net_findings = network_enrichment(net_rows(ctx), enrich_rules, base, enricher)
        for f in net_findings:
            findings.append(f)
            print(f"[finding] {f['id']}: {len(f['evidence'])} evidence item(s)", flush=True)
        net_sources = [k for k, r in runner.results.items()
                       if k.split(" ")[0] in ("windows.netscan", "windows.netstat", "linux.sockstat", "linux.netstat",
                                              "mac.netstat") and r.ok]
        for r in enrich_rules:
            if not net_sources:
                # Enrichment of zero connections is not an assessment of the network layer.
                engine_status[r["id"]] = {"status": "skipped", "reason": "no network plugin succeeded "
                                          "(e.g. windows.netscan does not support this Windows version)"}
                continue
            engine_status[r["id"]] = {"status": "ran", "mode": "online" if args.online_enrichment else "offline",
                                      "evidence": sum(len(f["evidence"]) for f in net_findings if f["id"] == r["id"])}

    findings.sort(key=lambda f: rule_order.get(f["id"], 10_000))
    stamp_findings(findings, ctx)

    # -- correlation ------------------------------------------------------------
    print("[i] Starting correlation analysis...", flush=True)
    annotate_identity(findings, ctx)
    annotate(findings)               # evidence tiers are needed by the multi-layer check
    from .attack_mapping import map_finding
    for f in findings:
        if not any(isinstance(e, dict) and e.get("evidence_id") for e in f.get("evidence", []) or []):
            f["evidence"] = _dedupe_evidence(f["id"], f.get("evidence", []) or [])
        f["mitre"] = attack_ids.techniques_only(f.get("mitre", [])) or [] if attack_ids.name("T1055") else f.get("mitre", [])
        f["attack_mappings"] = map_finding(f)
    mappings_of = {f["id"]: f["attack_mappings"] for f in findings}
    ppid = {pid: p.get("ppid", "") for pid, p in processes(ctx).items()}
    base_findings = list(findings)
    mitre_of = {f["id"]: f.get("mitre", []) for f in base_findings}

    def corr_finding(fid: str, title: str, weight: int, conf: str, chains: list, description: str = "") -> dict:
        members = sorted({c["finding_id"] for ch in chains for c in ch["correlated_findings"]})
        behavioural = {c["finding_id"] for ch in chains for c in ch["correlated_findings"]
                       if c.get("role") != "contextual"}
        f = {"id": fid, "title": title,
             # techniques only from behavioural member findings, and only IDs that resolve in ATT&CK
             "mitre": attack_ids.techniques_only(sorted({t for m in behavioural for t in mitre_of.get(m, [])})),
             "base_weight": weight, "weight": max(1, round(weight * CONFIDENCE_MULTIPLIER[conf])),
             "confidence": conf, "correlated_chains": chains, "member_findings": members,
             "time_utc": min((c.get("time_utc", "unknown") for ch in chains
                              for c in ch["correlated_findings"]), default="unknown")}
        if description:
            f["rule_description"] = description
        f["attack_mappings"] = [dict(m, basis=m["basis"] + " (via linked finding)")
                                for mid in sorted(behavioural) for m in mappings_of.get(mid, [])]
        f["explanation"] = explain(f)
        f["narrative"] = narrative_text(f)
        return f

    for rule in corr_rules:
        chains = correlate(base_findings, (rule.get("params") or {}).get("correlation_pairs", []), ppid)
        if not chains:
            engine_status[rule["id"]] = {"status": "ran", "evidence": 0}
            continue
        conf = best_confidence(chains)
        title = rule.get("title", rule["id"])
        if conf == "weak":
            # a pattern name like "Active Discovery + Staging" would overstate a co-presence
            title = "Co-present, not linked: " + title.replace("Linked indicators ", "").strip("() ")
        findings.append(corr_finding(rule["id"], title, int(rule.get("weight", 15)),
                                     conf, chains, rule.get("narrative", "")))
        engine_status[rule["id"]] = {"status": "ran", "evidence": len(chains), "confidence": conf}
        print(f"[finding] {rule['id']}: {len(chains)} chain(s), confidence {conf}", flush=True)
    print("[i] Finished correlation analysis.", flush=True)

    sf = same_file(base_findings)
    if sf:
        findings.append(corr_finding("correlation_same_file", "Same file in several independent records", 10,
                                     "medium", sf, "One executable path appears in different artifact types "
                                     "(autostart entries, execution caches, file objects, processes)."))
        print(f"[finding] correlation_same_file: {len(sf)} file(s)", flush=True)

    sw = system_wide(base_findings)
    if sw:
        n_layers = len(sw[0]["layers_involved"])
        f = corr_finding("correlation_system_wide", "Multi-layer suspicious activity",
                         SYSTEM_WIDE_WEIGHTS.get(n_layers, 15), "system_wide", sw)
        f["correlation_type"] = "system_wide"
        f["explanation"] = explain(f)
        f["narrative"] = narrative_text(f)
        findings.append(f)

    # -- scoring ----------------------------------------------------------------
    bands = (base.get("report") or {}).get("severity_bands") or det.get("scoring", {}).get("severity_bands", [])
    total_bands = det.get("scoring", {}).get("total_bands") or bands
    score = score_findings(findings)       # dependency-aware: see correlation.score_findings
    for f in findings:
        f["severity"] = band_for(int(f.get("weight", 0)), bands)

    # A score of 0 is only meaningful if the rules actually ran.  When most could not
    # (typically missing symbol tables), say so instead of implying the image is clean.
    evaluated = [r for r in engine_rules if engine_status.get(r["id"], {}).get("status") == "ran"]
    coverage_ratio = len(evaluated) / len(engine_rules) if engine_rules else 1.0
    hints = []
    errors = " ".join(r.error for r in runner.results.values())
    symbol_failures = sum(1 for r in runner.results.values() if "symbol_table_name" in r.error)
    if symbol_failures >= max(3, len(runner.results) // 2):
        hints.append("Volatility could not find symbol tables for this kernel. Windows symbols are downloaded "
                     "from Microsoft on first use (needs internet or a pre-filled cache); Linux/macOS need an "
                     "ISF file for this exact kernel build (see github.com/Abyss-W4tcher/volatility3-symbols).")
    if os_details.get("profile_warning"):
        hints.insert(0, os_details["profile_warning"])
    score_band = band_for(score, total_bands)

    # The verdict comes from the strongest evidence (deepprobe/verdict.py); the score is secondary.
    verdict = decide(findings, coverage_ratio)
    band = verdict["level"]
    layers = layer_coverage(findings, engine_status)
    try:
        from .attack_map import similar, update_status
        attack_thread.join(timeout=30)      # usually finished long before; never blocks the report for long
        technique_overlap = similar(findings)
        technique_overlap["map_status"] = update_status()
    except Exception as e:
        technique_overlap = {"note": f"technique comparison failed: {e}", "matches": []}
    limitations = []
    for key, lay in layers.items():
        if lay["status"] == "unavailable":
            limitations.append(f"{lay['name']} analysis unavailable: {lay['unavailable_reason'] or 'its checks could not run'}. "
                               f"This does not mean there was no {lay['name'].lower()} activity.")
        elif lay["status"] == "not assessed":
            limitations.append(f"{lay['name']} layer not assessed: no checks exist for this OS.")
    verdict["limitations"] = limitations

    # -- outputs ----------------------------------------------------------------
    with (outdir / "findings.jsonl").open("w", encoding="utf-8") as fh:
        for f in findings:
            fh.write(json.dumps(f, ensure_ascii=False, default=str) + "\n")
    corr = [f for f in findings if f["id"].startswith("correlation_")]
    (outdir / "correlated_findings.json").write_text(json.dumps(corr, indent=2, ensure_ascii=False, default=str),
                                                    encoding="utf-8")
    (outdir / "iocs.csv").write_text(iocs_to_csv(extract_iocs(findings)), encoding="utf-8")
    timeline, after_acq = build_timeline(ctx, with_excluded=True)
    write_timeline(timeline, outdir / "timeline.csv")

    plugin_status = {k: r.summary() for k, r in runner.results.items()}
    summary = {
        "case": args.case, "image": str(image), "generated_utc": now_iso(), "deepprobe_version": __version__,
        "volatility_version": runner.vol_version, "os": os_key, "os_details": os_details,
        "os_label": os_label(os_key, os_details), "layers": layers, "limitations": limitations,
        "technique_overlap": technique_overlap,
        "scoring_method": ("Dependency-aware: strongest findings first; a finding resting on memory regions "
                           "already counted adds only its new share; correlations add weight x confidence x 0.5 "
                           "as corroboration. See each finding's score_contribution."),
        "score": score, "score_band": score_band, "band": band, "verdict": verdict,
        "finding_count": len(findings), "timeline_events": len(timeline),
        "timeline_excluded_after_acquisition": len(after_acq),
        "enrichment": "online" if args.online_enrichment else "offline",
        "rules_evaluated_ratio": round(coverage_ratio, 2), "hints": hints, "payload_analysis": payload_status,
        "plugins": plugin_status, "rules": engine_status,
        "coverage": {
            "plugins_ok": sum(1 for r in runner.results.values() if r.ok),
            "plugins_failed": sorted(k for k, r in runner.results.items() if r.status in ("failed", "timeout",
                                                                                           "unsupported")),
            "rules_skipped": sorted(k for k, v in engine_status.items() if v["status"] in ("skipped", "error")),
        },
    }
    (outdir / "run_summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    from .timeline import read_timeline
    (outdir / "report.html").write_text(render_html(args.case, summary["os_label"], score, band, findings, det, base,
                                                    verdict, summary, read_timeline(outdir / "timeline.csv")),
                                        encoding="utf-8")
    generate_pdf_report(out_path=outdir / "report.pdf", case=args.case, profile=summary["os_label"], score_sum=score,
                        band=band,
                        findings=findings, detections_config=det, artifacts_dir=outdir / "artifacts",
                        verdict=verdict, summary=summary)

    print("\n=== SUMMARY ===")
    print(f"Verdict: {band} - {verdict['decision']}")
    for d in verdict["drivers"]:
        print(f"  because: {d['title']}" + (f" [{d['who']}]" if d["who"] else ""))
    c = verdict["counts"]
    print(f"Evidence: {c['confirmed']} confirmed, {c['suspicious']} suspicious, {c['context']} context  "
          f"(risk score {score}, {score_band} on the score scale)")
    print(f"Plugins OK: {summary['coverage']['plugins_ok']}/{len(runner.results)}; "
          f"failed/unsupported: {', '.join(summary['coverage']['plugins_failed']) or 'none'}")
    if summary["coverage"]["rules_skipped"]:
        print(f"Rules not evaluated: {', '.join(summary['coverage']['rules_skipped'])}")
    for h in hints:
        print(f"[hint] {h}")
    for lim in limitations:
        print(f"[limit] {lim}")
    print(f"Findings JSONL: {outdir / 'findings.jsonl'}")
    print(f"IOCs (CSV): {outdir / 'iocs.csv'}")
    print(f"HTML report: {outdir / 'report.html'}")
    return {"findings": findings, "summary": summary, "baseline": base, "os": os_key}


def main(argv=None) -> int:
    args = parse_args(argv)
    result = analyse(args)
    if args.learn_baseline:
        from .baseline_learn import learn
        learn(result, Path(args.learn_baseline))
    return 0


if __name__ == "__main__":
    sys.exit(main())
