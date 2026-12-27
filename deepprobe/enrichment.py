"""
IP enrichment.

Offline by default: only local IOC lists are consulted, and nothing leaves the
machine.  With ``online=True`` DeepProbe also uses the abuse.ch feeds
(Feodo/SSLBL/ThreatFox), AbuseIPDB (if an API key is given) and ipinfo.io for
country/ISP.  Online mode sends every external IP seen in the image to those
services; only enable it when that is acceptable for the case.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .util import in_cidrs, is_external_ip, s

_FEEDS_FILE = Path(__file__).resolve().parent.parent / "feeds.yaml"
_DEFAULT_FEEDS = [  # used when feeds.yaml is missing
    {"name": "spamhaus_drop", "url": "https://www.spamhaus.org/drop/drop_v4.json", "weight": 10,
     "label": "Spamhaus DROP: network hijacked or run by criminals"},
    {"name": "feodo", "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv", "weight": 10,
     "label": "Feodo Tracker: botnet C2 server"},
    {"name": "threatfox", "type": "threatfox_api", "needs": "ABUSECH_AUTH_KEY", "weight": 8,
     "label": "ThreatFox: IOC reported for a malware family"},
]
_THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"   # Auth-Key required since 30 June 2025
_LOCAL_WEIGHT = 10
FEED_TTL = 6 * 3600
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_NET_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)\b")


def load_feed_config(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Enabled feeds from feeds.yaml (defaults when the file is missing or unreadable)."""
    path = Path(path or _FEEDS_FILE)
    feeds = _DEFAULT_FEEDS
    if path.exists():
        try:
            import yaml
            feeds = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("feeds") or []
        except Exception as e:
            print(f"[WARN] feeds.yaml unreadable ({e}); using built-in feeds", file=sys.stderr)
    return [f for f in feeds if f.get("name") and f.get("enabled", True) is not False]


def parse_feed(text: str) -> set:
    """IPs and CIDRs from a plain list, CSV, or JSON lines with a "cidr"/"ip" field."""
    out = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        for m in _NET_RE.finditer(line):
            v = m.group(1)
            try:
                ipaddress.ip_network(v, strict=False)
            except ValueError:
                continue
            out.add(v if "/" in v and not v.endswith("/32") else v.split("/")[0])
            break
    return out


def load_ioc_files(paths: Iterable[Path]) -> set:
    """Read IPs from text/CSV files (one per line or first column; '#' comments)."""
    ips = set()
    for p in paths:
        p = Path(p)
        files = sorted(p.glob("*.txt")) + sorted(p.glob("*.csv")) if p.is_dir() else [p]
        for f in files:
            try:
                for line in f.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    m = _IP_RE.search(line)
                    if m:
                        try:
                            ipaddress.ip_address(m.group(1))
                            ips.add(m.group(1))
                        except ValueError:
                            pass
            except OSError as e:
                print(f"[warn] could not read IOC file {f}: {e}", file=sys.stderr)
    return ips


class Enricher:
    def __init__(self, *, online: bool = False, api_key: str = "", ioc_paths: Iterable[Path] = (),
                 cache_path: Optional[Path] = None, abusech_key: str = "", feeds_file: Optional[Path] = None):
        self.online = online
        self.api_key = api_key
        self.abusech_key = abusech_key or os.environ.get("ABUSECH_AUTH_KEY", "")
        self.cache_path = cache_path
        self.config = {f["name"]: f for f in load_feed_config(feeds_file)} if online else {}
        self.feeds: Dict[str, set] = {"local": load_ioc_files(ioc_paths)}
        self.nets: Dict[str, list] = {}
        self.status: Dict[str, str] = {}
        self._cache: Dict[str, Dict[str, Any]] = {}
        self._svc_state: Dict[str, Dict[str, Any]] = {}
        if self.feeds["local"]:
            print(f"[i] Loaded {len(self.feeds['local'])} IPs from local IOC lists", flush=True)
        if online:
            self._load_online_feeds()
        self._index()

    def _index(self) -> None:
        """Split CIDR entries out of the IP sets for prefix matching."""
        for name, vals in list(self.feeds.items()):
            nets = [v for v in vals if "/" in v]
            if nets:
                self.feeds[name] = {v for v in vals if "/" not in v}
                self.nets[name] = [ipaddress.ip_network(v, strict=False) for v in nets]

    # -- online feeds ---------------------------------------------------------
    def _fetch(self, f: Dict[str, Any]) -> set:
        import requests
        if f.get("type") == "threatfox_api":
            r = requests.post(_THREATFOX_API, timeout=30, headers={"Auth-Key": self.abusech_key},
                              json={"query": "get_iocs", "days": 7})
            r.raise_for_status()
            data = r.json()
            if data.get("query_status") not in ("ok", "no_result"):
                raise ValueError(f"ThreatFox answered {data.get('query_status')!r}")
            return {m.group(1) for e in data.get("data") or [] if s(e.get("ioc_type")).startswith("ip")
                    for m in [_IP_RE.search(s(e.get("ioc") or e.get("ioc_value")))] if m}
        r = requests.get(f["url"], timeout=30, headers={"User-Agent": "DeepProbe memory forensics"})
        r.raise_for_status()
        return parse_feed(r.text)

    def _load_online_feeds(self) -> None:
        sig = sorted(self.config)
        if self.cache_path and self.cache_path.exists():
            try:
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if time.time() - float(data.get("timestamp", 0)) < FEED_TTL and data.get("config") == sig:
                    self.feeds.update({k: set(v) for k, v in data.get("feeds", {}).items()})
                    self.status = data.get("status", {})
                    print("[i] Using cached OSINT feeds", flush=True)
                    return
            except Exception:
                pass
        fetched = {}
        for name, f in self.config.items():
            need = f.get("needs")
            if need == "ABUSECH_AUTH_KEY" and not self.abusech_key or need and need != "ABUSECH_AUTH_KEY" \
                    and not os.environ.get(need):
                self.status[name] = f"skipped: needs {need}"
                print(f"[i] Feed {name} skipped: it needs {need} (see feeds.yaml)", flush=True)
                continue
            try:
                vals = self._fetch(f)
                fetched[name] = vals
                self.status[name] = f"{len(vals)} entries"
                if not vals:
                    print(f"[WARN] OSINT feed {name} returned no entries", file=sys.stderr)
            except Exception as e:
                self.status[name] = f"unavailable: {e.__class__.__name__}"
                print(f"[WARN] OSINT feed {name} unavailable: {e}", file=sys.stderr)
        print("[i] Reputation feeds: " + "; ".join(f"{k} {v}" for k, v in self.status.items()), flush=True)
        self.feeds.update(fetched)
        if fetched and self.cache_path:
            try:
                self.cache_path.parent.mkdir(parents=True, exist_ok=True)
                self.cache_path.write_text(json.dumps({"timestamp": time.time(), "config": sig, "status": self.status,
                                                       "feeds": {k: sorted(v) for k, v in fetched.items()}}))
            except OSError:
                pass

    # -- lookup ---------------------------------------------------------------
    # Per-IP services.  OTX and GreyNoise answer without a key (GreyNoise only a few times a
    # day); free keys raise the limits.  A service that fails or rate-limits is switched off for
    # the rest of the run, so a dead service never slows a scan down.
    _OTX = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"
    _GREYNOISE = "https://api.greynoise.io/v3/community/{ip}"

    def _service_ok(self, name: str) -> bool:
        return self._svc_state.setdefault(name, {"fails": 0, "off": ""})["off"] == ""

    def _service_failed(self, name: str, why: str, permanent: bool = False) -> None:
        st = self._svc_state.setdefault(name, {"fails": 0, "off": ""})
        st["fails"] += 1
        if permanent or st["fails"] >= 3:
            st["off"] = why
            print(f"[i] {name} lookups stopped for this scan: {why}", flush=True)

    def _otx(self, ip: str) -> Dict[str, Any]:
        import requests
        key = os.environ.get("OTX_API_KEY", "")
        r = requests.get(self._OTX.format(ip=ip), timeout=6,
                         headers={"X-OTX-API-KEY": key} if key else {})
        if r.status_code in (401, 403, 429):
            raise PermissionError(f"HTTP {r.status_code}")
        r.raise_for_status()
        d = r.json()
        pulses = (d.get("pulse_info") or {}).get("pulses") or []
        families = sorted({s(m.get("display_name") or m.get("id")) for p in pulses
                           for m in (p.get("malware_families") or []) if isinstance(m, dict)} - {""})
        return {"count": int((d.get("pulse_info") or {}).get("count") or len(pulses)),
                "allowlisted": bool(d.get("validation")), "families": families[:5],
                "country": d.get("country_code") or ""}

    def _greynoise(self, ip: str) -> Dict[str, Any]:
        import requests
        key = os.environ.get("GREYNOISE_API_KEY", "")
        r = requests.get(self._GREYNOISE.format(ip=ip), timeout=6, headers={"key": key} if key else {})
        if r.status_code == 404:
            return {"seen": False}
        if r.status_code in (401, 403, 429):
            raise PermissionError("daily limit reached" if r.status_code == 429 else f"HTTP {r.status_code}")
        r.raise_for_status()
        d = r.json()
        return {"seen": True, "classification": s(d.get("classification")), "riot": bool(d.get("riot")),
                "noise": bool(d.get("noise")), "name": s(d.get("name"))}

    def lookup(self, ip: str) -> Dict[str, Any]:
        if ip in self._cache:
            return self._cache[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            addr = None
        sources = [n for n, ips in self.feeds.items() if ip in ips]
        if addr is not None:
            sources += [n for n, nets in self.nets.items() if n not in sources and any(addr in net for net in nets)]
        weight = lambda n: _LOCAL_WEIGHT if n == "local" else int((self.config.get(n) or {}).get("weight", 5))
        score = sum(weight(n) for n in sources)
        labels = [s((self.config.get(n) or {}).get("label")) or "your local IOC list" for n in sources]
        info: Dict[str, Any] = {
            "country": "N/A", "isp": "N/A", "osint_score": score,
            "enrichment": "online" if self.online else "offline (local IOC lists only)",
        }
        benign = ""
        if self.online:
            if self._service_ok("otx"):
                try:
                    o = self._otx(ip)
                    info["otx_pulses"] = o["count"]
                    if o["country"]:
                        info["country"] = o["country"]
                    if o["allowlisted"]:
                        benign = "on OTX's allowlist of known-good addresses"
                    elif o["count"]:
                        # Crowd-sourced: several reports make it suspicious, never malicious on its own.
                        pts = 5 if o["count"] >= 3 else 2
                        score += pts
                        sources.append("otx")
                        fam = f" ({', '.join(o['families'])})" if o["families"] else ""
                        labels.append(f"AlienVault OTX: reported in {o['count']} community pulse(s){fam}")
                except PermissionError as e:
                    self._service_failed("otx", str(e), permanent=True)
                except Exception as e:
                    self._service_failed("otx", e.__class__.__name__)
            if self._service_ok("greynoise"):
                try:
                    g = self._greynoise(ip)
                    if g.get("seen"):
                        info["greynoise"] = g["classification"] or ("business service" if g["riot"] else "")
                        if g["riot"] or g["classification"] == "benign":
                            benign = f"GreyNoise: {'known business service' if g['riot'] else 'benign scanner'}" \
                                     + (f" ({g['name']})" if g["name"] and g["name"] != "unknown" else "")
                        elif g["classification"] == "malicious":
                            score += 6
                            sources.append("greynoise")
                            labels.append("GreyNoise: classified malicious (seen attacking or scanning maliciously)")
                        elif g["noise"]:
                            score += 1
                            labels.append("GreyNoise: scanning the internet (intent unknown)")
                except PermissionError as e:
                    self._service_failed("greynoise", str(e) + ("" if os.environ.get("GREYNOISE_API_KEY") else
                                                                "; a free GreyNoise key raises the limit"),
                                         permanent=True)
                except Exception as e:
                    self._service_failed("greynoise", e.__class__.__name__)

        rep = "Malicious" if score >= 10 else "Suspicious" if score >= 4 else "Unknown"
        if benign and score < 10:
            rep = "Benign"
            labels.append(benign)
        info.update(osint_score=score, osint_sources=", ".join(sources) or "none",
                    osint_labels="; ".join(x for x in labels if x), reputation=rep)
        if self.online:
            self._abuseipdb_or_geo(ip, info, score, benign)
        self._cache[ip] = info
        return info

    def _abuseipdb_or_geo(self, ip: str, info: Dict[str, Any], score: int, benign: str) -> None:
        import requests
        if self.api_key and self._service_ok("abuseipdb"):
            try:
                r = requests.get("https://api.abuseipdb.com/api/v2/check", timeout=5,
                                 headers={"Key": self.api_key, "Accept": "application/json"},
                                 params={"ipAddress": ip, "maxAgeInDays": 90})
                r.raise_for_status()
                d = r.json().get("data", {})
                conf = int(d.get("abuseConfidenceScore") or 0)
                info.update(country=d.get("countryCode") or info["country"], isp=d.get("isp") or "N/A",
                            abuse_confidence=conf, abuse_reports=d.get("totalReports", 0))
                if conf > 60 or score >= 10:
                    info["reputation"] = "Malicious"
                elif conf > 20 or score >= 4:
                    info["reputation"] = "Suspicious"
                elif score == 0 and not benign:
                    info["reputation"] = "Clean"
                return
            except Exception as e:
                self._service_failed("abuseipdb", e.__class__.__name__)
                print(f"[WARN] AbuseIPDB lookup failed for {ip}: {e}", file=sys.stderr)
        if info["country"] in ("", "N/A") or info["isp"] == "N/A":
            try:
                r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=4)
                if r.status_code == 200:
                    d = r.json()
                    info.update(country=d.get("country") or info["country"], isp=d.get("org", "N/A"))
            except Exception:
                pass


def network_enrichment(conns: List[dict], rules: List[dict], baseline: Dict[str, Any],
                       enricher: Enricher) -> List[dict]:
    """Evaluate the ``network_enrichment`` rules' field/value logic against enriched IPs."""
    allow = (baseline.get("network") or {}).get("allow_cidrs", []) or []
    ips = sorted({c["faddr"] for c in conns if is_external_ip(c["faddr"]) and not in_cidrs(c["faddr"], allow)})
    enriched = {ip: enricher.lookup(ip) for ip in ips}
    findings = []
    for rule in rules:
        evidence = []
        for ip, data in enriched.items():
            reasons = []
            for logic in rule.get("logic", []) or []:
                ok = True
                for crit in logic.get("match", []) or []:
                    field, value, op = crit.get("field"), crit.get("value"), crit.get("operator", "==")
                    have = data.get(field)
                    if have is None:
                        ok = False
                        break
                    try:
                        if op == "==" and str(have).lower() != str(value).lower():
                            ok = False
                        elif op == "<" and not float(have) < float(value):
                            ok = False
                        elif op == ">" and not float(have) > float(value):
                            ok = False
                    except ValueError:
                        ok = False
                    if not ok:
                        break
                if ok:
                    reasons = [f"{c.get('field')} = {data.get(c.get('field'))}" for c in logic.get("match", [])]
                    break
            if not reasons:
                continue
            related = [c for c in conns if c["faddr"] == ip]
            pids = sorted({c["pid"] for c in related if c["pid"]})
            owners = sorted({c["owner"] for c in related if c["owner"]})
            evidence.append({"pid": pids[0] if len(pids) == 1 else ", ".join(pids), "owner": ", ".join(owners),
                             "ip": ip, "country": data.get("country"), "isp": data.get("isp"),
                             "reputation": data.get("reputation"), "sources": data.get("osint_sources"),
                             "meaning": data.get("osint_labels", ""), "notes": "; ".join(reasons)})
        if evidence:
            findings.append({"id": rule["id"], "title": rule.get("title", rule["id"]),
                             "narrative": rule.get("narrative", ""), "mitre": rule.get("mitre", []),
                             "weight": int(rule.get("weight", 1)), "evidence": evidence})
    return findings
