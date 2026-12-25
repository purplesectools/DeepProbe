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

_FEED_URLS = {
    "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    "sslbl": "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
    # abuse.ch requires a free Auth-Key for ThreatFox since 30 June 2025 (https://auth.abuse.ch/).
    "threatfox": "https://threatfox-api.abuse.ch/api/v1/",
}
_FEED_SCORES = {"feodo": 10, "sslbl": 8, "threatfox": 8, "local": 10}
FEED_TTL = 6 * 3600
_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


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
                 cache_path: Optional[Path] = None, abusech_key: str = ""):
        self.online = online
        self.api_key = api_key
        self.abusech_key = abusech_key or os.environ.get("ABUSECH_AUTH_KEY", "")
        self.cache_path = cache_path
        self.feeds: Dict[str, set] = {"local": load_ioc_files(ioc_paths)}
        if self.feeds["local"]:
            print(f"[i] Loaded {len(self.feeds['local'])} IPs from local IOC lists", flush=True)
        if online:
            self._load_online_feeds()

    # -- online feeds ---------------------------------------------------------
    def _load_online_feeds(self) -> None:
        if self.cache_path and self.cache_path.exists():
            try:
                data = json.loads(self.cache_path.read_text(encoding="utf-8"))
                if time.time() - float(data.get("timestamp", 0)) < FEED_TTL:
                    self.feeds.update({k: set(v) for k, v in data.get("feeds", {}).items()})
                    print("[i] Using cached OSINT feeds", flush=True)
                    return
            except Exception:
                pass
        import requests
        fetched = {}
        for name in ("feodo", "sslbl"):
            try:
                r = requests.get(_FEED_URLS[name], timeout=15)
                r.raise_for_status()
                fetched[name] = {m.group(1) for line in r.text.splitlines()
                                 if line and not line.startswith("#") for m in [_IP_RE.search(line)] if m}
            except Exception as e:
                print(f"[WARN] OSINT feed {name} unavailable: {e}", file=sys.stderr)
        if not self.abusech_key:
            print("[i] ThreatFox skipped: it needs a free abuse.ch Auth-Key (https://auth.abuse.ch/); add it in "
                  "Settings or set ABUSECH_AUTH_KEY. Feodo Tracker and SSLBL were still checked.", flush=True)
        else:
            try:
                r = requests.post(_FEED_URLS["threatfox"], timeout=30, headers={"Auth-Key": self.abusech_key},
                                  json={"query": "get_iocs", "days": 7})
                r.raise_for_status()
                data = r.json()
                if data.get("query_status") not in ("ok", "no_result"):
                    raise ValueError(f"ThreatFox answered {data.get('query_status')!r}")
                ips = set()
                for entry in data.get("data") or []:
                    m = _IP_RE.search(s(entry.get("ioc") or entry.get("ioc_value")))
                    if m and s(entry.get("ioc_type")).startswith("ip"):
                        ips.add(m.group(1))
                fetched["threatfox"] = ips
            except Exception as e:
                print(f"[WARN] OSINT feed threatfox unavailable: {e}", file=sys.stderr)
        self.feeds.update(fetched)
        if fetched and self.cache_path:
            try:
                self.cache_path.parent.mkdir(parents=True, exist_ok=True)
                self.cache_path.write_text(json.dumps({"timestamp": time.time(),
                                                       "feeds": {k: sorted(v) for k, v in fetched.items()}}))
            except OSError:
                pass

    # -- lookup ---------------------------------------------------------------
    def lookup(self, ip: str) -> Dict[str, Any]:
        sources = [n for n, ips in self.feeds.items() if ip in ips]
        score = sum(_FEED_SCORES.get(n, 5) for n in sources)
        info: Dict[str, Any] = {
            "country": "N/A", "isp": "N/A", "osint_score": score,
            "osint_sources": ", ".join(sources) or "none",
            "reputation": "Malicious" if score >= 10 else "Suspicious" if score >= 5 else "Unknown",
            "enrichment": "online" if self.online else "offline (local IOC lists only)",
        }
        if not self.online:
            return info
        import requests
        if self.api_key:
            try:
                r = requests.get("https://api.abuseipdb.com/api/v2/check", timeout=5,
                                 headers={"Key": self.api_key, "Accept": "application/json"},
                                 params={"ipAddress": ip, "maxAgeInDays": 90})
                r.raise_for_status()
                d = r.json().get("data", {})
                conf = int(d.get("abuseConfidenceScore") or 0)
                info.update(country=d.get("countryCode") or "N/A", isp=d.get("isp") or "N/A",
                            abuse_confidence=conf, abuse_reports=d.get("totalReports", 0))
                if conf > 60 or score >= 10:
                    info["reputation"] = "Malicious"
                elif conf > 20 or score >= 5:
                    info["reputation"] = "Suspicious"
                elif score == 0:
                    info["reputation"] = "Clean"
                return info
            except Exception as e:
                print(f"[WARN] AbuseIPDB lookup failed for {ip}: {e}", file=sys.stderr)
        try:
            r = requests.get(f"https://ipinfo.io/{ip}/json", timeout=4)
            if r.status_code == 200:
                d = r.json()
                info.update(country=d.get("country", "N/A"), isp=d.get("org", "N/A"))
        except Exception:
            pass
        return info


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
                             "notes": "; ".join(reasons)})
        if evidence:
            findings.append({"id": rule["id"], "title": rule.get("title", rule["id"]),
                             "narrative": rule.get("narrative", ""), "mitre": rule.get("mitre", []),
                             "weight": int(rule.get("weight", 1)), "evidence": evidence})
    return findings
