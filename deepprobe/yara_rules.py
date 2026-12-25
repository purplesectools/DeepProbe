"""
Download a curated YARA rule set into rules/.

Default: the YARA Forge "core" package (https://github.com/YARAHQ/yara-forge), about
5,000 high-accuracy rules collected from public repositories, rebuilt weekly.  Each
rule keeps its author's licence and reference in its metadata.  The rules are not
shipped with DeepProbe; this downloads them on request.
"""

from __future__ import annotations

import io
import os
import threading
import time
import zipfile
from pathlib import Path
from typing import Dict, List

PACKAGES = {
    "core": "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
    "extended": "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-extended.zip",
    "full": "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip",
}


def fetch(rules_dir: Path, package: str = "core", timeout: int = 120) -> Dict[str, object]:
    """Download and unpack one YARA Forge package as rules/yara-forge-<package>.yar; check it compiles."""
    import requests
    url = PACKAGES[package]
    r = requests.get(url, timeout=timeout)
    r.raise_for_status()
    with zipfile.ZipFile(io.BytesIO(r.content)) as z:
        members = [m for m in z.namelist() if m.endswith(".yar")]
        if not members:
            raise ValueError("no .yar file in the downloaded package")
        data = z.read(members[0])
    rules_dir.mkdir(parents=True, exist_ok=True)
    target = rules_dir / f"yara-forge-{package}.yar"
    tmp = target.with_suffix(".tmp")
    tmp.write_bytes(data)
    count = data.count(b"\nrule ") + data.count(b"\nprivate rule ")
    try:
        import yara
        yara.compile(filepath=str(tmp))
        checked = "compiles with yara-python"
    except ImportError:
        checked = "not compile-checked (yara-python missing)"
    except Exception as e:
        tmp.unlink(missing_ok=True)
        raise ValueError(f"downloaded rules failed to compile: {e}")
    tmp.replace(target)
    return {"file": str(target), "rules": count, "bytes": len(data), "check": checked, "url": url}


def installed(rules_dir: Path) -> List[Dict[str, object]]:
    """YARA Forge packages present in rules/, with their age."""
    out = []
    for pkg in PACKAGES:
        f = rules_dir / f"yara-forge-{pkg}.yar"
        if f.exists():
            age = (time.time() - f.stat().st_mtime) / 86400
            out.append({"package": pkg, "file": f, "age_days": round(age, 1),
                        "updated": time.strftime("%Y-%m-%d", time.gmtime(f.stat().st_mtime))})
    return out


def refresh(rules_dir: Path, max_age_days: float = 7) -> List[str]:
    """
    Re-download every YARA Forge package already in rules/ that is older than max_age_days.
    Only packages the user chose to download are refreshed; nothing is fetched otherwise.
    Off when DEEPPROBE_OFFLINE or DEEPPROBE_NO_YARA_UPDATE is set.  Never raises.
    """
    if os.environ.get("DEEPPROBE_OFFLINE") or os.environ.get("DEEPPROBE_NO_YARA_UPDATE"):
        return []
    done = []
    for p in installed(rules_dir):
        if p["age_days"] < max_age_days:
            continue
        try:
            res = fetch(rules_dir, str(p["package"]))
            done.append(f"{p['package']}: {res['rules']} rules")
        except Exception as e:  # keep the old rules; a failed refresh must not affect a scan
            done.append(f"{p['package']}: refresh failed ({e.__class__.__name__}), keeping the copy from {p['updated']}")
    return done


def refresh_in_background(rules_dir: Path, max_age_days: float = 7) -> threading.Thread:
    t = threading.Thread(target=refresh, args=(rules_dir, max_age_days), daemon=True, name="yara-refresh")
    t.start()
    return t
