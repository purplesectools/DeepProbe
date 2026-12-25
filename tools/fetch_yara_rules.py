#!/usr/bin/env python3
"""Download the YARA Forge rule set into rules/:  python tools/fetch_yara_rules.py [core|extended|full]"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from deepprobe.yara_rules import PACKAGES, fetch  # noqa: E402

if __name__ == "__main__":
    pkg = sys.argv[1] if len(sys.argv) > 1 else "core"
    if pkg not in PACKAGES:
        sys.exit(f"package must be one of {', '.join(PACKAGES)}")
    res = fetch(ROOT / "rules", pkg)
    print(f"{res['rules']} rules -> {res['file']} ({res['check']})")
