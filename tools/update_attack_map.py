"""
Build attack/software_techniques.json from MITRE ATT&CK (Enterprise) STIX data.

    python tools/update_attack_map.py                      # download the latest release from GitHub
    python tools/update_attack_map.py enterprise-attack.json   # convert a file you downloaded yourself

The output maps every ATT&CK malware/tool entry to the techniques MITRE documents for it.
DeepProbe uses it offline to list software whose documented techniques overlap the ones a
scan observed.  Your own families go in attack/custom_map.yaml, which this script never touches.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from deepprobe.attack_map import ATTACK_URL as URL, convert  # noqa: E402

OUT = Path(__file__).resolve().parent.parent / "attack" / "software_techniques.json"


def main() -> int:
    if len(sys.argv) > 1:
        bundle = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    else:
        print(f"Downloading {URL} ...")
        with urllib.request.urlopen(URL, timeout=120) as resp:
            bundle = json.load(resp)
    data = convert(bundle)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    print(f"Wrote {OUT} - ATT&CK {data['attack_version']}, {len(data['software'])} software entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
