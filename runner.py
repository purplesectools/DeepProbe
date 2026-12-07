#!/usr/bin/env python3
"""
DeepProbe analysis runner (command-line entry point).

    python runner.py --image memory/host.raw --case host1 --outdir out/host1

The implementation lives in the ``deepprobe`` package; run ``python runner.py -h``
for all options.  Tested with Volatility 3 v2.28.2 and Python 3.10+.
"""

import sys

from deepprobe.cli import main

if __name__ == "__main__":
    sys.exit(main())
