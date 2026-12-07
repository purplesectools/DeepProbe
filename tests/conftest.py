from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

FAKEVOL_DIR = Path(__file__).resolve().parent / "fakevol"


def write_fixtures(directory: Path, scenario: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    for plugin, rows in scenario.items():
        if isinstance(rows, (bytes, bytearray)):          # raw files, e.g. dump_pid3000.bin for memmap --dump
            (directory / plugin).write_bytes(rows)
            continue
        (directory / f"{plugin}.json").write_text(json.dumps(rows), encoding="utf-8")
    return directory


@pytest.fixture
def run_deepprobe(tmp_path):
    """Run runner.py end to end against the fake vol; returns (outdir, run_summary, findings, stdout)."""
    fake = FAKEVOL_DIR / "vol"
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    def _run(scenario: dict, *extra: str, case: str = "case", env_extra: dict | None = None):
        fixtures = write_fixtures(tmp_path / f"fixtures_{case}", scenario)
        image = tmp_path / "memory.raw"
        if not image.exists():
            image.write_bytes(b"\0" * 1024)
        outdir = tmp_path / "out" / case
        env = dict(os.environ, FAKEVOL_FIXTURES=str(fixtures), DEEPPROBE_NO_ATTACK_UPDATE="1", DEEPPROBE_OFFLINE="1",
                   PATH=str(FAKEVOL_DIR) + os.pathsep + os.environ.get("PATH", ""), **(env_extra or {}))
        proc = subprocess.run([sys.executable, str(ROOT / "runner.py"), "--image", str(image), "--case", case,
                               "--outdir", str(outdir), "--jobs", "4", *extra],
                              capture_output=True, text=True, env=env, cwd=ROOT, timeout=300)
        assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-3000:]
        summary = json.loads((outdir / "run_summary.json").read_text())
        findings = {}
        for line in (outdir / "findings.jsonl").read_text().splitlines():
            f = json.loads(line)
            findings[f["id"]] = f
        return outdir, summary, findings, proc.stdout, fixtures

    return _run
