"""
Guards against drift between DeepProbe and the installed Volatility 3:
  * every plugin named in detections.yaml exists
  * every fixture uses the plugin's real column names
Skipped when volatility3 is not installed.
"""

import re
from pathlib import Path

import pytest
import yaml

from deepprobe import VOLATILITY_VERSION
from deepprobe.vol import NEEDS_ARGS, UNAVAILABLE_PLUGINS, canonical
from scenarios import LINUX_COMPROMISED, WINDOWS_COMPROMISED

from conftest import ROOT

volatility3 = pytest.importorskip("volatility3")


def _plugin_names():
    from volatility3 import framework, plugins
    framework.require_interface_version(2, 0, 0)
    failures = framework.import_files(plugins, True)
    return set(framework.list_plugins())


def _resolves(name, available):
    return any(p == name or p.startswith(name + ".") for p in available)


def test_installed_version_matches_pin():
    from importlib.metadata import version
    assert version("volatility3") == VOLATILITY_VERSION


def test_every_configured_plugin_exists():
    available = _plugin_names()
    det = yaml.safe_load((ROOT / "detections.yaml").read_text())
    missing = []
    for os_key, prof in det["os_profiles"].items():
        for p in prof.get("plugins", []):
            name = canonical(p["name"])
            if name in UNAVAILABLE_PLUGINS or not _resolves(name, available):
                missing.append(f"{os_key}: {p['name']}")
    assert not missing, missing


def _columns(plugin: str):
    """Column names from the plugin's TreeGrid definition in the Volatility source."""
    base = Path(volatility3.__file__).parent / "framework" / "plugins"
    src_path = base / (plugin.replace(".", "/") + ".py")
    if not src_path.exists():
        return None
    src = src_path.read_text()
    cols = []
    for m in re.finditer(r"TreeGrid\(\s*(?:columns\s*=\s*)?\[(.*?)\]\s*,", src, re.S):
        cols = re.findall(r'\(\s*f?"([^"]+)"\s*,', m.group(1))
        if cols:
            break
    if not cols:
        cols = re.findall(r'^\s*\(\s*f?"([^"]+)"\s*,\s*(?:int|str|bool|format_hints\.\w+|datetime\.datetime|'
                          r'renderers\.\w+|objects\.\w+)', src, re.M)
    # f-string columns such as f"Offset{offsettype}" become patterns
    return {re.sub(r"\\\{[^}]*\\\}", ".*", re.escape(c)) for c in cols} or None


# Columns whose names Volatility builds at runtime (invisible to the source scan above),
# confirmed against real output.
DYNAMIC_COLUMNS = {"windows.malware.psxview": {r"Offset\(.*\)"}}


@pytest.mark.parametrize("scenario", [WINDOWS_COMPROMISED, LINUX_COMPROMISED])
def test_fixture_columns_match_volatility(scenario):
    problems = []
    for name, rows in scenario.items():
        plugin = name.split("__")[0]
        if plugin == "banners.Banners":
            plugin = "banners"
        cols = _columns(plugin)
        if cols is None:
            continue
        cols = cols | DYNAMIC_COLUMNS.get(plugin, set())
        for r in rows:
            extra = {k for k in set(r) - {"__children"} if not any(re.fullmatch(c, k) for c in cols)}
            if extra:
                problems.append(f"{name}: unknown columns {sorted(extra)}")
                break
    assert not problems, problems
