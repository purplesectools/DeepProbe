"""Engine unit tests on Volatility 3 v2.28-shaped rows (see scenarios.py)."""

import re

import pytest
import yaml

from deepprobe.engines import Ctx, REGISTRY, load_all
from deepprobe.engines.common import processes
from deepprobe.util import compile_regex_list, name_matches
from deepprobe.vol import PluginResult, canonical, flatten
from scenarios import LINUX_COMPROMISED, WINDOWS_COMPROMISED, row

from conftest import ROOT

load_all()
DET = yaml.safe_load((ROOT / "detections.yaml").read_text())
BASE = yaml.safe_load((ROOT / "baseline.yaml").read_text())


def _slug(args):
    return re.sub(r"[^A-Za-z0-9]+", "_", " ".join(a for a in args if not a.startswith("--"))).strip("_")


def _extra_job_keys(os_key):
    """fixture name (plugin__slug) -> real job key, for engines with extra jobs (printkey --key ...)."""
    from deepprobe.vol import job_key
    out = {}
    for r in DET["os_profiles"][os_key]["detections"]:
        eng = REGISTRY.get(r.get("engine"))
        if eng and eng.jobs:
            for plugin, args in eng.jobs(os_key, r.get("params") or {}):
                out[f"{plugin}__{_slug(args)}"] = job_key(plugin, args)
    return out


def ctx_for(scenario, os_key="windows", baseline=None):
    extra = _extra_job_keys(os_key)
    results = {}
    for name, rows in scenario.items():
        key = extra.get(name, name) if "__" in name else canonical(name)
        results[key] = PluginResult(key=key, plugin=name, status="ok", rows=flatten(rows))
    return Ctx(os_key, results, BASE if baseline is None else baseline)


def rule(rid, os_key="windows"):
    return next(r for r in DET["os_profiles"][os_key]["detections"] if r["id"] == rid)


def run(rid, scenario=WINDOWS_COMPROMISED, os_key="windows"):
    r = rule(rid, os_key)
    return REGISTRY[r["engine"]].fn(ctx_for(scenario, os_key), r.get("params") or {})


def pids(ev):
    return sorted({str(e.get("pid")) for e in ev})


# -- the original bugs, one test each ----------------------------------------

def test_malfind_parses_v3_rows_and_flags_pe_header():
    # svchost 3000: MZ in private RWX memory and a thread starts inside -> injected image, reported once.
    inj = run("injected_code_executing")
    assert pids(inj) == ["3000"]
    mz = inj[0]
    assert mz["Protection"] == "PAGE_EXECUTE_READWRITE" and mz["PEHeader"] is True and mz["Start"] == "0x1c0000"
    assert "TID 3004" in mz["ThreadsStartingHere"] and mz["Assessment"] == "injected_pe_executing"
    # powershell 2100: code but no thread -> suspicious; chrome's empty region -> context, not injection.
    assert pids(run("malfind_injection")) == ["2100"]
    ctx_ev = run("executable_memory_context")
    assert pids(ctx_ev) == ["4000"] and ctx_ev[0]["Assessment"] == "empty_executable_allocation"
    # The thread inside the injected region is not reported again as a separate finding.
    assert run("threads_start_outside_module") == []


def test_handles_lsass_uses_access_bits_and_ignores_av():
    ev = run("handles_lsass_access")
    assert pids(ev) == ["3100"]                      # MsMpEng (AV) and explorer (query only) ignored
    assert "PROCESS_VM_READ" in ev[0]["Rights"] and ev[0]["target_name"] == "lsass.exe"


def test_handles_dangerous_access_catches_thread_set_context():
    ev = run("handles_dangerous_access")
    assert any(e["HandleType"] == "Thread" and "THREAD_SET_CONTEXT" in e["Rights"] for e in ev)


def test_no_inline_flag_regex_crash():
    # The old engine used '(?i)' mid-pattern, which raises on Python 3.11+.
    r = dict(rule("handles_lsass_access"))
    r["params"] = dict(r["params"], access_regex="(?i)(PROCESS_VM_READ)", target_process_regex="(?i)^lsass\\.exe$")
    REGISTRY["handles_dangerous_access"].fn(ctx_for(WINDOWS_COMPROMISED), r["params"])


def test_process_name_patterns_match_real_names():
    assert name_matches("WmiPrvSE.exe", ["wmiprvse.exe"])
    assert name_matches("svchost.exe", ["system", "svchost.exe"])
    assert name_matches("SearchProtocol", ["searchprotocolhost.exe"])     # 14-char EPROCESS truncation


def test_wmi_spawn_fires():
    ev = run("wmi_suspicious_spawn")
    assert pids(ev) == ["2100"] and ev[0]["parent_name"] == "WmiPrvSE.exe"


def test_lateral_and_exfil_allowlists_apply():
    assert run("lateral_movement_ports") == []        # svchost -> 10.0.0.5:135 is allowlisted
    assert run("exfil_connections") == []             # chrome with 6 HTTPS sockets is allowlisted


def test_token_privilege_enabled_not_default():
    ev = run("token_impersonation")
    assert pids(ev) == ["3100"] and ev[0]["privilege"] == "SeDebugPrivilege"


def test_cmdline_reads_args_column():
    ev = run("suspicious_cmdline_args")
    assert "2100" in pids(ev) and "2200" in pids(ev)


def test_exec_from_tmp_uses_dlllist_path():
    assert pids(run("exec_from_tmp")) == ["3000", "3100"]


def test_ldr_unlinked_ignores_own_exe():
    ev = run("ldr_unlinked_module")
    paths = [e["MappedPath"] for e in ev]
    assert r"\Users\bob\AppData\Local\Temp\inj.dll" in paths
    assert r"\Windows\explorer.exe" not in paths


def test_psxview_ignores_exited_processes():
    assert pids(run("psxview_hidden")) == ["3300"]


def test_path_patterns_are_regexes_not_escaped_literals():
    rx = compile_regex_list(["\\\\users\\\\[^\\\\]+\\\\downloads\\\\"])
    assert rx.search(r"C:\Users\bob\Downloads\mimi.exe")


def test_lolbins_and_credential_dump():
    lol = {e["lolbin"] for e in run("lolbin_enhanced")}
    assert {"certutil_download_decode", "powershell_encoded"} <= lol
    cred = run("lsass_credential_dump")
    assert "3100" in pids(cred) and any("lsass.dmp" in e.get("Path", "") for e in cred)


def test_amsi_and_etw():
    assert "2100" in pids(run("amsi_bypass"))
    etw = run("etw_patching")
    assert any(e.get("function") == "EtwEventWrite" for e in etw) and "3200" in pids(etw)


def test_persistence_engines():
    assert [e["ServiceName"] for e in run("services_suspicious")] == ["updsvc"]
    assert [e["TaskName"] for e in run("scheduled_tasks_suspicious")] == ["Updater"]
    run_keys = run("registry_run_key_persistence")
    assert run_keys and "upd.exe" in run_keys[0]["Decoded"]


def test_kernel_engines():
    assert len(run("ssdt_hooks_suspicious")) == 1
    cb = run("kernel_callbacks_suspicious")                                                # WdFilter not flagged
    assert [(e["Assessment"], e["Source"]) for e in cb] == [("outside_modules", "kernel list walk")]
    assert cb[0]["OwnerModule"] == "none found"
    assert [e["Module"] for e in run("modules_hidden_vs_modscan")] == ["rk.sys"]


def test_iat_rule_disabled_because_plugin_reports_slot_addresses():
    assert rule("iat_redirection")["enabled"] is False


def test_masquerading_svchost_from_temp():
    ev = run("verinfo_mismatch")
    assert pids(ev) == ["3000"]


def test_files_and_archives():
    assert [e["Path"] for e in run("archive_staging")] == [r"\Users\bob\Desktop\loot.zip"]
    files = [e["Path"] for e in run("filescan_suspicious_names")]
    assert r"\Windows\System32\kernel32.dll" not in files


def test_network_engines():
    assert pids(run("suspicious_port_activity")) == ["3000"]
    assert "2100" in pids(run("netscan_beacon_like"))
    conn = run("suspicious_connection")
    assert {e["ForeignAddr"] for e in conn} == {"198.51.100.7", "203.0.113.9"}


def test_unknown_process_respects_truncation_and_baseline():
    names = {e["name"] for e in run("unknown_process_name")}
    assert "mimi.exe" in names and "svchost.exe" not in names and "lsass.exe" not in names


# -- Linux -----------------------------------------------------------------------

def test_linux_engines():
    assert pids(run("linux_hidden_process", LINUX_COMPROMISED, "linux")) == ["1400"]
    assert len(run("linux_syscall_hooks", LINUX_COMPROMISED, "linux")) == 1
    assert [e["Module"] for e in run("linux_unsigned_module", LINUX_COMPROMISED, "linux")] == ["diamorphine"]
    assert pids(run("linux_ldpreload", LINUX_COMPROMISED, "linux")) == ["1337"]
    assert pids(run("exec_from_tmp", LINUX_COMPROMISED, "linux")) == ["1337"]
    assert run("linux_cron_persistence", LINUX_COMPROMISED, "linux")
    assert run("bash_history_suspicious", LINUX_COMPROMISED, "linux")
    assert [e["ForeignAddr"] for e in run("suspicious_port_activity", LINUX_COMPROMISED, "linux")] == ["198.51.100.7"]


def test_processes_table_windows_paths():
    procs = processes(ctx_for(WINDOWS_COMPROMISED))
    assert procs["3000"]["path"].endswith(r"Temp\svchost.exe")
    assert procs["2100"]["cmdline"].startswith("powershell.exe -nop")


def test_envars_secret_grouped_and_console_history():
    ev = run("envars_secrets")
    assert len(ev) == 1 and ev[0]["Variable"] == "RAR password" and ev[0]["process_count"] == 2
    assert [e["command"] for e in run("console_command_history")] == ["env"]


def test_ransomware_indicators():
    ev = run("ransomware_indicators")
    kinds = {e["indicator"].split(" (")[0] for e in ev}
    assert {"ransomware file extension", "ransom note / decryptor file", "shadow copy / backup destruction"} <= kinds
    assert "3200" in pids(ev)


def test_lateral_ignores_self_connection():
    from scenarios import row
    sc = dict(WINDOWS_COMPROMISED)
    sc["windows.netscan"] = [row(Offset=1, Proto="TCPv6", LocalAddr="fe80::1", LocalPort=49176, ForeignAddr="fe80::1",
                                 ForeignPort=445, State="ESTABLISHED", PID=None, Owner=None, Created=None)]
    assert run("lateral_movement_ports", sc) == []


def test_exec_from_tmp_ignores_memory_capture_tool():
    from scenarios import row, _ps
    sc = dict(WINDOWS_COMPROMISED)
    sc["windows.pslist"] = [_ps(4084, 1500, "DumpIt.exe", 20)]
    sc["windows.dlllist"] = [row(PID=4084, Process="DumpIt.exe", Base=0x400000, Size=0x1000, Name="DumpIt.exe",
                                 Path=r"C:\Users\Jaffa\Desktop\DumpIt.exe", LoadCount=None, LoadTime=None,
                                 **{"File output": "Disabled"})]
    sc["windows.cmdline"] = []
    assert run("exec_from_tmp", sc) == []
