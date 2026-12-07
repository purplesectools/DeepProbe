"""
Regression tests for forensic accuracy (Cridex benchmark review, tests A-J) and payload follow-up.

Each test pins a behaviour that was wrong or missing before: a null thread address read as
code execution, executable memory read as injection, unknown callback ownership read as a
rootkit, narratives naming techniques nothing observed, Shimcache times read as run times,
the same memory region scored several times, a missing network plugin read as "no network
activity", identity and behaviour mixed up, and a wrong --os silently accepted.
"""

from __future__ import annotations

from scenarios import WINDOWS_COMPROMISED, row, ts
from test_engines import ctx_for, rule

from deepprobe.correlation import layer_coverage, score_findings
from deepprobe.engines import REGISTRY
from deepprobe.memory import MemoryIndex, Region, assess_region, region_evidence
from deepprobe.narrative import explain, narrative_text
from deepprobe.timeline import build_timeline
from deepprobe.verdict import decide


def _hexrow(data: bytes) -> str:
    return " ".join(f"{b:02x}" for b in data[:64])


def _vad(pid, start, end, prot="PAGE_EXECUTE_READWRITE", private=1, file=None, proc="x.exe", tag="VadS"):
    return row(PID=pid, Process=proc, **{"Start VPN": start, "End VPN": end}, Protection=prot, Tag=tag,
               PrivateMemory=private, File=file, CommitCharge=1, Offset=0, Parent=0)


def _mf(pid, start, end, head: bytes, prot="PAGE_EXECUTE_READWRITE", private=1, proc="x.exe"):
    return row(PID=pid, Process=proc, **{"Start VPN": start, "End VPN": end}, Protection=prot, Tag="VadS",
               PrivateMemory=private, CommitCharge=1, Hexdump=_hexrow(head), Disasm="", Notes=None)


def _th(pid, tid, addr, proc="x.exe", note="Thread start address is in a non-image VAD"):
    return row(PID=pid, Process=proc, TID=tid, Address=addr, Context="Start", Note=note, **{"VAD Path": None})


# --- A: null / impossible thread start address -----------------------------------------------

def test_A_null_thread_address_is_unavailable_not_injection():
    idx = MemoryIndex([_vad(368, 0x10000, 0x20000)], [],
                      [_th(368, 372, 0x0), _th(368, 388, 0xE98), _th(368, 390, 0x30000)])
    cls = {t["tid"]: t["class"] for t in idx.threads.values()}
    assert cls == {"372": "null", "388": "invalid_low", "390": "unmapped"}
    scenario = {"windows.malware.suspicious_threads": [_th(368, 372, 0x0, "smss.exe"), _th(368, 372, 0x0, "smss.exe",
                                                                                          "duplicate note")],
                "windows.vadinfo": [], "windows.malware.malfind": []}
    ctx = ctx_for(scenario)
    assert REGISTRY["threads_start_outside_module"].fn(ctx, {}) == []
    unavailable = REGISTRY["thread_start_unavailable"].fn(ctx, {})
    assert len(unavailable) == 1 and unavailable[0]["AddressClass"] == "null"   # two notes merged into one thread
    assert "no evidence of code execution" in unavailable[0]["Meaning"]


def test_A_valid_outside_module_thread_stays_suspicious():
    scenario = {"windows.vadinfo": [_vad(500, 0x400000, 0x40FFFF)], "windows.malware.malfind": [],
                "windows.malware.suspicious_threads": [_th(500, 504, 0x401234)]}
    ev = REGISTRY["threads_start_outside_module"].fn(ctx_for(scenario), {})
    assert len(ev) == 1 and ev[0]["AddressClass"] == "private_executable" and ev[0]["region"] == "500:0x400000"


# --- B / C: executable memory vs confirmed injection ----------------------------------------

def test_B_executable_memory_alone_is_not_confirmed():
    code = Region("1", "a.exe", 0x1000000, 0x1000FFF, "PAGE_EXECUTE_READWRITE", "VadS", True,
                  head=b"\x55\x8b\xec\x83\xec\x10" + b"\x90" * 58, malfind=True)
    empty = Region("1", "a.exe", 0x2000000, 0x2000FFF, "PAGE_EXECUTE_READWRITE", "VadS", True,
                   head=b"\x00" * 60 + b"\x25\x00\x01\x00", malfind=True)
    heap = Region("1", "csrss.exe", 0x7F6F0000, 0x7F7EFFFF, "PAGE_EXECUTE_READWRITE", "Vad", False,
                  head=b"\xc8\x00\x00\x00\x91\x01\x00\x00\xff\xee\xff\xee" + b"\x00" * 52, malfind=True)
    assert assess_region(code) == "executable_private_code"
    assert assess_region(empty) == "empty_executable_allocation"
    assert assess_region(heap) == "heap_segment"
    ev = region_evidence(code)
    for k in ("Start", "End", "Protection", "VadTag", "Memory", "PEHeader", "ZeroBytes", "Why", "Confidence"):
        assert k in ev


def test_C_injected_pe_with_running_threads_is_confirmed_and_drives_verdict():
    mz = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 48
    scenario = {
        "windows.vadinfo": [_vad(1484, 0x1460000, 0x1480FFF, proc="explorer.exe"),
                            _vad(1640, 0x3D0000, 0x3F0FFF, proc="reader_sl.exe")],
        "windows.malware.malfind": [_mf(1484, 0x1460000, 0x1480FFF, mz, proc="explorer.exe"),
                                    _mf(1640, 0x3D0000, 0x3F0FFF, mz, proc="reader_sl.exe")],
        "windows.malware.suspicious_threads": [
            _th(1484, 1444, 0x1468680, "explorer.exe"), _th(1484, 1452, 0x1465AD0, "explorer.exe"),
            _th(1640, 1448, 0x3D8680, "reader_sl.exe"), _th(1640, 1332, 0x3D5AD0, "reader_sl.exe")],
    }
    ctx = ctx_for(scenario)
    inj = REGISTRY["injected_code_executing"].fn(ctx, {})
    assert {e["pid"] for e in inj} == {"1484", "1640"}
    assert all(e["Assessment"] == "injected_pe_executing" and e["Confidence"] == "high" for e in inj)
    # Same payload in both processes: identical thread entry offsets from the region base.
    assert "reader_sl.exe (PID 1640)" in next(e for e in inj if e["pid"] == "1484")["SamePayloadAs"]
    # Not repeated by the weaker memory rules.
    assert REGISTRY["malfind_injection"].fn(ctx, {}) == []
    assert REGISTRY["threads_start_outside_module"].fn(ctx, {}) == []
    v = decide([{"id": "injected_code_executing", "title": "x", "weight": 15, "evidence": inj}], 1.0)
    assert v["level"] == "Critical"


# --- D: kernel callbacks ---------------------------------------------------------------------

def test_D_carved_callback_with_unknown_owner_is_not_a_rootkit():
    scenario = {
        "windows.callbacks": [row(Type="GenericKernelCallback", Callback=0xF41B53E8, Module=None, Symbol=None,
                                  Detail=None),
                              row(Type="IoRegisterFsRegistrationChange", Callback=0x1375C085, Module=None,
                                  Symbol=None, Detail=None)],
        "windows.modules": [row(Base=0x804D7000, Size=0x200000, Name="ntoskrnl.exe", Path="", Offset=1)],
        "windows.modscan": [],
    }
    ctx = ctx_for(scenario)
    assert REGISTRY["windows_callbacks_suspicious"].fn(ctx, {}) == []
    unv = {e["Type"]: e for e in REGISTRY["windows_callbacks_unverified"].fn(ctx, {})}
    assert unv["GenericKernelCallback"]["Assessment"] == "outside_modules_carved"
    assert "pool-tag scan" in unv["GenericKernelCallback"]["Source"]
    assert "not proof of a rootkit" in unv["GenericKernelCallback"]["Meaning"]
    assert unv["IoRegisterFsRegistrationChange"]["Assessment"] == "invalid_pointer"
    # Without a module list the owner is unresolved, not "outside modules".
    no_mods = ctx_for({"windows.callbacks": scenario["windows.callbacks"][:1]})
    assert REGISTRY["windows_callbacks_unverified"].fn(no_mods, {})[0]["Assessment"] == "owner_unresolved"
    assert rule("kernel_callbacks_unverified")["weight"] < 5          # context tier


def test_D_x64_callbacks_without_sign_extension_are_kernel_addresses():
    # Volatility prints x64 kernel pointers as 48-bit values (0xf800029a5cc0); they are valid kernel addresses.
    scenario = {"windows.callbacks": [row(Type="PspLoadImageNotifyRoutine", Callback=0xF800029A5CC0,
                                          Module="ntoskrnl", Symbol=None, Detail=None),
                                      row(Type="PspCreateProcessNotifyRoutine", Callback=0xF88009990000,
                                          Module=None, Symbol=None, Detail=None)],
                "windows.modules": [row(Base=0xF80002A1A000, Size=0x5EA000, Name="ntoskrnl.exe", Path="", Offset=1)],
                "windows.modscan": []}
    ctx = ctx_for(scenario)
    assert REGISTRY["windows_callbacks_unverified"].fn(ctx, {}) == []
    sus = REGISTRY["windows_callbacks_suspicious"].fn(ctx, {})
    assert [e["Callback"] for e in sus] == ["0xf88009990000"]


# --- E: narratives only name observed behaviour -------------------------------------------------

def test_E_no_iat_in_narrative_without_iat_evidence():
    f = {"id": "correlation_evasive_execution", "confidence": "strong", "correlated_chains": [{
        "correlated_pid": "1640", "correlation_type": "same_pid", "correlated_findings": [
            {"finding_id": "vad_exec_private", "title": "VAD", "evidence": [
                {"pid": "1640", "process": "reader_sl.exe", "Start": "0x3d0000", "Protection": "PAGE_EXECUTE_READWRITE"}]},
            {"finding_id": "threads_start_outside_module", "title": "threads", "evidence": [
                {"pid": "1640", "name": "reader_sl.exe", "TID": "1448", "Address": "0x3d8680"}]}]}]}
    text = narrative_text(f).lower()
    assert "iat" not in text and "import address" not in text
    assert "0x3d0000" in text and "tid 1448" in text
    ex = explain(f)
    assert {b["finding_id"] for b in ex["basis"]} == {"vad_exec_private", "threads_start_outside_module"}


def test_E_weak_correlation_infers_nothing():
    f = {"id": "correlation_x", "confidence": "weak", "correlated_chains": [{
        "correlated_pid": "host", "correlated_findings": [
            {"finding_id": "registry_run_key_persistence", "evidence": []},
            {"finding_id": "unknown_process_name", "evidence": []}]}]}
    assert "no attack sequence is inferred" in explain(f)["inferred"]


# --- F: timeline semantics ----------------------------------------------------------------------

def test_F_shimcache_time_is_not_an_execution_time():
    scenario = {
        "windows.pslist": [row(PID=1640, PPID=1484, ImageFileName="reader_sl.exe", CreateTime=ts(42),
                               ExitTime=None, SessionId=0, Threads=3, Offset=1, Wow64=False)],
        "windows.shimcachemem": [row(Order=0, **{"File Path": r"\??\C:\WINDOWS\cridex1.exe",
                                                 "Last Modified": "2008-04-14T12:00:00+00:00",
                                                 "Last Update": "2012-07-22T02:43:39+00:00", "Exec Flag": None,
                                                 "File Size": 1})],
    }
    rows = build_timeline(ctx_for(scenario))
    by = {r["Artifact"]: r for r in rows}
    assert by["Process start"]["EstablishesExecution"] == "yes"
    assert by["Shimcache (file modified)"]["EstablishesExecution"] == "no"
    assert "says nothing about when, or whether, the program ran" in by["Shimcache (file modified)"]["Semantics"]
    assert by["Shimcache (cache updated)"]["EstablishesExecution"] == "no"
    assert all(r["Timezone"] == "UTC" and r["Source"] for r in rows)


# --- G: duplicate evidence is not scored twice -----------------------------------------------

def test_G_same_region_scored_once():
    reg = {"pid": "1640", "region": "1640:0x3d0000"}
    findings = [
        {"id": "injected_code_executing", "weight": 15, "evidence": [dict(reg)]},
        {"id": "malfind_injection", "weight": 10, "evidence": [dict(reg)]},
        {"id": "threads_start_outside_module", "weight": 10, "evidence": [dict(reg, TID="1448")]},
        {"id": "vad_exec_private", "weight": 5, "evidence": [dict(reg), {"pid": "9", "region": "9:0x1000"}]},
        {"id": "correlation_evasive_execution", "weight": 15, "base_weight": 15, "confidence": "strong",
         "correlated_chains": []},
        {"id": "userassist_suspicious", "weight": 5, "evidence": [{"Path": "cmd.exe"}]},
    ]
    total = score_findings(findings)
    c = {f["id"]: f["score_contribution"] for f in findings}
    assert c["injected_code_executing"] == 15
    assert c["malfind_injection"] == 0 and c["threads_start_outside_module"] == 0
    assert c["vad_exec_private"] == 2                       # 1 of 2 regions is new: 5 x 1/2, rounded
    assert c["correlation_evasive_execution"] == 8          # 15 x 1.0 x 0.5 corroboration
    assert c["userassist_suspicious"] == 5
    assert total == 15 + 2 + 8 + 5
    assert "already counted" in next(f for f in findings if f["id"] == "malfind_injection")["score_note"]


# --- H: an unsupported network plugin is reported as unavailable -----------------------------

def test_H_missing_network_plugin_is_unavailable_not_clean(run_deepprobe):
    scenario = {k: v for k, v in WINDOWS_COMPROMISED.items() if k not in ("windows.netscan", "windows.netstat")}
    _, summary, findings, _, _ = run_deepprobe(scenario, case="nonet")
    assert summary["layers"]["network"]["status"] == "unavailable"
    assert any(l.startswith("Network analysis unavailable") and "does not mean there was no network activity" in l
               for l in summary["limitations"])
    assert not any(f.startswith("suspicious_connection") for f in findings)


def test_H_layer_coverage_states():
    status = {"suspicious_connection": {"status": "skipped", "reason": "windows.netscan (unsupported)"},
              "malfind_injection": {"status": "ran"}, "kernel_callbacks_suspicious": {"status": "ran"}}
    findings = [{"id": "malfind_injection", "tier": "suspicious", "evidence": [{"pid": "1"}]}]
    lay = layer_coverage(findings, status)
    assert lay["network"]["status"] == "unavailable" and "netscan" in lay["network"]["unavailable_reason"]
    assert lay["memory"]["status"] == "suspicious activity observed"
    assert lay["kernel"]["status"] == "assessed - nothing found"


# --- I: identity and behaviour assessed separately ------------------------------------------

def test_I_legitimate_looking_name_with_injected_memory(run_deepprobe):
    mz = b"MZ\x90\x00" + b"\x00" * 60
    scenario = dict(WINDOWS_COMPROMISED)
    scenario["windows.malware.malfind"] = [_mf(3000, 0x1C0000, 0x1C0FFF, mz, proc="svchost.exe")]
    _, _, findings, _, _ = run_deepprobe(scenario, case="identity")
    ev = next(e for f in ("verinfo_mismatch", "exec_from_tmp", "unknown_process_name") if f in findings
              for e in findings[f]["evidence"] if e.get("pid") == "3000")
    assert "cannot be checked from memory" in ev["IdentityAssessment"]
    assert "injected memory" in ev["BehaviourAssessment"]


# --- J: OS profile mismatch --------------------------------------------------------------------

def test_J_forced_profile_mismatch_is_warned(run_deepprobe):
    _, summary, _, stdout, _ = run_deepprobe(WINDOWS_COMPROMISED, "--os", "linux", case="mismatch")
    assert summary["os"] == "linux"
    assert summary["os_details"]["detected_profile"] == "windows"
    assert any("looks like windows" in h for h in summary["hints"])


def test_J_os_label_from_metadata():
    from deepprobe.osdetect import os_label
    xp = {"NtMajorVersion": "5", "NtMinorVersion": "1", "NTBuildLab": "2600.xpsp.080413-2111", "CSDVersion": "3",
          "Is64Bit": "False", "IsPAE": "True", "NtProductType": "NtProductWinNt"}
    assert os_label("windows", xp) == "Windows XP SP3 (5.1, build 2600) x86 PAE"


# --- payload follow-up ------------------------------------------------------------------------

def _dump_for_3000() -> bytes:
    page1 = bytearray(0x1000)
    page1[0:2] = b"MZ"
    text = b"http://bad.example/gate.php\x00198.51.100.7:4444\x00InternetReadFile\x00"
    page1[0x200:0x200 + len(text)] = text
    page2 = bytearray(0x1000)
    t2 = b"config 203.0.113.9:8080 version 5.1.2600.5512\x00"
    page2[0x10:0x10 + len(t2)] = t2
    return bytes(page1 + page2)


def test_payload_extraction_hashes_strings_and_ties_hits_to_regions(run_deepprobe):
    scenario = dict(WINDOWS_COMPROMISED)
    scenario["windows.vadinfo"] = [_vad(3000, 0x1C0000, 0x1C0FFF, proc="svchost.exe"),
                                   _vad(3000, 0x500000, 0x500FFF, prot="PAGE_READWRITE", proc="svchost.exe")]
    scenario["windows.memmap__3000"] = [row(Virtual=0x1C0000, Physical=0x9000, Size=0x1000,
                                            **{"Offset in File": 0, "File output": "pid.3000.dmp"}),
                                        row(Virtual=0x500000, Physical=0xA000, Size=0x1000,
                                            **{"Offset in File": 0x1000, "File output": "pid.3000.dmp"})]
    scenario["dump_pid3000.bin"] = _dump_for_3000()
    outdir, summary, findings, _, fixtures = run_deepprobe(scenario, case="payload")
    assert "windows.memmap --pid 3000 --dump" in (fixtures / "_calls.log").read_text()
    inj = next(e for e in findings["injected_code_executing"]["evidence"] if e["pid"] == "3000")
    assert inj["Extraction"].startswith("ok") and len(inj["SHA256"]) == 64
    assert (outdir / "artifacts" / "payloads" / inj["PayloadFile"]).exists()
    assert "InternetReadFile" in inj["SuspiciousAPIs"] and "198.51.100.7:4444" in inj["NetworkStrings"]
    assert inj["PE"].startswith("MZ header present")                     # truncated header: not a valid PE
    assert "YARA" not in inj or inj["YARA"]                               # status is explicit either way
    assert summary["payload_analysis"]["status"] == "ran" and summary["payload_analysis"]["yara"]
    net = {e["Indicator"]: e for e in findings["memory_network_indicators"]["evidence"]}
    assert net["198.51.100.7:4444"]["InFlaggedRegion"] is True
    assert net["203.0.113.9:8080"]["InFlaggedRegion"] is False and net["203.0.113.9:8080"]["Region"].startswith("0x500000")
    assert "5.1.2600.5512" not in " ".join(net)                           # version strings are not IPs
    assert "not proof that a connection was made" in net["198.51.100.7:4444"]["Meaning"]
    assert not (outdir / "artifacts" / "dumps" / "pid.3000.dmp").exists()  # full dump removed after analysis


def test_payload_extraction_failure_is_visible(run_deepprobe):
    _, summary, findings, _, _ = run_deepprobe(WINDOWS_COMPROMISED, case="nodump")
    inj = findings["injected_code_executing"]["evidence"][0]
    assert inj["Extraction"].startswith("failed")
    assert summary["payload_analysis"]["pids"]["3000"]["memmap"] != "ok"



# --- baseline review: a normal port is only normal for normal clients ---------------------------

def test_https_from_unusual_process_is_reported_but_browser_is_not():
    from scenarios import _net
    scenario = {"windows.netscan": [_net(10, "chrome.exe", "10.0.0.5", 50000, "142.250.1.1", 443, "ESTABLISHED", 1),
                                    _net(11, "powershell.exe", "10.0.0.5", 50001, "198.51.100.20", 443,
                                         "ESTABLISHED", 2)]}
    ev = REGISTRY["suspicious_connection"].fn(ctx_for(scenario), rule("suspicious_connection").get("params") or {})
    assert [e.get("ForeignAddr") for e in ev] == ["198.51.100.20"]


def test_ip_reputation_is_online_by_default_and_can_be_turned_off(monkeypatch):
    from deepprobe.cli import parse_args
    monkeypatch.delenv("DEEPPROBE_OFFLINE", raising=False)
    assert parse_args(["--image", "x"]).online_enrichment is True
    assert parse_args(["--image", "x", "--offline"]).online_enrichment is False
    monkeypatch.setenv("DEEPPROBE_OFFLINE", "1")
    assert parse_args(["--image", "x"]).online_enrichment is False


def test_known_bad_ip_inside_injected_memory_is_confirmed(run_deepprobe, tmp_path):
    scenario = dict(WINDOWS_COMPROMISED)
    scenario["windows.vadinfo"] = [_vad(3000, 0x1C0000, 0x1C0FFF, proc="svchost.exe"),
                                   _vad(3000, 0x500000, 0x500FFF, prot="PAGE_READWRITE", proc="svchost.exe")]
    scenario["windows.memmap__3000"] = [row(Virtual=0x1C0000, Physical=0x9000, Size=0x1000,
                                            **{"Offset in File": 0, "File output": "pid.3000.dmp"}),
                                        row(Virtual=0x500000, Physical=0xA000, Size=0x1000,
                                            **{"Offset in File": 0x1000, "File output": "pid.3000.dmp"})]
    scenario["dump_pid3000.bin"] = _dump_for_3000()
    iocs = tmp_path / "bad.txt"
    iocs.write_text("198.51.100.7\n")
    _, summary, findings, _, _ = run_deepprobe(scenario, "--ioc-file", str(iocs), case="knownbad")
    bad = findings["memory_known_bad_indicator"]["evidence"]
    assert [e["Indicator"] for e in bad] == ["198.51.100.7:4444"]
    assert findings["memory_known_bad_indicator"]["tier"] == "confirmed"
