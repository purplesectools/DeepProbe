"""Timeline semantics (Key Moments review, tests A-G)."""

from __future__ import annotations

from scenarios import row
from test_engines import ctx_for

from deepprobe.timeline import build_timeline, key_moments, normalise_ts

ACQ = row(Variable="SystemTime", Value="2012-07-22 02:45:08+00:00")


def _shim(order, path, upd, mod="2008-04-14T12:00:00+00:00"):
    return row(Order=order, **{"File Path": path, "Last Modified": mod, "Last Update": upd, "Exec Flag": None,
                               "File Size": 1})


def test_A_nearby_shimcache_records_are_observations_not_executions():
    rows = build_timeline(ctx_for({"windows.info": [ACQ], "windows.shimcachemem": [
        _shim(0, r"\??\C:\a\one.exe", "2012-07-22T02:31:51+00:00"),
        _shim(1, r"\??\C:\a\two.exe", "2012-07-22T02:31:52+00:00"),
        _shim(1, r"\??\C:\a\two.exe", "2012-07-22T02:31:52+00:00")]}))       # genuine duplicate record
    upd = [r for r in rows if r["Artifact"] == "Shimcache (cache updated)"]
    assert len(upd) == 2                                                   # identical record merged, others kept
    assert all(r["Class"] == "Historical compatibility-cache observation" and r["EstablishesExecution"] == "no"
               for r in upd)
    assert {r["Path"] for r in upd} == {r"\??\C:\a\one.exe", r"\??\C:\a\two.exe"}
    assert all(r["EventID"].startswith("shimcache:") for r in upd)
    assert "not several executions" in upd[0]["Semantics"]


def test_B_userassist_is_user_interaction_history():
    rows = build_timeline(ctx_for({"windows.registry.userassist": [
        row(Name=r"UEME_RUNPATH:C:\WINDOWS\system32\cmd.exe", Count=2, **{"Last Updated": "2012-07-22T02:26:27+00:00"},
            Path="NTUSER.DAT\\...\\Count", Type="Value")]}))
    ua = rows[0]
    assert ua["Class"] == "Historical user-interaction evidence" and ua["EstablishesExecution"] == "no"
    assert "run count 2" in ua["Description"] and "not a process-creation record" in ua["Semantics"]


def test_C_process_creation_has_pid_and_ppid_separately():
    rows = build_timeline(ctx_for({"windows.pslist": [
        row(PID=1640, PPID=1484, ImageFileName="reader_sl.exe", CreateTime="2012-07-22T02:42:36+00:00",
            ExitTime=None, SessionId=0, Threads=3, Offset=1, Wow64=False)],
        "windows.dlllist": [row(PID=1640, Process="reader_sl.exe", Base=1, Size=1, Name="reader_sl.exe",
                                Path=r"C:\Program Files\Adobe\Reader 9.0\Reader\Reader_sl.exe")]}))
    p = rows[0]
    assert (p["PID"], p["PPID"], p["Class"]) == ("1640", "1484", "Process creation")
    assert p["Path"].endswith("Reader_sl.exe") and "PPID" not in p["Description"]
    assert "says nothing on its own about whether it is malicious" in p["Semantics"]
    km = key_moments(rows, [{"id": "injected_code_executing", "title": "Injected", "tier": "confirmed",
                             "evidence": [{"pid": "1640"}]}])
    assert "PID 1640, parent PID 1484" in km[0]["What happened"] and "not malice" in km[0]["What the time means"]


def test_D_ip_in_memory_never_becomes_a_timeline_connection():
    rows = build_timeline(ctx_for({"windows.info": [ACQ]}))
    assert not [r for r in rows if r["Class"] == "Network connection evidence"]


def test_E_recovered_connection_is_network_evidence_with_source():
    from scenarios import _net
    rows = build_timeline(ctx_for({"windows.netscan": [_net(3000, "svchost.exe", "10.0.0.2", 5000, "198.51.100.7",
                                                            4444, "ESTABLISHED", 9)]}))
    n = rows[0]
    assert n["Class"] == "Network connection evidence" and n["PID"] == "3000"
    assert "recovered connection object" in n["Source"] and n["Reliability"] == "high"


def test_F_mixed_offsets_are_normalised_and_raw_kept():
    assert normalise_ts("2012-07-22T08:15:08+05:30") == ("2012-07-22T02:45:08Z",
                                                         "ISO 8601 with offset +05:30 (converted to UTC)")
    assert normalise_ts("2012-07-22 02:45:08+00:00") == ("2012-07-22T02:45:08Z", "ISO 8601, UTC")
    assert normalise_ts("2012-07-22T02:45:08")[1] == "ISO 8601 without offset (assumed UTC)"
    assert normalise_ts("garbage") == ("", "unparseable")
    rows = build_timeline(ctx_for({"windows.registry.userassist": [
        row(Name="x", Count=1, **{"Last Updated": "2012-07-22T08:00:00+05:30"})]}))
    assert rows[0]["Timestamp"] == "2012-07-22T02:30:00Z" and rows[0]["RawTimestamp"].endswith("+05:30")


def test_G_events_after_acquisition_are_excluded():
    kept, excluded = build_timeline(ctx_for({"windows.info": [ACQ], "windows.shimcachemem": [
        _shim(0, r"\??\C:\a\later.exe", "2013-01-01T00:00:00+00:00", mod="2013-01-01T00:00:00+00:00"),
        _shim(1, r"\??\C:\a\before.exe", "2012-07-22T02:00:00+00:00")]}), with_excluded=True)
    assert all("later.exe" not in r["Description"] for r in kept)
    assert {r["Description"] for r in excluded} == {r"\??\C:\a\later.exe"}
    assert kept[-1]["Artifact"] == "Memory acquired"                      # acquisition is the final boundary
