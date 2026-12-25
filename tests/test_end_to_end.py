"""Full runs of runner.py against the fake vol."""

import csv
import json

import yaml

from scenarios import LINUX_COMPROMISED, WINDOWS_CLEAN, WINDOWS_COMPROMISED


def test_windows_compromised_end_to_end(run_deepprobe):
    outdir, summary, findings, stdout, fixtures = run_deepprobe(WINDOWS_COMPROMISED)

    assert summary["os"] == "windows"
    expected = {"malfind_injection", "handles_lsass_access", "psxview_hidden", "wmi_suspicious_spawn",
                "token_impersonation", "lsass_credential_dump", "exec_from_tmp", "verinfo_mismatch",
                "registry_run_key_persistence", "services_suspicious", "scheduled_tasks_suspicious",
                "etw_patching", "amsi_bypass", "lolbin_enhanced", "suspicious_port_activity", "archive_staging",
                "kernel_callbacks_suspicious", "modules_hidden_vs_modscan"}
    assert expected <= set(findings), expected - set(findings)

    # mimi.exe (3100) holds an lsass handle; its only other link is "not in the baseline", which says
    # nothing about behaviour, so the chain is medium confidence (the dump itself is a confirmed finding).
    cred = findings["correlation_cred_access_injection"]
    assert cred["confidence"] == "medium"
    assert any(c["correlated_pid"] == "3100" and "baseline" in c.get("note", "") for c in cred["correlated_chains"])
    assert cred["weight"] < cred["base_weight"]
    # Narratives only name behaviour a member finding observed.
    assert "lsass" in cred["narrative"].lower() and "iat" not in cred["narrative"].lower()
    assert set(cred["mitre"]) <= {t for f in findings.values() if not f["id"].startswith("correlation_")
                                  for t in f.get("mitre", [])}

    assert summary["band"] == "Critical"

    # Missing input is visible: windows.vadinfo has no fixture -> vad_exec_private skipped with a reason.
    assert summary["rules"]["vad_exec_private"]["status"] == "skipped"
    assert "windows.vadinfo" in summary["rules"]["vad_exec_private"]["reason"]
    assert summary["plugins"]["windows.vadinfo"]["status"] == "unsupported"

    # Removed Volatility 2 plugins are never invoked; JSON renderer + -q always used.
    calls = (fixtures / "_calls.log").read_text()
    assert "windows.apihooks" not in calls and "windows.clipboard" not in calls
    assert all("-r json" in line and " -q " in f" {line} " for line in calls.splitlines())

    # Findings carry real timestamps; timeline has process + network + shimcache events.
    assert findings["malfind_injection"]["time_utc"].startswith("2026-11-30T09:")
    with (outdir / "timeline.csv").open() as fh:
        rows = list(csv.DictReader(fh))
    kinds = {r["Artifact"] for r in rows}
    assert {"Process start", "Network connection", "Shimcache (file modified)", "Amcache"} <= kinds
    assert all(r["Semantics"] and r["EstablishesExecution"] for r in rows)

    # Plain-language verdict and IOC export.
    assert summary["verdict"]["level"] == "Critical" and summary["verdict"]["drivers"]
    assert summary["verdict"]["counts"]["confirmed"] >= 1
    iocs = (outdir / "iocs.csv").read_text()
    assert "198.51.100.7" in iocs and "mimi.exe" in iocs

    # Offline by default.
    assert summary["enrichment"] == "offline"
    assert "ONLINE" not in stdout

    # Reports and artifacts.
    html = (outdir / "report.html").read_text()
    assert "**" not in html and "<b>" in html
    assert (outdir / "report.pdf").exists()
    assert (outdir / "artifacts" / "windows_pslist.csv").exists()
    assert (outdir / "artifacts" / "windows_pslist.json").exists()
    assert (outdir / "artifacts" / "_manifest.json").exists()


def test_clean_image_is_not_critical(run_deepprobe):
    _, summary, findings, _, _ = run_deepprobe(WINDOWS_CLEAN, case="clean")
    assert summary["band"] in ("Informational", "Low"), (summary["score"], list(findings))
    assert not [f for f in findings if f.startswith("correlation_")]


def test_cache_reuses_results(run_deepprobe):
    run_deepprobe(WINDOWS_COMPROMISED, case="cached")
    outdir, summary, _, _, fixtures = run_deepprobe(WINDOWS_COMPROMISED, case="cached")
    assert summary["plugins"]["windows.pslist"]["status"] == "cached"


def test_linux_detected_via_banners(run_deepprobe):
    _, summary, findings, _, _ = run_deepprobe(LINUX_COMPROMISED, case="linux")
    assert summary["os"] == "linux" and summary["os_details"]["method"] == "banners"
    assert {"linux_hidden_process", "linux_syscall_hooks", "linux_ldpreload", "linux_unsigned_module",
            "exec_from_tmp", "linux_cron_persistence"} <= set(findings)


def test_local_ioc_list_marks_malicious_ip(run_deepprobe, tmp_path):
    ioc = tmp_path / "blocklist.txt"
    ioc.write_text("# test list\n198.51.100.7\n")
    _, summary, findings, _, _ = run_deepprobe(WINDOWS_COMPROMISED, "--ioc-file", str(ioc), case="ioc")
    ev = findings["suspicious_network_malicious_ip"]["evidence"]
    assert ev[0]["ip"] == "198.51.100.7" and ev[0]["reputation"] == "Malicious"
    assert summary["rules"]["suspicious_network_malicious_ip"]["mode"] == "offline"


def test_learn_baseline_from_clean_image(run_deepprobe, tmp_path):
    out = tmp_path / "learned.yaml"
    run_deepprobe(WINDOWS_CLEAN, "--learn-baseline", str(out), case="gold")
    learned = yaml.safe_load(out.read_text())
    assert "explorer.exe" in [n.lower() for n in learned["process_whitelist"]["windows"]]


def test_results_do_not_depend_on_plugin_completion_order(run_deepprobe):
    """Engines must wait for every planned input; shuffled completion order must not change findings."""
    def shape(findings):
        return {fid: len(f.get("evidence") or f.get("correlated_chains") or []) for fid, f in findings.items()}

    _, _, reference, _, _ = run_deepprobe(WINDOWS_COMPROMISED, "--no-cache", "--jobs", "1", case="ordered")
    for i in range(3):
        _, _, shuffled, _, _ = run_deepprobe(WINDOWS_COMPROMISED, "--no-cache", "--jobs", "8", case=f"jitter{i}",
                                             env_extra={"FAKEVOL_JITTER": "0.15"})
        assert shape(shuffled) == shape(reference)


def test_inconclusive_when_rules_cannot_run(run_deepprobe):
    """Only OS detection succeeds: the verdict must be Inconclusive, never a clean-looking 'Informational'."""
    from scenarios import WINDOWS_COMPROMISED
    _, summary, findings, stdout, _ = run_deepprobe({"windows.info": WINDOWS_COMPROMISED["windows.info"]},
                                                    case="nocoverage")
    assert summary["band"] == "Inconclusive"
    assert summary["rules_evaluated_ratio"] < 0.5
    assert summary["hints"]          # fake vol reports missing kernel.symbol_table_name style errors


def test_yara_memory_scan_is_opt_in_and_wired_end_to_end(run_deepprobe, tmp_path):
    import re
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "fam.yar").write_text('rule Family_Test { strings: $a = "evil" condition: $a }')

    # not requested: skipped with a reason, Volatility YARA plugin never called
    _, summary, findings, _, fixtures = run_deepprobe(WINDOWS_COMPROMISED, case="noyara")
    assert summary["rules"]["yara_memory_match"]["status"] == "skipped"
    assert "not requested" in summary["rules"]["yara_memory_match"]["reason"]
    assert "vadyarascan" not in (fixtures / "_calls.log").read_text()
    assert summary["rules"]["strings_sensitive_iocs"]["status"] == "skipped"

    compiled = (tmp_path / "out" / "yara" / "artifacts" / "yara_rules.compiled").resolve()
    slug = re.sub(r"[^A-Za-z0-9]+", "_", str(compiled)).strip("_")
    hit = {"Offset": 0x5000, "PID": 3000, "CreateTime": "2026-11-30T09:09:00+00:00", "PPID": 1500,
           "ImageFileName": "svchost.exe", "SessionId": 1, "Threads": 4, "Rule": "Family_Test", "Component": "$a",
           "Value": "evil", "__children": []}
    scenario = {**WINDOWS_COMPROMISED, f"windows.vadyarascan__{slug}": [hit]}
    _, summary, findings, stdout, fixtures = run_deepprobe(scenario, "--yara-scan-memory", "--yara-rules", str(rules),
                                                           case="yara")
    assert "compiled with" in stdout
    assert "--yara-compiled-file" in (fixtures / "_calls.log").read_text()
    f = findings["yara_memory_match"]
    assert f["evidence"][0]["Rule"] == "Family_Test" and f["evidence"][0]["pid"] == "3000"
