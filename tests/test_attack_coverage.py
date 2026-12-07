"""ATT&CK coverage, mapping provenance and similarity (MITRE review, tests 1-8)."""

from __future__ import annotations

from deepprobe import attack_ids
from deepprobe.ai_guard import check
from deepprobe.attack_map import similar
from deepprobe.attack_mapping import coverage, map_finding
from deepprobe.cli import _dedupe_evidence


def F(fid, mitre, tier="suspicious", n=1):
    ev = _dedupe_evidence(fid, [{"pid": str(i), "x": i} for i in range(n)])
    f = {"id": fid, "title": fid, "tier": tier, "mitre": mitre, "evidence": ev}
    f["attack_mappings"] = map_finding(f)
    return f


def test_1_tactic_is_never_a_technique():
    assert attack_ids.kind("TA0002") == "tactic" and attack_ids.kind("T1059") == "technique"
    assert attack_ids.techniques_only(["TA0002", "T1059", "T1059.003", "T9999"]) == ["T1059", "T1059.003"]
    f = F("suspicious_cmdline_args", ["TA0002", "T1059"])
    assert [m["technique"] for m in f["attack_mappings"]] == ["T1059"]
    assert all(not r["technique"].startswith("TA") for r in coverage([f]))


def test_2_parent_and_sub_technique_stay_distinct():
    rows = coverage([F("console_command_history", ["T1059.003"]), F("suspicious_cmdline_args", ["T1059"])])
    by = {r["technique"]: r for r in rows}
    assert by["T1059.003"]["level"] == "sub-technique" and by["T1059"]["level"] == "technique"
    assert by["T1059.003"]["name"] == "Command and Scripting Interpreter: Windows Command Shell"
    assert by["T1059"]["finding_count"] == 1 and by["T1059.003"]["finding_count"] == 1


def test_3_duplicate_evidence_records_are_merged_and_counted_once():
    ev = _dedupe_evidence("x", [{"pid": "1"}, {"pid": "1"}, {"pid": "2"}])
    assert [e["evidence_id"] for e in ev] == ["x#1", "x#2"]
    f = {"id": "injected_code_executing", "tier": "confirmed", "mitre": ["T1055"], "evidence": ev}
    rows = coverage([f, f])                                   # same finding passed twice
    assert rows[0]["finding_count"] == 1 and rows[0]["evidence_records"] == 2


def test_4_unsupported_mappings_are_removed_from_rules():
    import yaml
    det = yaml.safe_load(open("detections.yaml"))
    rules = {r["id"]: r for r in det["os_profiles"]["windows"]["detections"]}
    for rid in ("unknown_process_name", "filescan_suspicious_names", "shimcache_user_writable", "userassist_suspicious",
                "suspicious_connection", "exec_from_tmp"):
        assert rules[rid]["mitre"] == [], rid
    assert rules["registry_run_key_persistence"]["mitre"] == ["T1547.001"]
    # every Windows mapping that remains carries a recorded rationale
    from deepprobe.attack_mapping import RATIONALE
    missing = [(rid, t) for rid, r in rules.items() if r.get("enabled", True) and not rid.startswith("correlation_")
               for t in attack_ids.techniques_only(r.get("mitre", [])) if t not in RATIONALE.get(rid, {})]
    assert missing == []
    m = F("registry_run_key_persistence", ["T1547.001"])["attack_mappings"][0]
    assert m["basis"] == "observed" and "does not show the entry ever ran" in m["rationale"]
    assert m["tactics"] and m["evidence_ids"] == ["registry_run_key_persistence#1"]


def test_5_low_confidence_mappings_do_not_feed_similarity():
    weak = F("malfind_injection", ["T1055"])                  # inferred + suspicious -> low confidence
    ctx = F("unknown_process_name", ["T1059"], tier="context")
    r = similar([weak, ctx])
    assert r["observed"] == [] and "too little to compare" in r["note"]


def test_6_generic_techniques_are_flagged_not_discriminating():
    fs = [F("injected_code_executing", ["T1055"], tier="confirmed"),
          F("registry_run_key_persistence", ["T1547.001"]), F("suspicious_cmdline_args", ["T1059"])]
    r = similar(fs)
    assert "T1059" in r["generic_techniques"]
    assert r["discriminating"] is False and "Not discriminating" in r["note"]
    top = r["matches"][0]
    assert set(top) >= {"exact", "parent_only", "observed_count", "documented_techniques", "distinctive_matches"}
    assert "not a probability" in r["score_meaning"].lower() and "attribution" in r["caveat"]


def test_7_ai_cannot_add_techniques_or_raise_confidence():
    f = {"id": "malfind_injection", "title": "x", "tier": "suspicious", "mitre": ["T1055"],
         "evidence": [{"pid": "1"}]}
    clean, removed = check("This confirms T1055.012 process hollowing. The host was successfully compromised. "
                           "T1055 is consistent with the evidence.", f)
    assert "T1055.012" not in clean and "successfully" not in clean
    assert "T1055 (Process Injection) is consistent" in clean and len(removed) == 2


def test_8_chart_counts_equal_unique_findings():
    fs = [F("injected_code_executing", ["T1055"], tier="confirmed", n=3), F("malfind_injection", ["T1055"], n=5),
          F("threads_start_outside_module", ["T1055"], n=2), F("unknown_process_name", ["T1059"], tier="context")]
    rows = {r["technique"]: r for r in coverage(fs)}
    assert rows["T1055"]["finding_count"] == 3 and rows["T1055"]["evidence_records"] == 10
    assert "T1059" not in rows                                 # context excluded unless asked
    assert {r["technique"] for r in coverage(fs, include_context=True)} >= {"T1055"}
