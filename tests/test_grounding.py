"""
Linked-group explanations, ATT&CK names and Ask AI grounding (attack-chain review, tests A-G).
"""

from __future__ import annotations

from deepprobe import attack_ids
from deepprobe.ai_guard import build_prompt, check
from deepprobe.correlation import assess, correlate, same_file
from deepprobe.narrative import explain


def F(fid, ev, tier="suspicious", mitre=(), weight=5, title=None):
    return {"id": fid, "title": title or fid, "tier": tier, "weight": weight, "mitre": list(mitre), "evidence": ev}


def corr(fid, chains, conf):
    f = {"id": fid, "title": fid, "confidence": conf, "correlated_chains": chains, "mitre": []}
    f["explanation"] = explain(f)
    return f


KB = r"C:\Documents and Settings\Robert\Application Data\KB00207877.exe"


def _same_file_group():
    findings = [
        F("registry_run_key_persistence", [{"Key": r"...\Run", "Name": "KB00207877.exe", "Decoded": KB}],
          mitre=["T1547.001"]),
        F("shimcache_user_writable", [{"Path": "\\??\\" + KB}]),
        F("filescan_suspicious_names", [{"Path": KB[2:]}], tier="context"),
    ]
    chains = same_file(findings)
    return corr("correlation_same_file", chains, "medium")


# --- A: same file in Run key, Shimcache and file objects ------------------------------------------

def test_A_same_file_is_cross_source_association_only():
    f = _same_file_group()
    ex = f["explanation"]
    assert ex["relationship"]["label"] == "Same-file cross-source relationship"
    joined = " ".join(ex["cannot_conclude"]).lower()
    assert "executed" in joined and "persistence succeeded" in joined and "entry points" in joined
    assert any("lateral movement" in c.lower() for c in ex["cannot_conclude"])
    assert "Files with" not in " ".join(ex["secondary"])           # context member is contextual
    answer = ("**What was observed** The attacker has established multiple entry points. "
              "This shows lateral movement across the network. The file KB00207877.exe is in three records.")
    clean, removed = check(answer, f)
    assert "multiple entry points" not in clean and "lateral movement" not in clean.lower()
    assert "three records" in clean and len(removed) == 2
    prompt = build_prompt(f, lambda t: t)
    assert "That the file executed" in prompt and "Lateral movement" in prompt


# --- B: private executable memory with threads -----------------------------------------------------

def test_B_injected_execution_is_strong_but_no_specific_technique():
    region = {"pid": "1640", "process": "reader_sl.exe", "Start": "0x3d0000", "region": "1640:0x3d0000"}
    inj = F("injected_code_executing", [region], tier="confirmed", mitre=["T1055"], weight=15)
    thr = F("threads_start_outside_module", [dict(region, TID="1448")], mitre=["T1055"], weight=10)
    tmp = F("exec_from_tmp", [{"pid": "1640", "name": "reader_sl.exe", "path": r"C:\Temp\r.exe"}], weight=10)
    pairs = [{"primary_ids": ["injected_code_executing", "threads_start_outside_module"],
              "secondary_ids": ["exec_from_tmp"]}]
    chain = correlate([inj, thr, tmp], pairs, {})[0]
    assert chain["confidence"] == "strong"            # memory + an independent source
    f = corr("correlation_evasive_execution", [chain], "strong")
    assert [a["id"] for a in f["explanation"]["attack"]] == ["T1055"]          # parent technique only
    assert any("injection technique" in c for c in f["explanation"]["cannot_conclude"])
    clean, removed = check("Evidence shows T1055.012 process hollowing in reader_sl.exe. T1055 applies.", f)
    assert "T1055.012" not in clean and "T1055 (Process Injection)" in clean and removed


def test_B_memory_findings_alone_are_not_independent():
    region = {"pid": "7", "process": "x.exe", "Start": "0x1000", "region": "7:0x1000"}
    chain = correlate([F("injected_code_executing", [region], tier="confirmed"),
                       F("threads_start_outside_module", [dict(region, TID="9")])],
                      [{"primary_ids": ["injected_code_executing"], "secondary_ids": ["threads_start_outside_module"]}],
                      {})[0]
    assert chain["confidence"] == "medium"
    assert any("same process-memory artifact" in r for r in chain["confidence_rationale"])


# --- C: unknown process + suspicious memory -----------------------------------------------------------

def test_C_identity_anomaly_is_context_not_corroboration():
    mem = F("injected_code_executing", [{"pid": "5", "process": "a.exe", "region": "5:0x1"}], tier="confirmed")
    unk = F("unknown_process_name", [{"pid": "5", "name": "a.exe", "path": r"C:\a.exe"}], tier="context")
    chain = correlate([mem, unk], [{"primary_ids": ["injected_code_executing"],
                                    "secondary_ids": ["unknown_process_name"]}], {})[0]
    assert chain["confidence"] == "medium"
    roles = {i["finding_id"]: i["role"] for i in chain["correlated_findings"]}
    assert roles["unknown_process_name"] == "contextual"
    ex = corr("c", [chain], "medium")["explanation"]
    assert ex["contextual"] and not any("unknown_process_name" in s for s in ex["secondary"])


# --- D: persistence + unrelated UserAssist --------------------------------------------------------

def test_D_unrelated_findings_are_weak_co_presence():
    run = F("registry_run_key_persistence", [{"Key": "Run", "Name": "a", "Decoded": r"C:\x\a.exe"}])
    ua = F("userassist_suspicious", [{"Path": r"UEME_RUNPATH:C:\WINDOWS\system32\cmd.exe"}])
    chain = correlate([run, ua], [{"primary_ids": ["registry_run_key_persistence"],
                                   "secondary_ids": ["userassist_suspicious"]}], {})[0]
    assert chain["confidence"] == "weak" and chain["correlation_type"] == "co_presence"
    ex = corr("c", [chain], "weak")["explanation"]
    assert "no attack sequence is inferred" in ex["inferred"]
    assert any("one attack sequence" in c for c in ex["cannot_conclude"])


# --- E: canonical ATT&CK names ---------------------------------------------------------------------

def test_E_canonical_attack_names():
    assert attack_ids.name("T1059") == "Command and Scripting Interpreter"
    assert attack_ids.name("T1547.001") == "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"
    assert attack_ids.description("T1547.001").startswith("Adversaries may achieve persistence")
    assert attack_ids.validate(["T1059", "T9999", "T1562.001"]) == (["T1059"], ["T9999", "T1562.001"])
    text, bad = attack_ids.normalise_text("Seen: T1059 (Pivot) and T1547.001: Create Credential.", ["T1059", "T1547.001"])
    assert "Pivot" not in text and "Create Credential" not in text
    assert "T1059 (Command and Scripting Interpreter)" in text and not bad


def test_E_every_rule_technique_resolves():
    import yaml
    det = yaml.safe_load(open("detections.yaml"))
    unknown = [(r["id"], attack_ids.validate(r.get("mitre", []))[1]) for p in det["os_profiles"].values()
               for r in p["detections"] if r.get("enabled", True) and attack_ids.validate(r.get("mitre", []))[1]]
    assert unknown == []


# --- F: no lateral movement without evidence -------------------------------------------------------

def test_F_no_lateral_movement_without_evidence():
    f = _same_file_group()
    clean, removed = check("This indicates the attacker pivoted to other hosts.", f)
    assert clean == "" and removed
    # with lateral-movement evidence the sentence is kept
    lm = {"id": "lateral_movement_ports", "title": "x", "mitre": ["T1021"], "evidence": [{"pid": "1"}]}
    clean, removed = check("Outbound SMB suggests lateral movement.", lm)
    assert "lateral movement" in clean and not removed
    # a negated mention is fine
    clean, _ = check("There is no evidence of lateral movement.", f)
    assert "no evidence of lateral movement" in clean


# --- G: an IP string in memory is not a connection --------------------------------------------------

def test_G_ip_string_is_not_communication():
    f = {"id": "memory_network_indicators", "title": "Network addresses in memory", "mitre": [],
         "evidence": [{"pid": "1484", "process": "explorer.exe", "Indicator": "41.168.5.140:8080"}]}
    clean, removed = check("explorer.exe communicated with 41.168.5.140 on port 8080. "
                           "The address 41.168.5.140:8080 is present in its memory.", f)
    assert "communicated" not in clean and "present in its memory" in clean and removed
    assert "strings in memory" in build_prompt(f, lambda t: t)


def test_confidence_rationale_is_recorded():
    level, why = assess({"correlation_type": "co_presence", "correlated_findings": []})
    assert level == "weak" and any("does not raise confidence" in w for w in why)
