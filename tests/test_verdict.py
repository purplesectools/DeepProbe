"""The verdict comes from the strongest evidence, not from adding scores up."""

from deepprobe.verdict import decide


def F(fid, weight, pids=(), **kw):
    f = {"id": fid, "title": fid, "weight": weight, "evidence": [{"pid": str(p), "name": "x.exe"} for p in pids]}
    f.update(kw)
    return f


def test_many_weak_findings_never_escalate():
    findings = [F(f"context_{i}", 2, [i]) for i in range(40)]           # 80 points of noise
    v = decide(findings, 1.0)
    assert v["level"] == "Low" and v["counts"]["context"] == 40


def test_one_confirmed_finding_is_critical():
    v = decide([F("ransomware_indicators", 12, [816]), F("noise", 2, [1])], 1.0)
    assert v["level"] == "Critical" and v["drivers"][0]["id"] == "ransomware_indicators"
    assert "Isolate" in v["drivers"][0]["next_step"]


def test_strong_correlation_is_confirmed_weak_is_context():
    strong = {"id": "correlation_x", "title": "x", "weight": 15, "confidence": "strong",
              "correlated_chains": [{"correlated_pid": "5", "correlated_findings": []}]}
    weak = dict(strong, id="correlation_y", confidence="weak")
    assert decide([strong], 1.0)["level"] == "Critical"
    assert decide([weak], 1.0)["level"] == "Low"


def test_two_strong_suspicious_rules_on_same_process_is_high():
    v = decide([F("malfind_injection", 10, [100]), F("exec_from_tmp", 10, [100])], 1.0)
    assert v["level"] == "High"
    v = decide([F("malfind_injection", 10, [100]), F("exec_from_tmp", 10, [200])], 1.0)
    assert v["level"] == "Medium"


def test_inconclusive_when_coverage_is_poor():
    assert decide([], 0.2)["level"] == "Inconclusive"
    assert decide([F("ransomware_indicators", 12, [1])], 0.2)["level"] == "Critical"   # evidence still counts
