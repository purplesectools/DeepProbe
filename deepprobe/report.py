"""HTML and PDF reports (moved from runner.py)."""

from __future__ import annotations

import html as _html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .util import in_cidrs, now_iso


def html_escape(s) -> str:
    return _html.escape("" if s is None else str(s), quote=True)

_SKIP_KEYS = {"Hexdump", "Disasm", "Decoded", "notes_raw", "__depth"}
_PREFERRED = ["pid", "name", "process", "owner", "path", "Path", "command_line", "ForeignAddr", "ForeignPort",
              "LocalPort", "State", "target_name", "Rights", "Protection", "Start", "indicator", "Variable", "Value",
              "ServiceName", "ImagePath", "TaskName", "Action", "Key", "Name", "Notes"]


def _evidence_table(evidence: List[Dict[str, Any]], limit: int = 6) -> str:
    items = [e for e in (evidence or []) if isinstance(e, dict)]
    if not items:
        return "<p>No evidence items.</p>"
    present = [k for k in _PREFERRED if any(str(e.get(k, "")).strip() not in ("", "None") for e in items)]
    extra = [k for k in items[0] if k not in present and k not in _SKIP_KEYS and k not in ("requestor_pid",
             "requestor_name", "Pid", "parent_pid")]
    cols = (present + extra)[:6]
    head = "".join(f"<th>{html_escape(c)}</th>" for c in cols)
    rows = []
    for e in items[:limit]:
        cells = "".join(f"<td>{html_escape(str(e.get(c, ''))[:160])}</td>" for c in cols)
        rows.append(f"<tr>{cells}</tr>")
    more = f"<p class='small'>...and {len(items) - limit} more (see findings.jsonl).</p>" if len(items) > limit else ""
    return f"<table class='ev'><tr>{head}</tr>{''.join(rows)}</table>{more}"


def render_html_evidence(finding_id: str, evidence: List[Dict[str, Any]]) -> str:
    """Evidence block for the HTML report: a compact table, or chain members for correlations."""
    try:
        if evidence and isinstance(evidence[0], dict) and "correlated_findings" in evidence[0]:
            parts = []
            for ch in evidence[:3]:
                members = "".join(
                    f"<li><b>{html_escape(cf.get('title', cf.get('finding_id', '')))}</b>"
                    + (" (present elsewhere in the image)" if cf.get("co_presence") else "")
                    + _evidence_table(cf.get("evidence", []), limit=3) + "</li>"
                    for cf in ch.get("correlated_findings", [])[:6])
                label = ch.get("correlated_pid", "")
                conf = ch.get("confidence", "")
                label = f"process PID {label}" if str(label).isdigit() else label
                parts.append(f"<p><b>Linked through:</b> {html_escape(str(label))} "
                             f"<span class='small'>({html_escape(conf)} link)</span></p><ul>{members}</ul>")
            return "".join(parts)
        return _evidence_table(evidence)
    except Exception:
        return (f"<pre style=\"white-space:pre-wrap;margin:0\">"
                f"{html_escape(json.dumps((evidence or [])[:3], ensure_ascii=False, indent=2, default=str))}</pre>")


def render_html_explanation(finding_id: str, finding: Dict[str, Any], detections_config: Dict[str, Any], baseline_config: Dict[str, Any]) -> str:
    original_narrative = "No specific narrative available for this finding."
    for os_profile in detections_config.get('os_profiles', {}).values():
        for rule in os_profile.get('detections', []):
            if rule.get('id') == finding_id:
                original_narrative = rule.get('narrative', original_narrative)
                break
        if original_narrative != "No specific narrative available for this finding.": break
    if finding_id == "suspicious_port_activity":
        is_local_only = True
        allow_cidrs = baseline_config.get("network", {}).get("allow_cidrs", []) or []
        for ev_item in finding.get('evidence', []):
            foreign_addr = ev_item.get('ForeignAddr', '').strip() or ev_item.get('ip', '').strip()
            if foreign_addr and foreign_addr not in ["0.0.0.0", "127.0.0.1", "::"] and not in_cidrs(foreign_addr, allow_cidrs):
                is_local_only = False
                break
            if (foreign_addr in ["0.0.0.0", "127.0.0.1", "::"] or in_cidrs(foreign_addr, allow_cidrs)) and not ev_item.get('ForeignPort'):
                 is_local_only = True
            if ev_item.get('LocalPort') and ev_item.get('ForeignPort') and foreign_addr and foreign_addr not in ["0.0.0.0", "127.0.0.1", "::"] and not in_cidrs(foreign_addr, allow_cidrs):
                 is_local_only = False
                 break
        if is_local_only:
            return "A process was observed communicating or listening on a port that is commonly associated with unusual internal services or local debugging activity. While unusual, this does not directly indicate external command and control (C2) communication unless coupled with further evidence of external connections."
    return original_narrative

# ---------------------------------------------------------------------------
# PDF Report Generator
# ---------------------------------------------------------------------------
def generate_pdf_report(
    out_path: Path,
    case: str,
    profile: str,
    score_sum: int,
    band: str,
    findings: List[Dict[str, Any]],
    detections_config: Dict[str, Any],
    artifacts_dir: Path,
    verdict: Dict[str, Any] | None = None,
    summary: Dict[str, Any] | None = None,
) -> None:
    """
    Generate a professional PDF report from analysis findings using reportlab.
    Sections:
      1. Cover / Verdict
      2. Executive Summary (counts + risk score)
      3. High-Severity Findings (Critical + High)
      4. Correlated Attack Chains
      5. Timeline Events (if available)
      6. All Findings Reference Table
    """
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            HRFlowable, PageBreak, KeepTogether,
        )
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.lib.units import mm
        from reportlab.lib.enums import TA_CENTER, TA_LEFT
    except ImportError:
        print("[WARN] reportlab not installed — skipping PDF report generation.")
        return

    PAGE_W, PAGE_H = A4
    MARGIN = 18 * mm

    # ── Colour palette ─────────────────────────────────────────────────────
    C_GREEN   = colors.HexColor("#2ecc71")
    C_DARK    = colors.HexColor("#0d1117")
    C_PANEL   = colors.HexColor("#161b22")
    C_BORDER  = colors.HexColor("#30363d")
    C_TEXT    = colors.HexColor("#c9d1d9")
    C_MUTED   = colors.HexColor("#8b949e")
    C_RED     = colors.HexColor("#e74c3c")
    C_ORANGE  = colors.HexColor("#e67e22")
    C_YELLOW  = colors.HexColor("#f1c40f")
    C_BLUE    = colors.HexColor("#3498db")
    C_WHITE   = colors.white

    SEVERITY_COLORS = {
        "Critical": C_RED,
        "High":     C_ORANGE,
        "Medium":   C_YELLOW,
        "Low":      C_BLUE,
    }

    # ── Styles ──────────────────────────────────────────────────────────────
    base = getSampleStyleSheet()

    def _s(name, parent="Normal", **kw):
        return ParagraphStyle(name, parent=base[parent], **kw)

    sTitle     = _s("DPTitle",   "Title",   fontSize=28, textColor=C_GREEN, leading=34,
                    fontName="Helvetica-Bold", alignment=TA_CENTER, spaceAfter=6)
    sSubtitle  = _s("DPSub",     fontSize=12, textColor=C_MUTED, leading=16,
                    fontName="Helvetica", alignment=TA_CENTER, spaceAfter=2)
    sH1        = _s("DPH1",      fontSize=16, textColor=C_GREEN,
                    fontName="Helvetica-Bold", spaceBefore=10, spaceAfter=4)
    sH2        = _s("DPH2",      fontSize=12, textColor=C_GREEN,
                    fontName="Helvetica-Bold", spaceBefore=6, spaceAfter=3)
    sBody      = _s("DPBody",    fontSize=9,  textColor=C_TEXT,
                    fontName="Helvetica", leading=13, spaceAfter=3)
    sBodySmall = _s("DPSmall",   fontSize=8,  textColor=C_MUTED,
                    fontName="Helvetica", leading=11)
    sTag       = _s("DPTag",     fontSize=7.5, textColor=C_MUTED,
                    fontName="Helvetica-Oblique")
    sVerdict   = _s("DPVerdict", fontSize=20, textColor=C_WHITE, leading=25,
                    fontName="Helvetica-Bold", alignment=TA_CENTER, spaceAfter=4)
    sVSub      = _s("DPVSub",    fontSize=10, textColor=C_WHITE,
                    fontName="Helvetica", alignment=TA_CENTER)

    def _hr():
        return HRFlowable(width="100%", thickness=0.5, color=C_BORDER, spaceAfter=4, spaceBefore=4)

    # ── Helpers ─────────────────────────────────────────────────────────────
    # Build a flat id→rule lookup across all os_profiles.
    # Previously used detections_config.get("detections") which is the wrong key
    # (the YAML has os_profiles.{os}.detections) so _det_map was always empty.
    _det_map: dict = {}
    for os_data in detections_config.get("os_profiles", {}).values():
        for rule in os_data.get("detections", []):
            if isinstance(rule, dict) and "id" in rule:
                _det_map[rule["id"]] = rule

    # Static narratives for programmatically-generated correlation IDs not in YAML
    _CORR_NARRATIVES: dict = {
        "correlation_system_wide": (
            "High-severity indicators were detected simultaneously across multiple forensic "
            "layers (process, kernel, network, and/or system artifacts). This multi-layer "
            "co-presence is characteristic of a coordinated, active intrusion rather than "
            "isolated anomalies."
        ),
        "correlation_evasion_priv_esc": (
            "Evasion techniques (AMSI bypass, ETW patching) were detected alongside privilege "
            "escalation indicators (token impersonation, code injection). This combination "
            "suggests active defense suppression while elevating access level."
        ),
        "correlation_lolbin_chain": (
            "Living-off-the-land binaries or WMI were detected alongside network activity "
            "or persistence mechanisms, indicating abuse of built-in tools to blend with "
            "normal activity."
        ),
        "correlation_exfil_chain": (
            "Archive staging artifacts were detected alongside outbound connections, "
            "consistent with the Collection and Exfiltration phases of MITRE ATT&CK."
        ),
    }

    def _weight_to_severity(w: int) -> str:
        if w >= 10: return "Critical"
        if w >= 7:  return "High"
        if w >= 4:  return "Medium"
        return "Low"

    def _narrative(fid: str, finding: dict = None) -> str:
        # 0. Generated, evidence-backed narrative (correlations) or the finding's own text
        if finding and finding.get("narrative"):
            return html_escape(finding["narrative"])
        # 1. YAML lookup (works for all regular detection rules)
        rule = _det_map.get(fid, {})
        if rule.get("narrative") or rule.get("description"):
            return rule.get("narrative") or rule["description"]
        # 2. Static fallback for programmatically-generated correlation IDs
        if fid in _CORR_NARRATIVES:
            return _CORR_NARRATIVES[fid]
        # 3. Generic fallback
        return fid.replace("_", " ").title()

    def _sources(fid: str) -> str:
        try:
            from .engines import REGISTRY
            eng = REGISTRY.get(_det_map.get(fid, {}).get("engine", ""))
            if not eng:
                return ""
            names = []
            for grp in eng.needs("windows" if "windows" in eng.requires else next(iter(eng.requires), "")):
                for n in grp:
                    if n not in names:
                        names.append(n)
            return ", ".join(names)
        except Exception:
            return ""

    def _mitre_labels(ids) -> str:
        from . import attack_ids
        valid = attack_ids.validate(ids)[0]
        return "; ".join(attack_ids.label(t) for t in valid) or "none"

    def _safe(v) -> str:
        if v is None: return "—"
        s = str(v).strip()
        return s if s not in ("None", "nan", "N/A", "") else "—"

    def _table_style(header_bg=C_PANEL, stripe=None):
        cmds = [
            ("BACKGROUND",    (0, 0), (-1, 0),  header_bg),
            ("TEXTCOLOR",     (0, 0), (-1, 0),  C_GREEN),
            ("FONTNAME",      (0, 0), (-1, 0),  "Helvetica-Bold"),
            ("FONTSIZE",      (0, 0), (-1, 0),  8),
            ("BOTTOMPADDING", (0, 0), (-1, 0),  5),
            ("TOPPADDING",    (0, 0), (-1, 0),  5),
            ("BACKGROUND",    (0, 1), (-1, -1), C_DARK),
            ("TEXTCOLOR",     (0, 1), (-1, -1), C_TEXT),
            ("FONTNAME",      (0, 1), (-1, -1), "Helvetica"),
            ("FONTSIZE",      (0, 1), (-1, -1), 7.5),
            ("TOPPADDING",    (0, 1), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 1), (-1, -1), 4),
            ("GRID",          (0, 0), (-1, -1), 0.3, C_BORDER),
            ("ROWBACKGROUNDS",(0, 1), (-1, -1), [C_DARK, C_PANEL]),
            ("VALIGN",        (0, 0), (-1, -1), "TOP"),
            ("WORDWRAP",      (0, 0), (-1, -1), True),
        ]
        return TableStyle(cmds)

    # ── Build story ─────────────────────────────────────────────────────────
    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        leftMargin=MARGIN, rightMargin=MARGIN,
        topMargin=MARGIN,  bottomMargin=MARGIN,
        title=f"DeepProbe Report — {case}",
        author="DeepProbe Memory Forensics",
    )
    story = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    regular_findings    = [f for f in findings if not f.get("id", "").startswith("correlation_")]
    correlated_findings = [f for f in findings if     f.get("id", "").startswith("correlation_")]

    verdict = verdict or {"level": band, "decision": "", "drivers": [], "counts": {}}
    tier_counts = {t: sum(1 for f in findings if f.get("tier") == t) for t in ("confirmed", "suspicious", "context")}
    TIER_COLORS = {"confirmed": C_RED, "suspicious": C_ORANGE, "context": C_BLUE}

    # ── 1. Cover ─────────────────────────────────────────────────────────────
    story.append(Spacer(1, 20 * mm))
    story.append(Paragraph("DeepProbe", sTitle))
    story.append(Paragraph("Memory Forensics Report", sSubtitle))
    story.append(Spacer(1, 3 * mm))
    story.append(Paragraph(f"Case: {case}  |  Profile: {profile}  |  Generated: {now_str}", sSubtitle))
    story.append(Spacer(1, 8 * mm))
    _hr_thick = HRFlowable(width="100%", thickness=1.5, color=C_GREEN, spaceAfter=6, spaceBefore=6)
    story.append(_hr_thick)

    verdict_color = {
        "Critical": C_RED, "High": C_ORANGE, "Medium": C_YELLOW, "Low": C_BLUE,
    }.get(band, C_MUTED)
    verdict_msgs = {
        "Critical": "MALWARE: HIGHLY LIKELY — IMMEDIATE ACTION REQUIRED",
        "High":     "HIGH SUSPICION — INVESTIGATE NOW",
        "Medium":   "UNUSUAL ACTIVITY DETECTED — REVIEW REQUIRED",
        "Low":      "LOW-LEVEL ANOMALIES — INFORMATIONAL REVIEW",
        "Informational": "NO SIGNIFICANT THREATS DETECTED",
        "Inconclusive": "INCONCLUSIVE — MOST DETECTIONS COULD NOT RUN (see run_summary.json)",
    }
    verdict_text = f"{band.upper()}"
    rows = [[Paragraph(verdict_text, sVerdict)]]
    if verdict.get("decision"):
        rows.append([Paragraph(_safe(verdict["decision"]), sVSub)])
    for d in verdict.get("drivers", []):
        who = f" — {_safe(d['who'])}" if d.get("who") else ""
        rows.append([Paragraph(f"Because: <b>{_safe(d['title'])}</b>{who}", sVSub)])
    rows.append([Paragraph(f"Risk score {score_sum} (secondary; the verdict comes from the strongest evidence)", sVSub)])
    verdict_table = Table(rows, colWidths=[PAGE_W - 2 * MARGIN])
    verdict_table.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, -1), verdict_color),
        ("ROUNDEDCORNERS",(0, 0), (-1, -1), [5, 5, 5, 5]),
        ("TOPPADDING",    (0, 0), (-1, -1), 10),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
        ("LEFTPADDING",   (0, 0), (-1, -1), 10),
        ("RIGHTPADDING",  (0, 0), (-1, -1), 10),
    ]))
    story.append(verdict_table)
    story.append(Spacer(1, 6 * mm))
    story.append(_hr_thick)
    story.append(PageBreak())

    # ── 2. Executive Summary ─────────────────────────────────────────────────
    story.append(Paragraph("Executive Summary", sH1))
    story.append(_hr())

    col_w = (PAGE_W - 2 * MARGIN) / 5
    summary_data = [
        ["Verdict", "Confirmed attack", "Suspicious - review", "Context only", "Risk score"],
        [
            band,
            str(tier_counts["confirmed"]),
            str(tier_counts["suspicious"]),
            str(tier_counts["context"]),
            str(score_sum),
        ],
    ]
    summary_table = Table(summary_data, colWidths=[col_w] * 5)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND",    (0, 0), (-1, 0), C_PANEL),
        ("TEXTCOLOR",     (0, 0), (-1, 0), C_GREEN),
        ("FONTNAME",      (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 0), (-1, 0), 8),
        ("BACKGROUND",    (0, 1), (-1, 1), C_DARK),
        ("TEXTCOLOR",     (0, 1), (-1, 1), C_WHITE),
        ("FONTNAME",      (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE",      (0, 1), (-1, 1), 18),
        ("ALIGN",         (0, 0), (-1, -1), "CENTER"),
        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING",    (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ("GRID",          (0, 0), (-1, -1), 0.4, C_BORDER),
        # Colour-code the count cells
        ("TEXTCOLOR",     (0, 1), (0, 1), verdict_color),
        ("FONTSIZE",      (0, 1), (0, 1), 13),
        ("TEXTCOLOR",     (1, 1), (1, 1), C_RED    if tier_counts["confirmed"] else C_WHITE),
        ("TEXTCOLOR",     (2, 1), (2, 1), C_ORANGE if tier_counts["suspicious"] else C_WHITE),
        ("TEXTCOLOR",     (3, 1), (3, 1), C_BLUE),
        ("TEXTCOLOR",     (4, 1), (4, 1), C_GREEN),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 4 * mm))

    # Brief narrative
    story.append(Paragraph(
        f"<b>{_safe(verdict.get('decision', ''))}</b> DeepProbe analyzed memory image <b>{_safe(case)}</b> "
        f"(profile: {_safe(profile)}) and found <b>{tier_counts['confirmed']}</b> confirmed attack behaviour(s), "
        f"<b>{tier_counts['suspicious']}</b> suspicious finding(s) to review and <b>{tier_counts['context']}</b> "
        f"background observation(s), including <b>{len(correlated_findings)}</b> correlated chain(s).",
        sBody,
    ))
    for lim in verdict.get("limitations", []):
        story.append(Paragraph(f"<font color='#d29922'><b>Not visible to this scan:</b></font> {html_escape(lim)}",
                               sBodySmall))
    story.append(Paragraph(
        "<b>How to read this report:</b> <font color='#e74c3c'>Confirmed attack behaviour</font> is attacker "
        "activity on its own. <font color='#e67e22'>Suspicious - review</font> needs an analyst and may be "
        "legitimate. <font color='#3498db'>Context only</font> is background, not a problem by itself. The verdict "
        "is set by the strongest evidence. The risk score is kept for analysts and is dependency-aware: a memory "
        "region counts once however many checks point at it, and linked-indicator findings add only a "
        "corroboration bonus (weight x confidence x 0.5).", sBodySmall))
    story.append(Spacer(1, 4 * mm))

    # ── 3. High-Severity Findings ─────────────────────────────────────────────
    _order = {"confirmed": 0, "suspicious": 1, "context": 2}
    high_sev = [f for f in regular_findings if f.get("tier", "suspicious") in ("confirmed", "suspicious")]
    high_sev.sort(key=lambda f: (_order.get(f.get("tier"), 1), -int(f.get("weight", 0))))

    story.append(Paragraph(f"Findings that need attention  ({len(high_sev)})", sH1))
    story.append(_hr())

    if not high_sev:
        story.append(Paragraph("No confirmed or suspicious findings.", sBody))
    else:
        for f in high_sev:
            fid  = f.get("id", "")
            sev  = f.get("tier_label") or _weight_to_severity(f.get("weight", 0))
            sev_c = TIER_COLORS.get(f.get("tier"), C_BLUE)
            mitre = ", ".join(f.get("mitre", [])) or "—"
            narr  = _narrative(fid)
            ev    = f.get("evidence", [])
            fields = f.get("evidence_fields") or _det_map.get(fid, {}).get("evidence_fields") or []
            ev_lines = []
            for e in (ev if isinstance(ev, list) else [])[:3]:
                if not isinstance(e, dict):
                    continue
                keys = [k for k in fields if k in e and _safe(e[k]) != "—"] or list(e.keys())[:5]
                ev_lines.append("  |  ".join(f"{k}: {html_escape(_safe(e[k]))[:300]}" for k in keys[:16]))

            block = [
                Table(
                    [[Paragraph(f.get("title", fid), sH2),
                      Paragraph(f"{sev}", sBodySmall)]],
                    colWidths=[PAGE_W - 2 * MARGIN - 48 * mm, 48 * mm],
                    style=TableStyle([
                        ("BACKGROUND",    (0, 0), (-1, -1), C_PANEL),
                        ("LINEBELOW",     (0, 0), (-1, -1), 1.5, sev_c),
                        ("TOPPADDING",    (0, 0), (-1, -1), 5),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                        ("LEFTPADDING",   (0, 0), (0, -1),  6),
                        ("RIGHTPADDING",  (-1, 0), (-1, -1), 6),
                        ("VALIGN",        (0, 0), (-1, -1), "MIDDLE"),
                        ("TEXTCOLOR",     (1, 0), (1, 0),   sev_c),
                        ("FONTNAME",      (1, 0), (1, 0),   "Helvetica-Bold"),
                        ("ALIGN",         (1, 0), (1, 0),   "RIGHT"),
                    ]),
                ),
                Paragraph("<b>MITRE ATT&amp;CK:</b> " + html_escape("; ".join(
                    f"{m['technique']} {m['name']} ({m['basis']}, {m['confidence']} confidence)"
                    for m in f.get("attack_mappings", [])) or _mitre_labels(f.get('mitre', []))), sTag),
                Paragraph(narr, sBody),
            ]
            if f.get("who"):
                block.append(Paragraph(f"<b>About:</b> {_safe(f['who'])}", sBodySmall))
            for line in ev_lines:
                block.append(Paragraph(f"<i>{line}</i>", sBodySmall))
            if len(ev) > len(ev_lines):
                block.append(Paragraph(f"<i>... {len(ev) - len(ev_lines)} more evidence item(s) in findings.jsonl</i>",
                                       sBodySmall))
            srcs = _sources(fid)
            block.append(Paragraph(
                f"<b>Finding ID:</b> {fid}  |  <b>Evidence tier:</b> {html_escape(_safe(f.get('tier_label')))}  |  "
                f"<b>Risk points:</b> {f.get('score_contribution', f.get('weight', 0))}"
                + (f" ({html_escape(f.get('score_note', ''))})" if f.get("score_note") else "")
                + (f"  |  <b>Source plugins:</b> {html_escape(srcs)} (raw output in artifacts/)" if srcs else ""),
                sBodySmall))
            if f.get("alternatives"):
                block.append(Paragraph(f"<b>Alternative explanations:</b> {html_escape(f['alternatives'])}",
                                       sBodySmall))
            if f.get("next_step"):
                block.append(Paragraph(f"<b>Next step:</b> {_safe(f['next_step'])}", sBody))
            block.append(Spacer(1, 3 * mm))
            story.append(KeepTogether(block))

    # ── 4. Correlated Attack Chains ───────────────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph(f"Correlated Attack Chains  ({len(correlated_findings)})", sH1))
    story.append(_hr())

    if not correlated_findings:
        story.append(Paragraph(
            "No correlated attack chains were produced. This is expected when findings "
            "are isolated (no shared process IDs) or when the image has low activity.",
            sBody,
        ))
    else:
        for cf in sorted(correlated_findings, key=lambda f: f.get("weight", 0), reverse=True):
            fid    = cf.get("id", "")
            chains = cf.get("correlated_chains", [])
            narr   = _narrative(fid, cf)
            mitre_str = ', '.join(cf.get('mitre', [])) or '—'

            chain_block = [
                Paragraph(cf.get("title", fid), sH2),
                Paragraph(f"<b>Weight:</b> {cf.get('weight', 0)}  |  "
                          f"<b>MITRE:</b> {html_escape(_mitre_labels(cf.get('mitre', [])))}", sTag),
                Paragraph(narr, sBody),
            ]
            ex = cf.get("explanation") or {}
            if "relationship" not in ex:
                from .narrative import explain as _explain
                ex = _explain(cf)
            for head, key in (("What cannot be concluded yet", "cannot_conclude"),
                              ("Alternative explanations", "alternatives"), ("How to validate", "validation_steps")):
                if ex.get(key):
                    chain_block.append(Paragraph(f"<b>{head}:</b> " + html_escape(" | ".join(ex[key][:4])),
                                                 sBodySmall))

            for item in chains:
                corr_type = item.get("correlation_type", "")
                sub_findings = item.get("correlated_findings", [])

                if corr_type == "system_wide" or fid == "correlation_system_wide":
                    # System-wide: show layers and contributing findings per layer
                    layers = item.get("layers_involved", [])
                    layers_str = ", ".join(layers) if layers else "multiple layers"
                    chain_block.append(
                        Paragraph(
                            f"  <b>Layers affected:</b> {layers_str}",
                            sBodySmall,
                        )
                    )
                    # Group sub-findings by layer
                    layer_groups: dict = {}
                    for sf in sub_findings:
                        layer = sf.get("layer", "unknown")
                        layer_groups.setdefault(layer, []).append(
                            sf.get("title") or sf.get("finding_id", "?")
                        )
                    for layer, titles in sorted(layer_groups.items()):
                        chain_block.append(
                            Paragraph(
                                f"    [{layer.upper()}]: {', '.join(titles)}",
                                sBodySmall,
                            )
                        )
                else:
                    pid = item.get("correlated_pid", "?")
                    confidence = item.get("confidence", "")
                    conf_label = (
                        f"[{confidence.upper()}]  " if confidence else ""
                    )
                    sub_titles = ", ".join(
                        sf.get("title") or sf.get("finding_id", "?")
                        for sf in sub_findings
                    ) or "—"
                    chain_block.append(
                        Paragraph(
                            f"  {conf_label}{'Host-wide' if str(pid) in ('host', 'system-wide') else 'PID ' + str(pid)}: "
                            f"{html_escape(sub_titles)}",
                            sBodySmall,
                        )
                    )

            chain_block.append(Spacer(1, 3 * mm))
            story.append(KeepTogether(chain_block))

    # ── 4b. Sections shared with the UI and HTML report ───────────────────────
    try:
        from .report_sections import build as _build_sections
        from .timeline import read_timeline as _read_tl
        _sections = _build_sections(findings, summary or {}, _read_tl(Path(out_path).parent / "timeline.csv"))
    except Exception as _e:
        _sections = [{"title": "Additional sections unavailable", "intro": str(_e), "columns": [], "rows": []}]
    for sec in _sections:
        story.append(PageBreak())
        story.append(Paragraph(html_escape(sec["title"]), sH1))
        story.append(_hr())
        if sec.get("intro"):
            story.append(Paragraph(html_escape(sec["intro"]), sBody))
            story.append(Spacer(1, 2 * mm))
        if sec["columns"] and sec["rows"]:
            n = len(sec["columns"])
            width = PAGE_W - 2 * MARGIN
            data = [[Paragraph(f"<b>{html_escape(c)}</b>", sBodySmall) for c in sec["columns"]]]
            for r in sec["rows"]:
                data.append([Paragraph(html_escape(str(c)), sBodySmall) for c in r])
            t = Table(data, colWidths=[width / n] * n, repeatRows=1)
            t.setStyle(_table_style())
            story.append(t)
        if sec.get("note"):
            story.append(Spacer(1, 2 * mm))
            story.append(Paragraph(f"<i>{html_escape(sec['note'])}</i>", sBodySmall))

    # ── 5. Timeline Events ────────────────────────────────────────────────────
    tl_rows: List[Dict] = []
    tl_path = Path(out_path).parent / "timeline.csv"
    if tl_path.exists():
        import csv as _csv
        with open(tl_path, newline="", encoding="utf-8", errors="replace") as fh:
            for row in _csv.DictReader(fh):
                tl_rows.append({"Timestamp": (row.get("Timestamp") or "")[:19],
                                "Artifact": row.get("Artifact", ""),
                                "Path": (f"PID {row['PID']} (parent {row.get('PPID') or '?'}): " if row.get("PID") else "")
                                        + row.get("Description", ""),
                                "Exec": row.get("EstablishesExecution", ""), "Class": row.get("Class", "")})

    story.append(PageBreak())
    story.append(Paragraph(f"Timeline  ({len(tl_rows)} events, UTC)", sH1))
    story.append(_hr())
    from .timeline import KEY_MOMENTS_NOTE
    story.append(Paragraph(html_escape(KEY_MOMENTS_NOTE) + " Events are grouped by type: only process creation, "
                           "recovered connections and recorded task/shell runs are records of activity at that time; "
                           "UserAssist and Shimcache are historical records.", sBody))
    story.append(Spacer(1, 2 * mm))

    def _tl_table(rows, limit):
        data = [["Timestamp", "Artifact", "Detail"]]
        for r in sorted(rows, key=lambda x: x["Timestamp"])[:limit]:
            data.append([Paragraph(_safe(r["Timestamp"]), sBodySmall), Paragraph(_safe(r["Artifact"]), sBodySmall),
                         Paragraph(_safe(r["Path"]), sBodySmall)])
        t = Table(data, colWidths=[38 * mm, 38 * mm, PAGE_W - 2 * MARGIN - 76 * mm])
        t.setStyle(_table_style())
        return t

    if not tl_rows:
        story.append(Paragraph(
            "No timeline events found (process start times, connection times, Shimcache, "
            "Amcache, scheduled-task runs or shell history).",
            sBody,
        ))
    else:
        groups: Dict[str, List[Dict]] = {}
        for r in tl_rows:
            groups.setdefault(r.get("Class") or ("Execution and acquisition" if r["Exec"] != "no"
                                                 else "Historical metadata"), []).append(r)
        order = ["Memory acquisition boundary", "Process creation", "Network connection evidence",
                 "Direct execution evidence", "Persistence configuration", "Historical user-interaction evidence",
                 "Historical compatibility-cache observation"]
        for cls in order + [c for c in groups if c not in order]:
            if cls not in groups:
                continue
            story.append(Paragraph(f"{cls} ({len(groups[cls])})", sH2))
            story.append(_tl_table(groups[cls], 40))
            story.append(Spacer(1, 3 * mm))

    # ── 6. All Findings Reference Table ──────────────────────────────────────
    story.append(PageBreak())
    story.append(Paragraph(f"All Findings Reference  ({len(findings)})", sH1))
    story.append(_hr())

    all_data = [["#", "Finding", "Evidence", "Points", "MITRE ATT&CK"]]
    _o = {"confirmed": 0, "suspicious": 1, "context": 2}
    for i, f in enumerate(sorted(findings, key=lambda f: (_o.get(f.get("tier"), 1), -int(f.get("weight", 0)))), 1):
        fid  = f.get("id", "")
        sev  = {"confirmed": "Confirmed", "suspicious": "Suspicious", "context": "Context"}.get(
            f.get("tier"), _weight_to_severity(f.get("weight", 0)))
        mitre_str = ", ".join(f.get("mitre", [])) or "—"
        all_data.append([
            Paragraph(str(i), sBodySmall),
            Paragraph(f.get("title", fid), sBodySmall),
            Paragraph(sev, sBodySmall),
            Paragraph(str(f.get("weight", 0)), sBodySmall),
            Paragraph(mitre_str, sBodySmall),
        ])

    col_w_all = PAGE_W - 2 * MARGIN
    ref_table = Table(
        all_data,
        colWidths=[8 * mm, col_w_all * 0.37, 18 * mm, 12 * mm, col_w_all - 8 * mm - col_w_all * 0.37 - 18 * mm - 12 * mm],
    )
    ref_table.setStyle(_table_style())
    story.append(ref_table)

    # ── Footer / Build ────────────────────────────────────────────────────────
    def _footer(canvas, doc):
        canvas.saveState()
        # Dark page background (called before the page's flowables are drawn).
        canvas.setFillColor(C_DARK)
        canvas.rect(0, 0, PAGE_W, PAGE_H, stroke=0, fill=1)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(C_MUTED)
        canvas.drawString(MARGIN, 10 * mm,
            f"DeepProbe Memory Forensics  |  Case: {case}  |  {now_str}")
        canvas.drawRightString(PAGE_W - MARGIN, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    try:
        doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
        print(f"PDF report: {out_path}")
    except Exception as exc:
        print(f"[WARN] PDF generation failed: {exc}")



def render_html(case: str, profile: str, score_sum: int, band: str, findings: List[Dict[str, Any]],
                detections_config: Dict[str, Any], baseline_config: Dict[str, Any],
                verdict: Dict[str, Any] | None = None, summary: Dict[str, Any] | None = None,
                timeline_rows: List[Dict[str, str]] | None = None) -> str:
    """Standalone HTML report that leads with the decision, for readers without forensics training."""
    verdict = verdict or {"level": band, "decision": "", "drivers": [], "counts": {}}
    order = {"confirmed": 0, "suspicious": 1, "context": 2}
    findings = sorted(findings, key=lambda f: (order.get(f.get("tier"), 1), -int(f.get("weight", 0))))
    colors = {"Critical": "#e5534b", "High": "#e0823d", "Medium": "#d4b43f", "Low": "#58a6ff",
              "Informational": "#3fb950", "Inconclusive": "#8b949e"}
    tier_names = {"confirmed": "Confirmed attack behaviour", "suspicious": "Suspicious - review",
                  "context": "Context only"}
    tier_help = {"confirmed": "Attacker activity on its own. Escalate.",
                 "suspicious": "Needs an analyst; may be legitimate.",
                 "context": "Background facts; not a problem by themselves."}
    counts = {t: sum(1 for f in findings if f.get("tier") == t) for t in tier_names}
    vcol = colors.get(band, "#8b949e")

    drivers = "".join(
        f"<li><b>{html_escape(d['title'])}</b>"
        + (f" <span class='who'>{html_escape(d['who'])}</span>" if d.get("who") else "")
        + f"<div class='next'>Next step: {html_escape(d['next_step'])}</div></li>"
        for d in verdict.get("drivers", []))

    sections = []
    for tier, name in tier_names.items():
        group = [f for f in findings if f.get("tier", "suspicious") == tier]
        if not group:
            continue
        cards = []
        for f in group:
            ev = f.get("correlated_chains") or f.get("evidence", [])
            cards.append(f"""
<details class="finding {tier}" {'open' if tier == 'confirmed' else ''}>
  <summary><span class="ftitle">{html_escape(f.get('title', f.get('id')))}</span>
    <span class="meta">{html_escape(f.get('who', ''))}</span></summary>
  <div class="body">
    <p class="next"><b>Next step:</b> {html_escape(f.get('next_step', ''))}</p>
    <p>{html_escape(f.get('narrative') or render_html_explanation(f.get('id', ''), f, detections_config, baseline_config))}</p>
    {('<p class="small"><b>Alternative explanations:</b> ' + html_escape(f['alternatives']) + '</p>') if f.get('alternatives') else ''}
    <div class="evidence"><b>Evidence</b>{render_html_evidence(f.get('id', ''), ev)}</div>
    <p class="small">Rule <code>{html_escape(f.get('id', ''))}</code> · {html_escape(', '.join(f.get('mitre', [])))}
      · {f.get('score_contribution', f.get('weight', 0))} risk points{(' (' + html_escape(f.get('score_note', '')) + ')') if f.get('score_note') else ''}{(' · first seen ' + html_escape(str(f.get('time_utc')))) if f.get('time_utc') not in (None, 'unknown') else ''}</p>
  </div>
</details>""")
        sections.append(f"<h2>{name} <span class='count'>{len(group)}</span></h2>"
                        f"<p class='small'>{tier_help[tier]}</p>{''.join(cards)}")
    body = "".join(sections) or "<p>No findings were produced by the checks that ran.</p>"
    try:
        from .report_sections import build as _build_sections
        for sec in _build_sections(findings, summary or {}, timeline_rows or []):
            head = "".join(f"<th>{html_escape(c)}</th>" for c in sec["columns"])
            rows = "".join("<tr>" + "".join(f"<td>{html_escape(str(c))}</td>" for c in r) + "</tr>"
                           for r in sec["rows"])
            body += (f"<h2>{html_escape(sec['title'])}</h2><p class='small'>{html_escape(sec.get('intro', ''))}</p>"
                     + (f"<div class='evidence'><table class='ev'><tr>{head}</tr>{rows}</table></div>" if rows else "")
                     + (f"<p class='small'><i>{html_escape(sec['note'])}</i></p>" if sec.get("note") else ""))
    except Exception as e:
        body += f"<p class='small'>Additional sections unavailable: {html_escape(str(e))}</p>"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>DeepProbe report - {html_escape(case)}</title>
<style>
body{{margin:0;background:#0f1318;color:#d6dde4;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Arial,sans-serif}}
main{{max-width:1000px;margin:0 auto;padding:28px 22px 60px}}
h1{{font-size:24px;margin:0}} h2{{font-size:17px;margin:34px 0 4px}}
.sub,.small{{color:#8a97a4;font-size:13px}} code{{font:12px ui-monospace,Menlo,Consolas,monospace;background:#0b0f13;border:1px solid #2a333d;border-radius:4px;padding:1px 4px;word-break:break-all}}
.verdict{{margin-top:18px;border:1px solid {vcol};border-left:6px solid {vcol};border-radius:10px;padding:16px 20px;background:#161c23}}
.level{{font-size:22px;font-weight:800;color:{vcol};letter-spacing:.02em}}
.decision{{font-size:16px;font-weight:600;margin:4px 0 10px}}
.verdict ul{{margin:0;padding-left:18px}} .verdict li{{margin:6px 0}}
.who{{color:#8a97a4}} .next{{color:#b6c2cf;font-size:13.5px}}
.chips{{display:flex;gap:10px;flex-wrap:wrap;margin-top:14px}}
.chip{{background:#161c23;border:1px solid #2a333d;border-radius:8px;padding:8px 12px;font-size:13px}} .chip b{{font-size:18px;margin-right:6px}}
.c1 b{{color:#e5534b}} .c2 b{{color:#e0823d}} .c3 b{{color:#58a6ff}}
.count{{background:#2a333d;border-radius:10px;padding:1px 8px;font-size:12px;vertical-align:2px}}
details.finding{{background:#161c23;border:1px solid #2a333d;border-left:4px solid #2a333d;border-radius:8px;margin:8px 0;padding:0}}
details.confirmed{{border-left-color:#e5534b}} details.suspicious{{border-left-color:#e0823d}} details.context{{border-left-color:#58a6ff}}
summary{{cursor:pointer;padding:11px 14px;list-style:none;display:flex;justify-content:space-between;gap:12px}}
summary::-webkit-details-marker{{display:none}} .ftitle{{font-weight:600}} .meta{{color:#8a97a4;font-size:13px;text-align:right}}
.body{{padding:0 14px 12px}} .evidence{{background:#0b0f13;border:1px solid #2a333d;border-radius:6px;padding:8px 10px;font-size:13px;overflow-x:auto}}
.evidence ul{{margin:4px 0 0;padding-left:18px}}
table.ev{{border-collapse:collapse;width:100%;margin:6px 0;font-size:12.5px}} table.ev th,table.ev td{{border-bottom:1px solid #2a333d;padding:4px 6px;text-align:left;vertical-align:top;word-break:break-word}}
table.ev th{{color:#8a97a4;font-weight:600}} table.ev td:nth-child(-n+2){{white-space:nowrap}}
footer{{margin-top:36px;color:#8a97a4;font-size:12px;border-top:1px solid #2a333d;padding-top:12px}}
</style></head><body><main>
<h1>DeepProbe memory analysis</h1>
<div class="sub">Case <code>{html_escape(case)}</code> · {html_escape(profile)} · generated {html_escape(now_iso())}</div>
<section class="verdict">
  <div class="level">{html_escape(band.upper())}</div>
  <div class="decision">{html_escape(verdict.get('decision', ''))}</div>
  {('<div class="small">Why:</div><ul>' + drivers + '</ul>') if drivers else ''}
  <div class="small" style="margin-top:10px">Risk score {score_sum}: dependency-aware total kept for analysts (a memory region counts once; linked-indicator findings add only a corroboration bonus). The verdict is set by the strongest evidence, not by this number.</div>
</section>
{('<section class="verdict" style="border-color:#d29922;border-left-color:#d29922"><b style="color:#d29922">What this scan could not see</b><ul>' + ''.join('<li>' + html_escape(x) + '</li>' for x in verdict.get('limitations', [])) + '</ul></section>') if verdict.get('limitations') else ''}
<div class="chips">
  <div class="chip c1"><b>{counts['confirmed']}</b>Confirmed attack behaviour</div>
  <div class="chip c2"><b>{counts['suspicious']}</b>Suspicious - review</div>
  <div class="chip c3"><b>{counts['context']}</b>Context only</div>
</div>
{body}
<footer>Generated by DeepProbe from Volatility 3 output. Raw plugin results are in the artifacts/ folder; plugin and rule coverage is in run_summary.json.</footer>
</main></body></html>"""
