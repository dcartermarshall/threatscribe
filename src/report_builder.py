"""
ThreatScribe — Report builder.

Renders the structured JSON incident report as a polished Markdown document
suitable for sharing with leadership, sticking in a ticket, or pasting into
a postmortem doc. Also writes the JSON for machine-readability.

Healthcare-aware: HIPAA exposure section is always rendered, even when no
PHI was touched (negative evidence is still evidence).
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# -----------------------------------------------------------------------------
# Severity → emoji + color cue (used by Markdown renderers like GitHub)
# -----------------------------------------------------------------------------
_SEVERITY_BADGE = {
    "Critical": "🔴 **CRITICAL**",
    "High": "🟠 **HIGH**",
    "Medium": "🟡 **MEDIUM**",
    "Low": "🟢 **LOW**",
}


def _badge(severity: str) -> str:
    return _SEVERITY_BADGE.get(severity, f"**{severity}**")


def _safe_get(d: dict[str, Any], key: str, default: Any = None) -> Any:
    return d.get(key, default) if isinstance(d, dict) else default


# -----------------------------------------------------------------------------
# Section renderers
# -----------------------------------------------------------------------------
def _render_header(report: dict[str, Any], meta: dict[str, Any]) -> str:
    classification = _safe_get(report, "incident_classification", {})
    severity = _safe_get(classification, "severity", "Unknown")
    confidence = _safe_get(classification, "confidence", "Unknown")
    category = _safe_get(classification, "category", "Unknown")

    return (
        f"# Incident Response Report\n\n"
        f"**Severity:** {_badge(severity)}  \n"
        f"**Category:** {category}  \n"
        f"**Confidence:** {confidence}  \n"
        f"**Generated:** {meta['generated_at']}  \n"
        f"**Analyst Tooling:** ThreatScribe v{meta['version']} "
        f"(model: `{meta['model']}`)\n\n"
        f"---\n"
    )


def _render_executive_summary(report: dict[str, Any]) -> str:
    summary = _safe_get(report, "executive_summary", "_No executive summary returned._")
    rationale = _safe_get(_safe_get(report, "incident_classification", {}), "rationale", "")
    out = f"## Executive Summary\n\n{summary}\n"
    if rationale:
        out += f"\n**Severity rationale:** {rationale}\n"
    return out + "\n"


def _render_timeline(report: dict[str, Any]) -> str:
    timeline = _safe_get(report, "timeline", [])
    if not timeline:
        return "## Timeline\n\n_No timeline events extracted._\n\n"

    lines = ["## Timeline\n", "| Timestamp | Source | Event | Significance |", "|---|---|---|---|"]
    for entry in timeline:
        ts = _safe_get(entry, "timestamp", "?").replace("|", "\\|")
        src = _safe_get(entry, "source", "?").replace("|", "\\|")
        ev = _safe_get(entry, "event", "?").replace("|", "\\|").replace("\n", " ")
        sig = _safe_get(entry, "significance", "?").replace("|", "\\|").replace("\n", " ")
        lines.append(f"| `{ts}` | {src} | {ev} | {sig} |")
    return "\n".join(lines) + "\n\n"


def _render_iocs(report: dict[str, Any]) -> str:
    iocs = _safe_get(report, "indicators_of_compromise", {})
    if not iocs:
        return "## Indicators of Compromise\n\n_No IOCs extracted._\n\n"

    out = ["## Indicators of Compromise\n"]
    label_map = {
        "ip_addresses": "IP Addresses",
        "domains": "Domains",
        "file_hashes": "File Hashes",
        "user_accounts": "User Accounts",
        "processes": "Processes / Commands",
        "other": "Other",
    }
    for key, label in label_map.items():
        items = _safe_get(iocs, key, []) or []
        if not items:
            continue
        out.append(f"### {label}\n")
        for item in items:
            value = _safe_get(item, "value", "?")
            context = _safe_get(item, "context", "")
            extra = ""
            if "type" in item:
                extra = f" ({item['type']})"
            out.append(f"- `{value}`{extra} — {context}")
        out.append("")
    return "\n".join(out) + "\n"


def _render_mitre(report: dict[str, Any]) -> str:
    mappings = _safe_get(report, "mitre_attack_mapping", [])
    if not mappings:
        return "## MITRE ATT&CK Mapping\n\n_No techniques mapped._\n\n"

    lines = [
        "## MITRE ATT&CK Mapping\n",
        "| Tactic | Technique | Evidence |",
        "|---|---|---|",
    ]
    for m in mappings:
        tactic = _safe_get(m, "tactic", "?").replace("|", "\\|")
        tid = _safe_get(m, "technique_id", "?")
        tname = _safe_get(m, "technique_name", "?").replace("|", "\\|")
        evidence = _safe_get(m, "evidence", "?").replace("|", "\\|").replace("\n", " ")
        # Link to ATT&CK technique page
        if tid and tid.startswith("T"):
            base = tid.split(".")[0]
            url = (
                f"https://attack.mitre.org/techniques/{base}/{tid.split('.')[1]}/"
                if "." in tid
                else f"https://attack.mitre.org/techniques/{tid}/"
            )
            tech_cell = f"[{tid}]({url}) — {tname}"
        else:
            tech_cell = f"{tid} — {tname}"
        lines.append(f"| {tactic} | {tech_cell} | {evidence} |")
    return "\n".join(lines) + "\n\n"


def _render_assets(report: dict[str, Any]) -> str:
    assets = _safe_get(report, "affected_assets", [])
    if not assets:
        return ""
    lines = ["## Affected Assets\n", "| Asset | Type | Impact |", "|---|---|---|"]
    for a in assets:
        lines.append(
            f"| {_safe_get(a, 'asset', '?')} | {_safe_get(a, 'type', '?')} | "
            f"{_safe_get(a, 'impact', '?').replace(chr(10), ' ')} |"
        )
    return "\n".join(lines) + "\n\n"


def _render_phi(report: dict[str, Any]) -> str:
    phi = _safe_get(report, "phi_hipaa_exposure")
    if not phi:
        return ""
    exposure = _safe_get(phi, "exposure_detected")
    badge = "🚨 **PHI EXPOSURE INDICATORS PRESENT**" if exposure else "✅ No PHI exposure indicators in evidence"
    return (
        "## HIPAA / PHI Exposure Assessment\n\n"
        f"{badge}\n\n"
        f"**Details:** {_safe_get(phi, 'details', '_(none provided)_')}\n\n"
        f"**Breach Notification Implications:** {_safe_get(phi, 'breach_notification_implications', '_(none provided)_')}\n\n"
        "_Reminder: This is automated triage. All HIPAA breach determinations "
        "must go through the Privacy Officer and Security Officer per "
        "45 CFR §§ 164.400-414._\n\n"
    )


def _render_actions(report: dict[str, Any]) -> str:
    actions = _safe_get(report, "containment_actions", [])
    if not actions:
        return ""
    lines = ["## Containment Actions\n", "| Priority | Action | Owner |", "|---|---|---|"]
    for a in actions:
        lines.append(
            f"| {_safe_get(a, 'priority', '?')} | "
            f"{_safe_get(a, 'action', '?').replace(chr(10), ' ')} | "
            f"{_safe_get(a, 'owner', '?')} |"
        )
    return "\n".join(lines) + "\n\n"


def _render_remediation(report: dict[str, Any]) -> str:
    rec = _safe_get(report, "remediation_recommendations", [])
    if not rec:
        return ""
    out = ["## Remediation Recommendations\n"]
    for r in rec:
        area = _safe_get(r, "area", "?")
        recommendation = _safe_get(r, "recommendation", "?")
        out.append(f"- **{area}** — {recommendation}")
    return "\n".join(out) + "\n\n"


def _render_lessons(report: dict[str, Any]) -> str:
    lessons = _safe_get(report, "lessons_learned", [])
    if not lessons:
        return ""
    return "## Lessons Learned\n\n" + "\n".join(f"- {l}" for l in lessons) + "\n\n"


def _render_open_questions(report: dict[str, Any]) -> str:
    qs = _safe_get(report, "open_questions", [])
    if not qs:
        return ""
    return "## Open Questions\n\n" + "\n".join(f"- {q}" for q in qs) + "\n\n"


def _render_frameworks(report: dict[str, Any]) -> str:
    fws = _safe_get(report, "frameworks_referenced", [])
    if not fws:
        return ""
    return "## Frameworks Referenced\n\n" + ", ".join(fws) + "\n\n"


def _render_footer(meta: dict[str, Any]) -> str:
    return (
        "---\n\n"
        f"_Generated by **ThreatScribe** — AI-powered IR report generator. "
        f"Model: `{meta['model']}` · Tokens: "
        f"{meta['input_tokens']:,} in / {meta['output_tokens']:,} out._\n"
    )


# -----------------------------------------------------------------------------
# Public API
# -----------------------------------------------------------------------------
def render_markdown(
    report: dict[str, Any],
    model: str,
    input_tokens: int,
    output_tokens: int,
    version: str = "1.0.0",
) -> str:
    """Render a full Markdown incident report from the structured JSON."""
    meta = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "version": version,
        "model": model,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
    }

    sections = [
        _render_header(report, meta),
        _render_executive_summary(report),
        _render_timeline(report),
        _render_iocs(report),
        _render_mitre(report),
        _render_assets(report),
        _render_phi(report),
        _render_actions(report),
        _render_remediation(report),
        _render_lessons(report),
        _render_open_questions(report),
        _render_frameworks(report),
        _render_footer(meta),
    ]
    return "".join(sections)


def write_outputs(
    report: dict[str, Any],
    markdown: str,
    output_dir: Path | str,
    incident_name: str,
) -> tuple[Path, Path]:
    """Write both Markdown and JSON to disk. Returns (md_path, json_path)."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in incident_name)
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    base = f"{timestamp}_{safe_name}"

    md_path = out / f"{base}.md"
    json_path = out / f"{base}.json"

    md_path.write_text(markdown, encoding="utf-8")
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    return md_path, json_path
