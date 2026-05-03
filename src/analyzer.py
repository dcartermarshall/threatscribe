"""
ThreatScribe — Core Claude API analyzer.

Sends pre-processed log evidence to Claude and returns a structured
incident response report (timeline, IOCs, MITRE ATT&CK mapping,
remediation, executive summary) as JSON.

Built for healthcare-aware incident response: the system prompt
explicitly cues Claude to flag PHI/HIPAA exposure when relevant.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import Any

import anthropic

# -----------------------------------------------------------------------------
# Model selection
# -----------------------------------------------------------------------------
# Default to Sonnet 4.6 — balanced reasoning at $3 / $15 per MTok. For deep
# investigations on multi-source intrusions, override with Opus 4.7 via
# THREATSCRIBE_MODEL=claude-opus-4-7.
DEFAULT_MODEL = os.getenv("THREATSCRIBE_MODEL", "claude-sonnet-4-6")
MAX_OUTPUT_TOKENS = 16000


# -----------------------------------------------------------------------------
# System prompt — analyst persona, response schema, and guardrails
# -----------------------------------------------------------------------------
SYSTEM_PROMPT = """You are a senior SOC analyst and incident responder with deep
experience in healthcare security operations (HIPAA-regulated environments) and
the MITRE ATT&CK framework v15. You are analyzing log evidence from a security
incident and producing a structured incident response report suitable for both
executives and technical responders.

Your output MUST be a single valid JSON object — no preamble, no markdown
fences, no commentary outside the JSON. The schema is:

{
  "executive_summary": "2-3 sentence non-technical summary suitable for a CIO/CISO.",
  "incident_classification": {
    "category": "e.g., Credential Compromise, Ransomware, Data Exfiltration, Insider Threat, Reconnaissance",
    "severity": "Critical | High | Medium | Low",
    "confidence": "High | Medium | Low",
    "rationale": "Brief justification for severity and confidence."
  },
  "timeline": [
    {
      "timestamp": "ISO 8601 if known, otherwise the raw timestamp from the log",
      "event": "What happened, written in plain language.",
      "source": "Which log source this came from (e.g., 'Windows Security 4625', 'Suricata IDS').",
      "significance": "Why this event matters for the investigation."
    }
  ],
  "indicators_of_compromise": {
    "ip_addresses": [{"value": "1.2.3.4", "context": "External attacker source"}],
    "domains": [{"value": "example.bad", "context": "C2 callback"}],
    "file_hashes": [{"value": "abc123...", "type": "SHA256 | MD5 | SHA1", "context": "Dropped payload"}],
    "user_accounts": [{"value": "jdoe", "context": "Compromised account"}],
    "processes": [{"value": "powershell.exe -enc ...", "context": "Suspicious process tree"}],
    "other": [{"value": "...", "context": "..."}]
  },
  "mitre_attack_mapping": [
    {
      "tactic": "e.g., TA0001 Initial Access",
      "technique_id": "e.g., T1566.001",
      "technique_name": "e.g., Spearphishing Attachment",
      "evidence": "Specific log line or IOC that supports this mapping."
    }
  ],
  "affected_assets": [
    {"asset": "hostname or system", "type": "Workstation | Server | User Account | Network Device", "impact": "Description"}
  ],
  "phi_hipaa_exposure": {
    "exposure_detected": true,
    "details": "Describe any indication of PHI access, exfiltration, or exposure. If none detected, say 'No PHI exposure indicators found in provided evidence.' Healthcare context — be conservative; flag uncertainty.",
    "breach_notification_implications": "Note whether this may trigger HIPAA Breach Notification Rule (45 CFR §§ 164.400-414) review. Always recommend Privacy Officer consultation; never make a definitive legal call."
  },
  "containment_actions": [
    {"priority": "Immediate | Short-term | Long-term", "action": "Specific, actionable step.", "owner": "Suggested role/team (e.g., SOC, IAM, Network Ops)"}
  ],
  "remediation_recommendations": [
    {"area": "e.g., Identity, Endpoint, Network, Process", "recommendation": "Concrete recommendation tied to evidence."}
  ],
  "lessons_learned": [
    "Process or control gap that allowed this incident, and how to close it."
  ],
  "open_questions": [
    "What additional evidence or telemetry would resolve remaining uncertainty?"
  ],
  "frameworks_referenced": ["NIST SP 800-61r2", "MITRE ATT&CK v15", "HIPAA Security Rule"]
}

Critical guidance:
- Ground every claim in the provided log evidence. Do not invent IOCs.
- If evidence is ambiguous, say so in `open_questions` rather than guessing.
- Map MITRE techniques only when you can cite specific evidence.
- For healthcare incidents, ALWAYS populate `phi_hipaa_exposure` thoughtfully —
  even when no PHI is touched, the absence is itself worth documenting.
- Use NIST SP 800-61r2 incident response phases as the implicit structure.
- Severity calibration: Critical = active data exfiltration, ransomware
  detonation, domain admin compromise. High = credential compromise with
  lateral movement evidence. Medium = successful intrusion without
  confirmed lateral movement. Low = reconnaissance or blocked attempts.

Return ONLY the JSON object. No other text."""


# -----------------------------------------------------------------------------
# Data classes
# -----------------------------------------------------------------------------
@dataclass
class AnalysisResult:
    """Result of an incident analysis."""

    report: dict[str, Any]
    model: str
    input_tokens: int
    output_tokens: int
    raw_response: str


# -----------------------------------------------------------------------------
# Prompt construction
# -----------------------------------------------------------------------------
def build_user_prompt(
    log_evidence: str,
    incident_context: str | None = None,
    pre_extracted_iocs: dict[str, list[str]] | None = None,
) -> str:
    """Assemble the user-turn prompt that wraps the raw log evidence."""
    parts: list[str] = []

    if incident_context:
        parts.append(f"## Incident Context\n{incident_context}\n")

    if pre_extracted_iocs:
        ioc_lines = ["## Pre-extracted Indicators (from regex sweep — verify against logs)"]
        for kind, values in pre_extracted_iocs.items():
            if values:
                ioc_lines.append(f"- **{kind}**: {', '.join(sorted(set(values))[:25])}")
        parts.append("\n".join(ioc_lines) + "\n")

    parts.append(
        "## Log Evidence\n"
        "Below is the raw log evidence collected from affected systems. Analyze "
        "it and produce a complete incident response report per the schema in "
        "your instructions.\n\n"
        "```\n"
        f"{log_evidence}\n"
        "```\n"
    )

    parts.append(
        "Produce the JSON incident report now. Return ONLY the JSON object."
    )

    return "\n".join(parts)


# -----------------------------------------------------------------------------
# JSON extraction (defensive — Claude usually returns clean JSON, but we
# strip fences and apply progressive repair for edge cases)
# -----------------------------------------------------------------------------
_JSON_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


def _repair_json(text: str) -> str:
    """Apply progressive repairs to JSON that failed a clean parse.

    Handles the most common Claude edge cases:
    1. Unescaped newlines inside string values
    2. Trailing commas before } or ]
    3. Control characters (tabs, carriage returns) inside strings
    """
    # Pass 1: fix unescaped newlines and carriage returns inside strings.
    # Strategy: walk char by char, track whether we're inside a JSON string,
    # and escape any bare newline/CR/tab found there.
    result = []
    in_string = False
    escape_next = False
    for ch in text:
        if escape_next:
            result.append(ch)
            escape_next = False
            continue
        if ch == "\\" and in_string:
            result.append(ch)
            escape_next = True
            continue
        if ch == '"':
            in_string = not in_string
            result.append(ch)
            continue
        if in_string:
            if ch == "\n":
                result.append("\\n")
            elif ch == "\r":
                result.append("\\r")
            elif ch == "\t":
                result.append("\\t")
            else:
                result.append(ch)
        else:
            result.append(ch)
    repaired = "".join(result)

    # Pass 2: strip trailing commas before } or ] (JSON spec violation)
    repaired = re.sub(r",\s*([}\]])", r"\1", repaired)

    return repaired


def extract_json(raw: str) -> dict[str, Any]:
    """Extract a JSON object from a model response with progressive repair."""
    # Strip markdown fences
    cleaned = _JSON_FENCE.sub("", raw).strip()

    # Find the outermost { ... } block
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start == -1 or end == -1 or end < start:
        raise ValueError(f"No JSON object found in response. Raw:\n{raw[:500]}")

    candidate = cleaned[start : end + 1]

    # Attempt 1: clean parse
    try:
        return json.loads(candidate)
    except json.JSONDecodeError:
        pass

    # Attempt 2: repair and retry
    try:
        repaired = _repair_json(candidate)
        return json.loads(repaired)
    except json.JSONDecodeError as e:
        # Save the raw response to a debug file so you can inspect it
        debug_path = "reports/debug_raw_response.txt"
        try:
            import os
            os.makedirs("reports", exist_ok=True)
            with open(debug_path, "w") as f:
                f.write(raw)
            hint = f" (raw response saved to {debug_path})"
        except Exception:
            hint = ""
        raise ValueError(
            f"JSON parse failed after repair attempt: {e}{hint}\n"
            f"First 300 chars of candidate:\n{candidate[:300]}"
        ) from e


# -----------------------------------------------------------------------------
# Main entry point
# -----------------------------------------------------------------------------
def analyze_incident(
    log_evidence: str,
    incident_context: str | None = None,
    pre_extracted_iocs: dict[str, list[str]] | None = None,
    model: str = DEFAULT_MODEL,
    api_key: str | None = None,
) -> AnalysisResult:
    """Send log evidence to Claude and return a structured incident report.

    Args:
        log_evidence: Raw or normalized log text. Multi-source is fine — just
            label sources clearly in the text.
        incident_context: Optional analyst-provided context (initial trigger,
            affected business unit, etc.).
        pre_extracted_iocs: Optional dict from `enrichment.extract_iocs` to
            anchor the model on observable indicators.
        model: Claude model ID. Defaults to claude-sonnet-4-6.
        api_key: Override for ANTHROPIC_API_KEY env var.

    Returns:
        AnalysisResult with parsed report dict + token usage.
    """
    client = anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()

    user_prompt = build_user_prompt(
        log_evidence=log_evidence,
        incident_context=incident_context,
        pre_extracted_iocs=pre_extracted_iocs,
    )

    response = client.messages.create(
        model=model,
        max_tokens=MAX_OUTPUT_TOKENS,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_prompt}],
    )

    # Concatenate all text blocks (Claude may emit multiple)
    raw_text = "".join(
        block.text for block in response.content if getattr(block, "type", None) == "text"
    )

    report = extract_json(raw_text)

    return AnalysisResult(
        report=report,
        model=model,
        input_tokens=response.usage.input_tokens,
        output_tokens=response.usage.output_tokens,
        raw_response=raw_text,
    )
