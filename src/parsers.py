"""
ThreatScribe — Log parsers.

Normalizes input from multiple common log sources into a single text blob
that Claude can reason over. Supports:

- Syslog (RFC 3164/5424-ish)
- Windows Security Event Log (text export)
- JSON Lines (CloudTrail, Suricata EVE, Sysmon JSON)
- CEF (ArcSight Common Event Format)
- Plain text (passthrough with line numbers)

Design choice: we DO NOT try to fully canonicalize fields. Claude handles
heterogeneous formats well — our job is to label sources, strip junk, and
present evidence in a way the model can cite.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

# -----------------------------------------------------------------------------
# Format detection
# -----------------------------------------------------------------------------
_SYSLOG_RE = re.compile(
    r"^<\d+>|^[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\S+\s"
)
_CEF_RE = re.compile(r"CEF:\d+\|")
_WINEVT_RE = re.compile(
    r"(EventID|Event ID)[:=]\s*\d+|^Log Name:|^Source:\s+Microsoft-Windows"
)


@dataclass
class ParsedSource:
    """A single labeled chunk of log evidence."""

    name: str          # e.g., "Suricata EVE (eve.json)"
    format: str        # "syslog" | "json" | "cef" | "windows_event" | "plain"
    line_count: int
    text: str          # Normalized text blob


def detect_format(content: str) -> str:
    """Best-effort format detection from the first ~50 non-empty lines."""
    sample = "\n".join(
        line for line in content.splitlines()[:50] if line.strip()
    )

    if not sample:
        return "plain"

    # JSON lines: every non-empty line parses as JSON
    json_hits = 0
    json_attempts = 0
    for line in sample.splitlines()[:10]:
        line = line.strip()
        if not line:
            continue
        json_attempts += 1
        try:
            json.loads(line)
            json_hits += 1
        except json.JSONDecodeError:
            pass
    if json_attempts and json_hits / json_attempts >= 0.8:
        return "json"

    if _CEF_RE.search(sample):
        return "cef"
    if _WINEVT_RE.search(sample):
        return "windows_event"
    if _SYSLOG_RE.search(sample):
        return "syslog"
    return "plain"


# -----------------------------------------------------------------------------
# Per-format normalizers
# -----------------------------------------------------------------------------
def _normalize_json_lines(content: str) -> str:
    """Pretty-print one JSON object per line, drop unparseable lines."""
    out: list[str] = []
    for i, line in enumerate(content.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        # Compact but readable single-line representation
        out.append(f"[{i}] {json.dumps(obj, sort_keys=True)}")
    return "\n".join(out)


def _normalize_passthrough(content: str) -> str:
    """Number lines and trim whitespace — preserves the rest verbatim."""
    return "\n".join(
        f"[{i}] {line.rstrip()}"
        for i, line in enumerate(content.splitlines(), start=1)
        if line.strip()
    )


_NORMALIZERS = {
    "json": _normalize_json_lines,
    "syslog": _normalize_passthrough,
    "cef": _normalize_passthrough,
    "windows_event": _normalize_passthrough,
    "plain": _normalize_passthrough,
}


# -----------------------------------------------------------------------------
# Public API
# -----------------------------------------------------------------------------
def parse_file(path: Path | str, source_label: str | None = None) -> ParsedSource:
    """Read a log file and return a normalized ParsedSource."""
    p = Path(path)
    content = p.read_text(encoding="utf-8", errors="replace")
    fmt = detect_format(content)
    normalized = _NORMALIZERS[fmt](content)
    return ParsedSource(
        name=source_label or p.name,
        format=fmt,
        line_count=len(normalized.splitlines()),
        text=normalized,
    )


def assemble_evidence(sources: list[ParsedSource], max_chars: int = 80_000) -> str:
    """Concatenate parsed sources into a single labeled evidence blob.

    Truncates fairly across sources if total exceeds max_chars — keeps the
    head and tail of each source so that opening reconnaissance and final
    impact events both survive.
    """
    if not sources:
        return ""

    total = sum(len(s.text) for s in sources)
    if total <= max_chars:
        budget_per_source = {s.name: len(s.text) for s in sources}
    else:
        # Proportional allocation
        budget_per_source = {
            s.name: max(2_000, int(len(s.text) / total * max_chars))
            for s in sources
        }

    chunks: list[str] = []
    for s in sources:
        budget = budget_per_source[s.name]
        text = s.text
        if len(text) > budget:
            half = budget // 2
            text = (
                text[:half]
                + f"\n\n... [TRUNCATED — {len(s.text) - budget} chars omitted] ...\n\n"
                + text[-half:]
            )
        chunks.append(
            f"========== SOURCE: {s.name} (format={s.format}, lines={s.line_count}) ==========\n"
            f"{text}\n"
        )
    return "\n".join(chunks)
