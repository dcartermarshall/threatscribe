"""Unit tests for ThreatScribe parsers and enrichment.

These tests are fully offline — no Claude API calls. They verify the
pre-processing pipeline that runs before we ever hit the API.

Run with: python -m pytest tests/ -v
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.enrichment import extract_iocs
from src.parsers import (
    assemble_evidence,
    detect_format,
    parse_file,
)


# -----------------------------------------------------------------------------
# Format detection
# -----------------------------------------------------------------------------
class TestFormatDetection:
    def test_detects_jsonl(self):
        content = '{"a": 1}\n{"b": 2}\n{"c": 3}'
        assert detect_format(content) == "json"

    def test_detects_syslog(self):
        content = "Apr 30 08:14:22 mailgw01 postfix/smtpd[18472]: connect from unknown[1.2.3.4]"
        assert detect_format(content) == "syslog"

    def test_detects_cef(self):
        content = "CEF:0|Vendor|Product|1.0|100|Test|10|src=1.2.3.4"
        assert detect_format(content) == "cef"

    def test_detects_windows_event(self):
        content = "Source: Microsoft-Windows-Security-Auditing\nEventID: 4624"
        assert detect_format(content) == "windows_event"

    def test_falls_back_to_plain(self):
        content = "just some random text\nwith no structure at all"
        assert detect_format(content) == "plain"

    def test_empty_content(self):
        assert detect_format("") == "plain"


# -----------------------------------------------------------------------------
# IOC extraction
# -----------------------------------------------------------------------------
class TestIOCExtraction:
    def test_extracts_external_ipv4(self):
        text = "Connection from 185.234.218.17 to internal host 10.42.18.117"
        iocs = extract_iocs(text)
        assert "185.234.218.17" in iocs["External IPv4"]
        # 10.x is RFC1918
        assert "10.42.18.117" in iocs["Internal IPv4"]
        assert "10.42.18.117" not in iocs["External IPv4"]

    def test_skips_loopback_and_reserved(self):
        text = "host 127.0.0.1 talking to 0.0.0.0"
        iocs = extract_iocs(text)
        assert "127.0.0.1" not in iocs["External IPv4"]
        assert "0.0.0.0" not in iocs["External IPv4"]

    def test_extracts_sha256(self):
        # Exactly 64 hex chars (verified)
        sha = "66fc29a7445f888b961bf1cddb251278fb6e170708a9430706e3ae874d46bced"
        assert len(sha) == 64  # safety net
        text = f"Hash: {sha}"
        iocs = extract_iocs(text)
        assert sha in iocs["SHA256"]

    def test_does_not_double_count_substring_md5_in_sha256(self):
        # First 32 chars of a SHA256 should not show up as MD5
        sha = "66fc29a7445f888b961bf1cddb251278fb6e170708a9430706e3ae874d46bced"
        assert len(sha) == 64
        iocs = extract_iocs(sha)
        assert sha in iocs["SHA256"]
        assert iocs["MD5"] == []

    def test_extracts_suspicious_domain(self):
        text = "callback to bigblog-update.xyz over 443"
        iocs = extract_iocs(text)
        # .xyz is a flagged TLD
        assert "bigblog-update.xyz" in iocs["Domains (suspicious TLD/long)"]

    def test_extracts_powershell_encoded(self):
        text = (
            "Process: powershell.exe -nop -w hidden -enc "
            "JABjAGwAaQBlAG4AdAAgAD0AIABOAGUAdwAtAE8AYgBqAGUAYwB0AA=="
        )
        iocs = extract_iocs(text)
        assert iocs["Encoded PowerShell"]
        assert "powershell" in iocs["Encoded PowerShell"][0].lower()

    def test_extracts_user_account(self):
        text = "Account Name: jdoe Logon Type: 3"
        iocs = extract_iocs(text)
        assert "jdoe" in iocs["User accounts"]


# -----------------------------------------------------------------------------
# File parsing — uses the real sample files
# -----------------------------------------------------------------------------
SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"


class TestSampleFiles:
    def test_phishing_sample_parses(self):
        path = SAMPLES_DIR / "healthcare_phishing_radiology" / "combined.log"
        assert path.exists(), f"Missing sample: {path}"
        parsed = parse_file(path)
        assert parsed.line_count > 10
        assert parsed.format in ("syslog", "plain")

    def test_credstuff_sample_is_json(self):
        path = SAMPLES_DIR / "credential_stuffing" / "auth_logs.jsonl"
        parsed = parse_file(path)
        assert parsed.format == "json"

    def test_ransomware_sample_parses(self):
        path = SAMPLES_DIR / "ransomware_fileserver" / "fileserver_events.log"
        parsed = parse_file(path)
        assert parsed.line_count > 10

    def test_assemble_evidence_concatenates(self):
        sources = [
            parse_file(SAMPLES_DIR / "healthcare_phishing_radiology" / "combined.log"),
            parse_file(SAMPLES_DIR / "credential_stuffing" / "auth_logs.jsonl"),
        ]
        combined = assemble_evidence(sources, max_chars=200_000)
        assert "SOURCE: combined.log" in combined
        assert "SOURCE: auth_logs.jsonl" in combined

    def test_assemble_evidence_truncates_when_oversized(self):
        sources = [parse_file(SAMPLES_DIR / "credential_stuffing" / "auth_logs.jsonl")]
        # Tiny budget forces truncation
        combined = assemble_evidence(sources, max_chars=500)
        assert "TRUNCATED" in combined


# -----------------------------------------------------------------------------
# End-to-end IOC extraction against the phishing sample
# -----------------------------------------------------------------------------
def test_phishing_sample_yields_expected_iocs():
    path = SAMPLES_DIR / "healthcare_phishing_radiology" / "combined.log"
    text = path.read_text()
    iocs = extract_iocs(text)
    # The attacker IP should be flagged
    assert "185.234.218.17" in iocs["External IPv4"]
    # The lookalike domain should be present
    all_domains = iocs["Domains (all)"]
    assert any("kuhealth-portal.bad" in d for d in all_domains)
