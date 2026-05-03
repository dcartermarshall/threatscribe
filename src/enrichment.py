"""
ThreatScribe — IOC enrichment.

Runs a fast regex pass over the evidence to surface candidate IOCs that
get fed back into the prompt as anchors. This dramatically improves
recall — Claude tends to focus its analysis on indicators we explicitly
list, and the regex catches things buried deep in long log files.

This is complementary to Claude's own analysis, not a replacement.
Regex catches the obvious; Claude catches the contextual.
"""

from __future__ import annotations

import re
from ipaddress import ip_address

# -----------------------------------------------------------------------------
# Patterns
# -----------------------------------------------------------------------------
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6 = re.compile(r"\b(?:[A-Fa-f0-9]{1,4}:){2,7}[A-Fa-f0-9]{1,4}\b")
_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|co|ru|cn|biz|info|xyz|top|tk|ml|ga|cf|gq|onion|bad|local|us|gov|edu|mil|uk|de|fr|jp|kr|ir|kp)\b",
    re.IGNORECASE,
)
_URL = re.compile(r"https?://[^\s\"'<>)]+", re.IGNORECASE)
_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_USER_ACCOUNT = re.compile(
    r"(?:user(?:name)?|account(?:\s+name)?|logon)\s*[:=]\s*['\"]?([A-Za-z0-9._\\-]+)['\"]?",
    re.IGNORECASE,
)
_POWERSHELL_ENC = re.compile(
    r"powershell(?:\.exe)?\s+[^\n]*-(?:e|en|enc|encoded|encodedcommand)\s+\S+",
    re.IGNORECASE,
)

# Private/loopback IPs we usually don't want to flag as external IOCs
_RESERVED_FILTERS = ("0.", "127.", "10.", "192.168.", "169.254.", "224.", "255.")


def _is_likely_external_ip(ip: str) -> bool:
    """Heuristic: skip RFC1918, loopback, multicast. 172.16-31 too."""
    try:
        addr = ip_address(ip)
    except ValueError:
        return False
    if addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_reserved:
        return False
    if any(ip.startswith(prefix) for prefix in _RESERVED_FILTERS):
        return False
    return True


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


# -----------------------------------------------------------------------------
# Public API
# -----------------------------------------------------------------------------
def extract_iocs(text: str) -> dict[str, list[str]]:
    """Run regex sweep over evidence text. Returns categorized IOCs."""
    external_ips = [ip for ip in _IPV4.findall(text) if _is_likely_external_ip(ip)]
    internal_ips = [
        ip for ip in _IPV4.findall(text)
        if not _is_likely_external_ip(ip) and ip not in {"0.0.0.0", "127.0.0.1"}
    ]

    # Filter domains: exclude obvious noise like microsoft.com unless suspicious
    raw_domains = _DOMAIN.findall(text)
    suspicious_tlds = {"ru", "cn", "tk", "ml", "ga", "cf", "gq", "xyz", "top", "onion", "bad"}
    domains = [
        d for d in raw_domains
        if d.split(".")[-1].lower() in suspicious_tlds
        or len(d.split(".")[0]) > 15  # likely DGA
    ]
    # Always include all unique domains too — Claude will sort the relevant ones
    all_domains = _dedupe_preserve_order(raw_domains)

    # Hash priority: SHA256 wins. Only emit shorter hashes if they don't
    # collide with longer ones (they're substrings).
    sha256s = _dedupe_preserve_order(_SHA256.findall(text))
    sha1s = [
        h for h in _dedupe_preserve_order(_SHA1.findall(text))
        if not any(h in s for s in sha256s)
    ]
    md5s = [
        h for h in _dedupe_preserve_order(_MD5.findall(text))
        if not any(h in s for s in sha256s + sha1s)
    ]

    user_accounts = _USER_ACCOUNT.findall(text)
    powershell_cmds = _POWERSHELL_ENC.findall(text)

    return {
        "External IPv4": _dedupe_preserve_order(external_ips),
        "Internal IPv4": _dedupe_preserve_order(internal_ips),
        "Domains (suspicious TLD/long)": _dedupe_preserve_order(domains),
        "Domains (all)": all_domains,
        "URLs": _dedupe_preserve_order(_URL.findall(text)),
        "SHA256": sha256s,
        "SHA1": sha1s,
        "MD5": md5s,
        "Emails": _dedupe_preserve_order(_EMAIL.findall(text)),
        "User accounts": _dedupe_preserve_order(user_accounts),
        "Encoded PowerShell": _dedupe_preserve_order(powershell_cmds),
    }


def summarize_iocs(iocs: dict[str, list[str]]) -> str:
    """Human-readable summary of the IOC sweep — for CLI output."""
    lines = ["IOC sweep results:"]
    for kind, values in iocs.items():
        if values:
            lines.append(f"  {kind}: {len(values)} found")
    return "\n".join(lines)
