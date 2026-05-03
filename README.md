# 🛡️ ThreatScribe

> **AI-powered Incident Response Report Generator** — feed raw log evidence in, get a structured, MITRE-mapped, HIPAA-aware IR report out.

[![Built with Claude](https://img.shields.io/badge/Built%20with-Claude%20API-D97757)](https://www.anthropic.com)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![NIST SP 800-61](https://img.shields.io/badge/NIST-SP%20800--61r2-green)](https://csrc.nist.gov/pubs/sp/800/61/r2/final)
[![MITRE ATT&CK v15](https://img.shields.io/badge/MITRE%20ATT%26CK-v15-red)](https://attack.mitre.org/)

ThreatScribe takes the grunt work out of incident triage. Point it at your raw logs — Syslog, Windows Security events, JSON Lines from your SIEM, CEF — and it produces a complete IR report with timeline, IOCs, MITRE ATT&CK mapping, containment actions, and a HIPAA exposure assessment, all powered by the Claude API.

Built by a healthcare cybersecurity practitioner who lives the HIPAA framing every day, not just talks about it.

---

## Why this exists

In a real SOC, the analyst is buried. A genuine incident might involve thousands of log lines spanning a mail gateway, an identity provider, an EDR, and a file server. Writing the IR report — the actual deliverable that drives the response and the postmortem — eats hours that should be spent on containment.

ThreatScribe collapses that gap. The first draft of a structured, defensible IR report writes itself in under a minute. The analyst then validates and ships.

This is not "AI replacing analysts." This is **AI doing the report writing so analysts can do the analysis.**

---

## Features

- **Multi-format log ingestion** — Syslog, Windows Event Log text exports, JSON Lines (CloudTrail, Suricata EVE, Sysmon), CEF, plain text. Format auto-detected.
- **Hybrid IOC extraction** — fast regex pre-pass surfaces IPs, domains, hashes, encoded PowerShell, and accounts; results are fed back into the prompt as anchors so Claude doesn't miss buried indicators.
- **Structured JSON output** — every report is a validated JSON object with a fixed schema, so the output drops cleanly into a SOAR pipeline, a ticketing system, or a postmortem doc.
- **MITRE ATT&CK v15 mapping** — every mapped technique is tied to a specific piece of evidence. No hallucinated TTPs.
- **NIST SP 800-61r2 alignment** — report sections follow the federal IR lifecycle (preparation → detection & analysis → containment, eradication, recovery → post-incident).
- **HIPAA / PHI exposure assessment** — explicit, dedicated section in every report. Healthcare environments need this on every incident, even ones where no PHI was touched, because **negative evidence is still evidence** for a Privacy Officer.
- **Defensive prompting** — the system prompt forbids invented IOCs, requires evidence citations for MITRE mappings, and pushes uncertainty into an explicit "open questions" section instead of hallucinating around it.

---

## Architecture

```
                            ┌──────────────────────────────────┐
                            │ Raw logs (any of 5 formats)      │
                            └────────────────┬─────────────────┘
                                             │
                             ┌───────────────▼────────────────┐
                             │  parsers.py                    │
                             │  • format detection            │
                             │  • normalization & truncation  │
                             └───────────────┬────────────────┘
                                             │
                             ┌───────────────▼────────────────┐
                             │  enrichment.py                 │
                             │  • regex IOC sweep             │
                             │  • RFC1918 / TLD heuristics    │
                             └───────────────┬────────────────┘
                                             │
                             ┌───────────────▼────────────────┐
                             │  analyzer.py  → Claude API     │
                             │  • IR analyst system prompt    │
                             │  • Strict JSON schema          │
                             └───────────────┬────────────────┘
                                             │
                             ┌───────────────▼────────────────┐
                             │  report_builder.py             │
                             │  • Markdown render             │
                             │  • JSON for SOAR ingestion     │
                             └───────────────┬────────────────┘
                                             │
                                  reports/<timestamp>_<name>.md
                                  reports/<timestamp>_<name>.json
```

---

## Quickstart

```bash
# 1. Clone and set up
git clone https://github.com/dcartermarshall/threatscribe.git
cd threatscribe
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# 2. Configure your API key
cp .env.example .env
# Edit .env and add your Anthropic API key

# 3. Run a sample incident
export $(grep -v '^#' .env | xargs)
python -m src.cli analyze \
    --logs samples/healthcare_phishing_radiology/combined.log \
    --name "phishing-radiology-2026-04-30" \
    --context "Help desk reported 3 radiology users locked out within 30 minutes" \
    --out reports/

# 4. Read the generated report
cat reports/*phishing-radiology*.md
```

---

## Sample incidents included

Each sample is a realistic, healthcare-aware scenario — these are not toy logs.

| Sample | Scenario | What it tests |
|---|---|---|
| `healthcare_phishing_radiology/` | Lookalike-domain phishing → OAuth device-code abuse → SharePoint PHI exfiltration | PHI exposure flagging, MFA bypass detection, multi-source correlation |
| `credential_stuffing/` | OpenBullet-pattern brute force → MFA gap → DC compromise | High-volume noise filtering, TOR/VPS IP recognition, lateral movement detection |
| `ransomware_fileserver/` | LockBit-style file server encryption with VSS deletion | Defense-evasion technique mapping (T1490), backup destruction kill-chain |
| `insider_data_access/` | Billing specialist accessing family + VIP records | Subtle behavioral anomalies, HIPAA Privacy Rule context, no malware involved |

```bash
# Run all samples
for dir in samples/*/; do
    name=$(basename "$dir")
    python -m src.cli analyze --logs "$dir" --name "$name"
done
```

---

## Example output (excerpt)

From the radiology phishing sample:

> **Severity:** 🔴 **CRITICAL**
> **Category:** Credential Compromise → Data Exfiltration
> **Confidence:** High
>
> ## Executive Summary
> Three radiology users were phished by a lookalike domain (`kuhealth-portal.bad`) at 08:14, fell for the credential harvest within ~17 minutes, and the attacker used the captured tokens via OAuth device-code flow to access SharePoint and download three files containing PHI, including a Q1 patient roster (4.8 MB) and a March DICOM export log. **Likely HIPAA breach notification event.**
>
> ## MITRE ATT&CK Mapping
>
> | Tactic | Technique | Evidence |
> |---|---|---|
> | TA0001 Initial Access | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) — Spearphishing Link | Mail from `it-helpdesk@kuhealth-portal.bad` with subject "URGENT: PACS credential expiration" |
> | TA0001 Initial Access | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) — Valid Accounts: Cloud | Three successful Azure AD signins from 185.234.218.17 (NL) |
> | TA0005 Defense Evasion | [T1564.008](https://attack.mitre.org/techniques/T1564/008/) — Email Hiding Rules | New-InboxRule moving security@/help@/abuse@ to RSS Subscriptions |

Full sample reports are in `docs/sample_reports/`.

---

## Running the tests

The pipeline (parsers + enrichment) has full unit test coverage. These tests run **offline** — no API key required.

```bash
python -m pytest tests/ -v
```

---

## Choice of model

| Model | When to use it | Cost (per 1M tokens) |
|---|---|---|
| `claude-sonnet-4-6` (default) | Standard incident triage. Strong reasoning, fast, cheap. | $3 in / $15 out |
| `claude-opus-4-7` | Deep multi-source investigations, novel TTPs, nation-state attribution work | $5 in / $25 out |

Override with `--model claude-opus-4-7` or set `THREATSCRIBE_MODEL` in `.env`.

A typical incident analysis runs ~5K input / ~3K output tokens, so a Sonnet-tier report costs roughly **$0.06**. Even an Opus-tier deep-dive on a 50K-token evidence bundle is well under $1.50 per report.

---

## Roadmap

- [ ] Native EVTX parser (currently requires text export)
- [ ] STIX 2.1 export of IOCs
- [ ] Splunk and Elastic SIEM connectors
- [ ] Multi-incident correlation (campaign analysis across reports)
- [ ] Direct integration with TheHive / DFIR-IRIS for ticket creation
- [ ] Streamlit web UI for non-CLI users

---

## Author

**D'Anthony Carter-Marshall**
Cybersecurity Analyst · CompTIA Security+ (SY0-701) · Kansas City, MO
[GitHub](https://github.com/dcartermarshall) · [LinkedIn](https://linkedin.com/in/dcartermarshall)

Built while transitioning into security operations from a 3-year healthcare procurement role at the University of Kansas Health System, where HIPAA compliance was a daily operational responsibility — not a checkbox.

---

## Disclaimer

ThreatScribe is a **first-draft IR tool**, not a replacement for human judgment. Every output should be reviewed by a qualified analyst. The HIPAA breach notification language in reports is informational only — actual breach determinations under 45 CFR §§ 164.400-414 must go through the Privacy Officer.

Sample logs in this repo are entirely synthetic. No real patient data, real credentials, or real internal systems are referenced.
