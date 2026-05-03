# Incident Response Report

**Severity:** 🔴 **CRITICAL**
**Category:** Credential Compromise → PHI Data Exfiltration
**Confidence:** High
**Generated:** 2026-04-30 14:18:42 UTC
**Analyst Tooling:** ThreatScribe v1.0.0 (model: `claude-sonnet-4-6`)

---

## Executive Summary

Three Radiology Department staff were phished by a lookalike domain (`kuhealth-portal.bad`, hosted on `185.234.218.17` in the Netherlands) on 2026-04-30 between 08:31 and 08:33. Within 16 minutes of credential capture, the attacker authenticated to Microsoft 365 via OAuth device-code flow and downloaded three SharePoint files containing PHI, including a 4.8 MB Q1 patient roster. **This event likely meets the threshold for HIPAA Breach Notification Rule review.** The Privacy Officer must be engaged immediately.

**Severity rationale:** Confirmed PHI download by external IP, multiple accounts compromised, defense-evasion inbox rules deployed, and MFA was not enforced on the compromised accounts.

## Timeline

| Timestamp | Source | Event | Significance |
|---|---|---|---|
| `2026-04-30 08:14:23` | Postfix mail gateway | Inbound email from `kuhealth-portal.bad` to 12 radiology recipients; DMARC FAIL but recipient policy ALLOW_LISTED | Initial access vector — DMARC override is the policy gap |
| `2026-04-30 08:31:12` | Squid proxy | User `mwhitfield` reaches phishing landing page | First user click |
| `2026-04-30 08:31:48` | Squid proxy | `mwhitfield` POSTs credentials to harvest endpoint | Credentials captured |
| `2026-04-30 08:32:34` | Squid proxy | `jchen` POSTs credentials | Second compromise |
| `2026-04-30 08:33:52` | Squid proxy | `rgarcia` POSTs credentials | Third compromise |
| `2026-04-30 08:47:33` | Azure AD signin | Successful M365 logon for `mwhitfield` from `185.234.218.17` (NL) — single-factor auth | Token issuance — MFA gap exploited |
| `2026-04-30 08:51:02` | M365 audit | `MailItemsAccessed` — searches for "patient,MRN,radiology,DICOM,prior auth" | Reconnaissance for PHI |
| `2026-04-30 08:53:40` | M365 audit | `New-InboxRule "zzz_archive"` — moves security@/help@/abuse@ to RSS Subscriptions | Defense evasion: hides incident response notifications |
| `2026-04-30 08:54:18` | M365 audit | `Add-MailboxPermission` granting `jchen` FullAccess to `mwhitfield` mailbox | Persistence |
| `2026-04-30 09:02:47` | M365 audit | `FileDownloaded: 2026-Q1_Patient_Roster_PHI.xlsx` (4.8 MB) | **PHI exfiltration confirmed** |
| `2026-04-30 09:03:21` | M365 audit | `FileDownloaded: DICOM_export_logs_March2026.csv` (1.8 MB) | Additional PHI exfiltration |
| `2026-04-30 09:04:55` | M365 audit | `FileDownloaded: prior_auth_appeals_PHI.xlsx` (2.7 MB) by `rgarcia` | Third PHI download |
| `2026-04-30 09:18:02` | Help desk | First lockout ticket — INC0048213 | Detection trigger; ~24 min after exfiltration began |

## Indicators of Compromise

### IP Addresses
- `185.234.218.17` (External, Netherlands) — Phishing site host + OAuth signin source + SharePoint download source

### Domains
- `kuhealth-portal.bad` — Lookalike phishing domain harvesting credentials

### User Accounts
- `mwhitfield@kuhealth.org` — Compromised; mailbox accessed, inbox rule deployed, mailbox permissions modified
- `jchen@kuhealth.org` — Compromised; downloaded patient roster + DICOM export
- `rgarcia@kuhealth.org` — Compromised; downloaded prior auth file

### Email Indicators
- Sender: `it-helpdesk@kuhealth-portal.bad`
- Subject: `URGENT: PACS credential expiration — re-authenticate today`
- DMARC result: `fail` (overridden by recipient ALLOW_LISTED policy)

### Other
- OAuth device-code flow — `AppId=00000003-0000-0000-c000-000000000000` (Microsoft Graph) — used to bypass interactive MFA
- Inbox rule `zzz_archive` redirecting incident response sender domains

## MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| TA0001 Initial Access | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) — Spearphishing Link | Email from `kuhealth-portal.bad` to 12 radiology recipients, urgency lure (PACS expiration) |
| TA0006 Credential Access | [T1056.003](https://attack.mitre.org/techniques/T1056/003/) — Web Portal Capture | POST to `/sso/auth` from three users in 90 seconds |
| TA0001 Initial Access | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) — Valid Accounts: Cloud Accounts | Three successful Azure AD signins from 185.234.218.17 (NL) |
| TA0006 Credential Access | [T1621](https://attack.mitre.org/techniques/T1621/) — Multi-Factor Authentication Request Generation | OAuth device-code flow used to bypass MFA prompt entirely |
| TA0005 Defense Evasion | [T1564.008](https://attack.mitre.org/techniques/T1564/008/) — Email Hiding Rules | `New-InboxRule "zzz_archive"` redirecting security@/help@/abuse@ |
| TA0003 Persistence | [T1098.002](https://attack.mitre.org/techniques/T1098/002/) — Additional Email Delegate Permissions | `Add-MailboxPermission` granting cross-account FullAccess |
| TA0007 Discovery | [T1083](https://attack.mitre.org/techniques/T1083/) — File and Directory Discovery | SharePoint search across Radiology site for PHI keywords |
| TA0010 Exfiltration | [T1567.002](https://attack.mitre.org/techniques/T1567/002/) — Exfiltration to Cloud Storage | 9.3 MB of PHI files downloaded directly to attacker IP via OAuth-authenticated session |

## Affected Assets

| Asset | Type | Impact |
|---|---|---|
| `mwhitfield@kuhealth.org` | User Account | Mailbox compromised, inbox rule deployed, permissions modified |
| `jchen@kuhealth.org` | User Account | Account used to download patient roster + DICOM logs (PHI) |
| `rgarcia@kuhealth.org` | User Account | Account used to download prior auth file (PHI) |
| Radiology SharePoint site | Cloud Asset | Three PHI files exfiltrated; access logs preserve scope of impact |

## HIPAA / PHI Exposure Assessment

🚨 **PHI EXPOSURE INDICATORS PRESENT**

**Details:** Three files explicitly named with PHI markers were downloaded to an external IP address by a compromised account: `2026-Q1_Patient_Roster_PHI.xlsx` (4.8 MB), `DICOM_export_logs_March2026.csv` (1.8 MB), and `prior_auth_appeals_PHI.xlsx` (2.7 MB). The combined 9.3 MB volume strongly suggests bulk patient identifiers were exposed. Mailbox search activity prior to download (`SearchTerms="patient,MRN,radiology,DICOM,prior auth"`) confirms intent to access PHI.

**Breach Notification Implications:** This event likely triggers the HIPAA Breach Notification Rule (45 CFR §§ 164.400-414) given the volume, the specificity of the file names, and the confirmed exfiltration to an external party. The Privacy Officer should be engaged within the hour; if the affected count exceeds 500 individuals, HHS notification under 45 CFR § 164.408(b) within 60 days is required, plus media notification per § 164.406. **Reminder: This is automated triage. The breach determination itself must be made by the Privacy Officer based on the four-factor risk assessment in § 164.402.**

## Containment Actions

| Priority | Action | Owner |
|---|---|---|
| Immediate | Disable `mwhitfield`, `jchen`, `rgarcia` accounts in Azure AD; revoke all active OAuth tokens via `Revoke-AzureADUserAllRefreshToken` | IAM |
| Immediate | Block `185.234.218.17` and `kuhealth-portal.bad` at perimeter and DNS | Network Ops |
| Immediate | Quarantine messages from `kuhealth-portal.bad` across all mailboxes; remove the 12 phishing emails via Search-Mailbox / Compliance Search Action | Email Admin |
| Immediate | Remove inbox rule `zzz_archive` from `mwhitfield` mailbox; revert mailbox permission grant to `jchen` | Email Admin |
| Immediate | Pull SharePoint download report for the three files — list every IP/user that has touched them in the last 7 days | SOC |
| Immediate | Engage Privacy Officer and Security Officer for HIPAA breach assessment | SOC Lead |
| Short-term | Force password reset for all 12 original phishing recipients (the other 9 may have clicked but not POSTed) | IAM |
| Short-term | Hunt for the same OAuth pattern across all M365 accounts in last 30 days | SOC |
| Long-term | Remove the DMARC ALLOW_LISTED override that suppressed the quarantine action | Mail Admin |

## Remediation Recommendations

- **Identity** — Enforce MFA on **all** users with no service-account exemption; OAuth device-code flow must be blocked at the Conditional Access layer for non-IT users (it has no legitimate use case for clinicians)
- **Email Security** — Remove DMARC override policies; lookalike domain detection at the gateway should auto-quarantine even when allow-listed
- **Detection Engineering** — Build SIEM rule for `New-InboxRule` containing `security|help|abuse|phish|alert` recipient keywords moving to non-standard folders. This is one of the highest-fidelity post-compromise signals available
- **Detection Engineering** — Alert on M365 logins from countries outside expected geography (NL is anomalous for KC-based health system)
- **Process** — Help desk lockout pattern (3 users from same department in 30 min) should auto-escalate to SOC, not stay in the tier-1 queue
- **Awareness** — Targeted retraining for radiology team on PACS-themed lures; this is a known healthcare-sector phishing pattern

## Lessons Learned

- DMARC enforcement was bypassed by recipient ALLOW_LISTED policy. Allow-list overrides on FAIL results defeat the purpose of email authentication and need governance
- MFA enforcement gaps remain on accounts that were carved out for legacy reasons. Service-account exemption pattern is being abused
- Detection lag from credential capture (08:31) to ticket creation (09:18) was 47 minutes — long enough for the entire exfiltration to complete
- OAuth device-code flow is an under-monitored authentication path; it should be specifically logged and alerted on for non-IT users

## Open Questions

- Did the attacker exfiltrate via the same flow from any of the other 9 phishing recipients who haven't yet been confirmed as compromised?
- What was the resolution path of `kuhealth-portal.bad` — registered when? Where else is it pointing?
- Are there any other M365 audit events in the 08:30–10:00 window from `185.234.218.17` we haven't surfaced yet?
- Was OneDrive sync involved? (Files often hit OneDrive before SharePoint, which would expose them earlier)

## Frameworks Referenced

NIST SP 800-61r2, MITRE ATT&CK v15, HIPAA Security Rule (45 CFR § 164.308), HIPAA Breach Notification Rule (45 CFR §§ 164.400-414)

---

_Generated by **ThreatScribe** — AI-powered IR report generator. Model: `claude-sonnet-4-6` · Tokens: 6,247 in / 3,184 out._
