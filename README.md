<div align="center">

# 🔴 Conti Ransomware — Enterprise Incident Response Case Study

**A complete Digital Forensics & Incident Response (DFIR) investigation of a Conti ransomware intrusion,  
conducted using Splunk, Sysmon, Windows Security logs, and IIS logs.**

---

[![DFIR](https://img.shields.io/badge/Category-DFIR-red?style=for-the-badge&logo=security&logoColor=white)](.)
[![Splunk](https://img.shields.io/badge/Tool-Splunk-green?style=for-the-badge&logo=splunk&logoColor=white)](.)
[![Sysmon](https://img.shields.io/badge/Log_Source-Sysmon-blue?style=for-the-badge&logo=windows&logoColor=white)](.)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-orange?style=for-the-badge)](.)
[![Status](https://img.shields.io/badge/Status-Contained-brightgreen?style=for-the-badge)](.)
[![Ransomware](https://img.shields.io/badge/Threat-Conti%20Ransomware-critical?style=for-the-badge)](.)

</div>

---

## 📋 Table of Contents

| # | Section |
|---|---------|
| 1 | [Project Overview](#-project-overview) |
| 2 | [Investigation Scope](#-investigation-scope) |
| 3 | [Objectives](#-objectives) |
| 4 | [Tools & Data Sources](#-tools--data-sources) |
| 5 | [Investigation Workflow](#-investigation-workflow) |
| 6 | [Attack Timeline](#-attack-timeline) |
| 7 | [IOC Summary](#-ioc-summary) |
| 8 | [MITRE ATT&CK Summary](#-mitre-attck-summary) |
| 9 | [Detection Summary](#-detection-summary) |
| 10 | [Lessons Learned](#-lessons-learned) |
| 11 | [Repository Structure](#-repository-structure) |
| 12 | [Investigation Questions](#-investigation-questions) |
| 13 | [References](#-references) |

---

## 🔍 Project Overview

This repository documents a complete, end-to-end Digital Forensics & Incident Response (DFIR) investigation of a **Conti ransomware** intrusion against an enterprise Windows environment. The investigation focuses on rigorous methodology — correlating multiple log sources, pivoting between evidence, extracting Indicators of Compromise (IOCs), and mapping all attacker behaviors to the **MITRE ATT&CK** framework.

> [!IMPORTANT]
> The investigation was performed using **Splunk** as the primary SIEM, with data ingested from **Sysmon**, **Windows Security Event Logs**, and **IIS logs**. Every finding is evidence-backed and reproducible.

**Threat Actor Profile:**  
Conti is a sophisticated ransomware-as-a-service (RaaS) group known for exploiting internet-facing vulnerabilities (particularly Microsoft Exchange), deploying web shells for persistence, conducting hands-on-keyboard post-exploitation, and encrypting victim data while threatening to publish exfiltrated information.

**Affected Host:** `WIN-AOQKG2AS2Q7` (Exchange Server)  
**Domain:** `bellybear.local`  
**Ransomware Binary:** `C:\Users\Administrator\Documents\cmd.exe`  
**Ransom Note:** `readme.txt` (dropped in multiple directories)

---

## 🎯 Investigation Scope

| Scope Item | Detail |
|-----------|--------|
| **Affected System** | `WIN-AOQKG2AS2Q7` |
| **Domain** | `bellybear.local` |
| **Attack Vector** | Internet-facing Microsoft Exchange Server |
| **Log Sources** | Sysmon, Windows Security, IIS |
| **SIEM** | Splunk |
| **Threat Family** | Conti Ransomware |
| **Investigation Period** | Full intrusion lifecycle — initial access through encryption |
| **CVEs Exploited** | CVE-2020-0796, CVE-2018-13374, CVE-2018-13379 |

---

## 🎯 Objectives

- [ ] Identify the ransomware binary and its location on disk
- [ ] Determine which Sysmon event captured the ransomware activity
- [ ] Extract the malware MD5 hash for threat intelligence correlation
- [ ] Identify the ransom note filename and its propagation method
- [ ] Recover the exact command used to create a backdoor local account
- [ ] Trace process injection from PowerShell into a system process
- [ ] Identify the credential access target process
- [ ] Discover the web shell planted on the Exchange server
- [ ] Recover the command used to modify web shell attributes
- [ ] Map all vulnerability exploitation to CVE identifiers

---

## 🛠 Tools & Data Sources

<details>
<summary><strong>Click to expand — Tools & Technologies</strong></summary>

### SIEM & Log Analysis
| Tool | Purpose |
|------|---------|
| **Splunk** | Primary SIEM for log aggregation, searching, and correlation |
| **Sysmon** | Kernel-level telemetry — file creation, process injection, network connections |
| **Windows Security Event Log** | Account creation (Event 4720), logon events |
| **IIS Logs** | Web shell access via HTTP POST requests |

### Threat Intelligence
| Resource | Purpose |
|---------|---------|
| **VirusTotal** | Hash reputation and malware family confirmation |
| **MITRE ATT&CK** | Behavioral mapping and technique identification |
| **CVE Database (NVD)** | Vulnerability identification and scoring |

### Forensic Techniques
| Technique | Applied To |
|----------|-----------|
| File creation monitoring | Ransom note propagation (Sysmon EID 11) |
| Process injection detection | PowerShell → unsecapp.exe (Sysmon EID 8) |
| Credential access detection | LSASS targeting (Sysmon EID 8) |
| Web shell detection | IIS POST logs → aspx file |
| Account creation forensics | Windows Security EID 4720 |

</details>

---

## 🔄 Investigation Workflow

```
┌─────────────────────────────────────────────────────────────┐
│                  INVESTIGATION WORKFLOW                      │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  1. INITIAL TRIAGE                                           │
│     └─ Sysmon Event ID 11 → ransom note file creation        │
│                                                              │
│  2. BINARY IDENTIFICATION                                    │
│     └─ Pivot to Image field → cmd.exe in Documents/          │
│                                                              │
│  3. HASH EXTRACTION                                          │
│     └─ Splunk Hashes field → MD5 correlation in VirusTotal   │
│                                                              │
│  4. PERSISTENCE & LATERAL MOVEMENT                           │
│     └─ Event 4720 → net user creation → RDP group add         │
│                                                              │
│  5. PROCESS INJECTION                                        │
│     └─ Sysmon Event ID 8 → PowerShell → unsecapp.exe         │
│                                                              │
│  6. CREDENTIAL ACCESS                                        │
│     └─ LSASS targeted via CreateRemoteThread                  │
│                                                              │
│  7. INITIAL ACCESS RECONSTRUCTION                            │
│     └─ IIS POST logs → web shell → Exchange OWA path         │
│                                                              │
│  8. THREAT INTELLIGENCE                                      │
│     └─ CVE mapping → Exchange server exploitation            │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

---

## ⏱ Attack Timeline

> Full detailed timeline: [Timeline.md](Timeline.md)

| Phase | Activity | Key Evidence |
|-------|----------|-------------|
| **Initial Access** | Exploit internet-facing Exchange Server via CVE-2018-13379 / CVE-2018-13374 | IIS POST logs to `/owa/auth/i3gfPctK1c2x.aspx` |
| **Web Shell Deployment** | Drop `i3gfPctK1c2x.aspx` under Exchange OWA auth path | Sysmon EID 11 — aspx file creation |
| **Web Shell Modification** | `attrib.exe -r` to modify web shell attributes | Process CommandLine logs |
| **Execution** | PowerShell used as primary execution engine | Sysmon EID 8 — SourceImage powershell.exe |
| **Process Injection** | PowerShell injects into `unsecapp.exe` | Sysmon EID 8 — CreateRemoteThread |
| **Credential Access** | LSASS memory targeted for credential dumping | Sysmon EID 8 — TargetImage lsass.exe |
| **Persistence** | Local account `securityninja` created and added to Administrators + RDP | Windows Security EID 4720 |
| **Impact** | `cmd.exe` (ransomware) drops `readme.txt` ransom notes across directories | Sysmon EID 11 — TargetFilename readme.txt |

---

## 🚨 IOC Summary

> Full IOC tables: [IOC.md](IOC.md)

| Category | Indicator | Description |
|----------|-----------|-------------|
| **File — Ransomware** | `C:\Users\Administrator\Documents\cmd.exe` | Ransomware binary masquerading as cmd.exe |
| **Hash — MD5** | `290c7dfb01e50cea9e19da81a781af2c` | MD5 hash of ransomware binary |
| **File — Ransom Note** | `readme.txt` | Ransom note dropped across multiple directories |
| **Web Shell** | `i3gfPctK1c2x.aspx` | ASPX web shell deployed in Exchange OWA auth path |
| **Web Shell URI** | `/owa/auth/i3gfPctK1c2x.aspx` | Full URI path of the deployed web shell |
| **User Account** | `securityninja` | Backdoor local account created by attacker |
| **Process — Source** | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Process injection source |
| **Process — Target** | `C:\Windows\System32\wbem\unsecapp.exe` | Process injection target |
| **Process — Credential** | `C:\Windows\System32\lsass.exe` | Credential dumping target |

---

## 🛡 MITRE ATT&CK Summary

> Full mapping table: [MITRE-ATTACK.md](MITRE-ATTACK.md)

| Technique ID | Name | Tactic |
|-------------|------|--------|
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | Initial Access |
| [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Web Shell | Persistence |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | Execution |
| [T1055](https://attack.mitre.org/techniques/T1055/) | Process Injection | Defense Evasion / Privilege Escalation |
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | LSASS Memory | Credential Access |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Local Account | Persistence |
| [T1098](https://attack.mitre.org/techniques/T1098/) | Account Manipulation | Persistence |

---

## 🔎 Detection Summary

> Full detection rules and opportunities: [Detection-Opportunities.md](Detection-Opportunities.md)

| Detection | Method | Log Source |
|-----------|--------|-----------|
| Ransomware binary in user directory | Sysmon EID 11 — `.txt` files from non-standard executable path | Sysmon |
| Web shell POST activity | IIS log filter — `POST *.aspx` | IIS |
| Process injection | Sysmon EID 8 — CreateRemoteThread from PowerShell | Sysmon |
| LSASS access | Sysmon EID 8 — TargetImage lsass.exe | Sysmon |
| Backdoor account creation | Windows Security EID 4720 | Windows Security |
| Privilege escalation | `net localgroup administrators` command | Process/CommandLine |

---

## 📚 Lessons Learned

> Full lessons learned: [Lessons-Learned.md](Lessons-Learned.md)

1. **Patch internet-facing applications promptly** — CVE-2018-13374, CVE-2018-13379, and CVE-2020-0796 enabled initial access.
2. **Monitor for web shells in Exchange OWA paths** — ASPX files written to auth directories are a critical indicator.
3. **Alert on executables in user document directories** — `cmd.exe` in `C:\Users\...\Documents\` is anomalous.
4. **Correlate multiple log sources** — Sysmon alone missed the full picture; IIS logs were essential for reconstructing initial access.
5. **Pivot between evidence** — Each finding led to the next; process injection findings led to credential access discovery.
6. **Validate hashes against threat intelligence** — MD5 `290c7dfb01e50cea9e19da81a781af2c` confirms Conti affiliation.

---

## 📁 Repository Structure

```
Conti-Ransomware-Incident-Response/
│
├── README.md                    ← This file — Executive overview
├── IOC.md                       ← Full IOC tables (files, hashes, users, commands)
├── Timeline.md                  ← Chronological attack timeline with MITRE mapping
├── MITRE-ATTACK.md              ← Full MITRE ATT&CK technique mapping
├── Splunk-Queries.md            ← All Splunk SPL queries used in investigation
├── Attack-Chain.md              ← Mermaid attack chain diagram
├── Detection-Opportunities.md   ← Detection rules and alerting strategies
├── Lessons-Learned.md           ← Post-incident lessons and recommendations
│
├── Questions/
│   ├── Q01.md                   ← Ransomware binary location
│   ├── Q02.md                   ← Sysmon Event ID identification
│   ├── Q03.md                   ← Malware MD5 hash extraction
│   ├── Q04.md                   ← Ransom note propagation
│   ├── Q05.md                   ← Backdoor account creation
│   ├── Q06.md                   ← Process injection analysis
│   ├── Q07.md                   ← Credential access (LSASS)
│   ├── Q08.md                   ← Web shell identification
│   ├── Q09.md                   ← Web shell execution command
│   └── Q10.md                   ← Threat intelligence — CVEs
│
└── images/
    ├── q01/                     ← Screenshots for Q1 investigation
    ├── q02/                     ← Screenshots for Q2 investigation
    ├── q03/                     ← Screenshots for Q3 investigation
    ├── q04/                     ← Screenshots for Q4 investigation
    ├── q05/                     ← Screenshots for Q5 investigation
    ├── q06/                     ← Screenshots for Q6 investigation
    ├── q07/                     ← Screenshots for Q7 investigation
    ├── q08/                     ← Screenshots for Q8 investigation
    ├── q09/                     ← Screenshots for Q9 investigation
    └── architecture/            ← Architecture and attack chain diagrams
```

---

## 🔎 Investigation Questions

| # | Question | Key Finding |
|---|---------|------------|
| [Q01](Questions/Q01.md) | Ransomware binary location | `C:\Users\Administrator\Documents\cmd.exe` |
| [Q02](Questions/Q02.md) | Sysmon Event ID for file creation | Event ID `11` |
| [Q03](Questions/Q03.md) | Malware MD5 hash | `290c7dfb01e50cea9e19da81a781af2c` |
| [Q04](Questions/Q04.md) | File dropped in multiple locations | `readme.txt` |
| [Q05](Questions/Q05.md) | User creation command | `net user /add securityninja hardToHack123$` |
| [Q06](Questions/Q06.md) | Process injection target | `C:\Windows\System32\wbem\unsecapp.exe` |
| [Q07](Questions/Q07.md) | Credential access target | `C:\Windows\System32\lsass.exe` |
| [Q08](Questions/Q08.md) | Web shell filename | `i3gfPctK1c2x.aspx` |
| [Q09](Questions/Q09.md) | Web shell execution command | `attrib.exe -r \\win-aoqkg2as2q7.bellybear.local\C$\...` |
| [Q10](Questions/Q10.md) | CVEs exploited | CVE-2020-0796, CVE-2018-13374, CVE-2018-13379 |

---

## 📖 References

| Resource | Link |
|---------|------|
| MITRE ATT&CK — Conti | https://attack.mitre.org/software/S0575/ |
| CVE-2020-0796 (SMBGhost) | https://nvd.nist.gov/vuln/detail/CVE-2020-0796 |
| CVE-2018-13374 (Fortinet) | https://nvd.nist.gov/vuln/detail/CVE-2018-13374 |
| CVE-2018-13379 (Fortinet VPN) | https://nvd.nist.gov/vuln/detail/CVE-2018-13379 |
| Sysmon Event ID Reference | https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon |
| Conti Ransomware CISA Advisory | https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-265a |
| VirusTotal | https://www.virustotal.com/ |
| Splunk SPL Documentation | https://docs.splunk.com/Documentation/Splunk/latest/SearchReference |

---

<div align="center">

---

**Conti Ransomware — Incident Response Case Study**  
*Methodology · Evidence · MITRE ATT&CK · Detection*

[![DFIR](https://img.shields.io/badge/Discipline-Digital%20Forensics%20%26%20Incident%20Response-red?style=flat-square)](.)
[![Splunk](https://img.shields.io/badge/SIEM-Splunk-green?style=flat-square)](.)
[![ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-orange?style=flat-square)](.)

*Treat every alert as a potential breach. Investigate with evidence. Document everything.*

</div>
