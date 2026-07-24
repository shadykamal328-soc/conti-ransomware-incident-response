# 📚 Lessons Learned

**Incident:** Conti Ransomware Intrusion  
**Host:** `WIN-AOQKG2AS2Q7` | Domain: `bellybear.local`  
**Document Type:** Post-Incident Review — Lessons Learned & Recommendations

---

> [!IMPORTANT]
> These lessons are derived directly from forensic analysis of the Conti ransomware intrusion. Each lesson is linked to specific evidence and supported by concrete recommendations.

---

## 📋 Table of Contents

- [Lesson 1 — Patch Internet-Facing Applications Promptly](#lesson-1--patch-internet-facing-applications-promptly)
- [Lesson 2 — Monitor Exchange OWA Directories for Unauthorized Files](#lesson-2--monitor-exchange-owa-directories-for-unauthorized-files)
- [Lesson 3 — Alert on Executables in Anomalous Locations](#lesson-3--alert-on-executables-in-anomalous-locations)
- [Lesson 4 — Correlate Multiple Log Sources](#lesson-4--correlate-multiple-log-sources)
- [Lesson 5 — Protect LSASS from Unauthorized Access](#lesson-5--protect-lsass-from-unauthorized-access)
- [Lesson 6 — Validate All Hashes Against Threat Intelligence](#lesson-6--validate-all-hashes-against-threat-intelligence)
- [Lesson 7 — Monitor Local Account and Group Changes on Servers](#lesson-7--monitor-local-account-and-group-changes-on-servers)
- [Lesson 8 — Pivot Between Evidence Sources](#lesson-8--pivot-between-evidence-sources)
- [Recommendations Summary Table](#recommendations-summary-table)
- [Post-Incident Action Plan](#post-incident-action-plan)

---

## Lesson 1 — Patch Internet-Facing Applications Promptly

**What happened:**  
The attacker gained initial access by exploiting known, patched vulnerabilities in internet-facing infrastructure:
- **CVE-2018-13379** — Fortinet SSL VPN path traversal (CVSS 9.8) — patched in 2019
- **CVE-2018-13374** — Fortinet FortiOS access control issue (CVSS 6.5) — patched in 2018
- **CVE-2020-0796** — Microsoft SMBGhost (CVSS 10.0) — patched March 2020

**Why it matters:**  
All three CVEs had patches available months to years before this intrusion. Delayed patching of internet-facing systems is the primary enabler of Conti intrusions.

**Recommendations:**
- Establish a patch SLA of **72 hours** for Critical CVEs on internet-facing systems
- Maintain a real-time asset inventory that tracks patch status per host
- Subscribe to vendor security advisories (Microsoft, Fortinet) and CISA KEV (Known Exploited Vulnerabilities) catalog
- Consider vulnerability management tools (e.g., Tenable, Qualys) for automated scanning

---

## Lesson 2 — Monitor Exchange OWA Directories for Unauthorized Files

**What happened:**  
The attacker planted the web shell `i3gfPctK1c2x.aspx` in:
```
C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\
```

This directory contains known, fixed ASPX files from the Exchange installation. Any new ASPX file here is unauthorized.

**Why it matters:**  
Web shells provide durable persistence — the attacker could return to the compromised system even if other persistence mechanisms were removed.

**Recommendations:**
- Implement **File Integrity Monitoring (FIM)** on all Exchange web directories
- Alert immediately when new `.aspx`, `.php`, `.jsp`, or `.ashx` files appear outside known application updates
- Audit Exchange directories quarterly against a known-good baseline
- Consider using **Microsoft Defender for Identity** for Exchange-specific threat detection

---

## Lesson 3 — Alert on Executables in Anomalous Locations

**What happened:**  
The ransomware binary `cmd.exe` was placed in `C:\Users\Administrator\Documents\`, deliberately mimicking the legitimate Windows command interpreter located in `C:\Windows\System32\`.

**Why it matters:**  
Process masquerading is a trivial but highly effective evasion technique. Monitoring process execution paths catches this immediately.

**Recommendations:**
- Create SIEM alerts for process execution from paths outside:
  - `C:\Windows\System32\`
  - `C:\Windows\SysWOW64\`
  - `C:\Program Files\`
  - `C:\Program Files (x86)\`
- Pay special attention to system binary names (`cmd.exe`, `svchost.exe`, `explorer.exe`) running from user directories
- Consider **Application Control** (e.g., Windows Defender Application Control / AppLocker) to block execution from user-writable locations

---

## Lesson 4 — Correlate Multiple Log Sources

**What happened:**  
No single log source captured the full attack picture:
- **Sysmon** revealed the ransomware binary, process injection, and credential access
- **Windows Security logs** captured the backdoor account creation (EID 4720)
- **IIS logs** were essential for identifying the web shell and reconstructing initial access

**Why it matters:**  
Attackers rely on investigators looking at log sources in isolation. Cross-source correlation reveals the full kill chain.

**Recommendations:**
- Ensure Sysmon, Windows Security, and IIS logs are all ingested into your SIEM
- Build correlated detection rules that span multiple log sources (e.g., `EventCode=4720` correlated with prior `POST *.aspx` web shell access)
- Consider ingesting additional sources: PowerShell script block logging, Windows DNS logs, Firewall logs
- Test your SIEM's correlation coverage quarterly with purple team exercises

---

## Lesson 5 — Protect LSASS from Unauthorized Access

**What happened:**  
The attacker used `CreateRemoteThread` to inject into `lsass.exe`, enabling credential extraction from memory. Stolen credentials enable lateral movement across the entire `bellybear.local` domain.

**Why it matters:**  
Once an attacker has LSASS credentials, they own the domain. LSASS protection is the last line of defense before complete domain compromise.

**Recommendations:**
- Enable **LSA Protection** (RunAsPPL):
  ```
  HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa
  RunAsPPL = 1
  ```
- Enable **Windows Credential Guard** on Windows 10/11 and Server 2016+ systems
- Alert on ANY `CreateRemoteThread` events targeting `lsass.exe` from non-system processes
- Consider deploying **EDR** with LSASS protection capabilities (CrowdStrike, SentinelOne, Microsoft Defender for Endpoint)

---

## Lesson 6 — Validate All Hashes Against Threat Intelligence

**What happened:**  
The ransomware binary had an MD5 hash of `290c7dfb01e50cea9e19da81a781af2c`. This hash can be submitted to VirusTotal for immediate family classification and campaign attribution.

**Why it matters:**  
Hash validation:
1. Confirms the threat family (Conti)
2. Reveals prior observations (when and where the sample was seen)
3. Provides additional IOCs (network indicators, behavioral signatures)
4. Supports prioritization and escalation decisions

**Recommendations:**
- Integrate VirusTotal or MISP into your SIEM/SOAR pipeline for automatic hash lookups
- Build playbooks that automatically submit new process hashes to threat intelligence platforms
- Maintain a local threat intelligence feed (MISP, OpenCTI) populated with known Conti IOCs
- Subscribe to ISAC threat feeds relevant to your sector

---

## Lesson 7 — Monitor Local Account and Group Changes on Servers

**What happened:**  
The attacker created a local account `securityninja` and added it to `Administrators` and `Remote Desktop Users` groups. Windows Security logged this as Event ID 4720 — but without alerting, it went undetected.

**Why it matters:**  
Backdoor accounts provide persistence that survives web shell removal, reboots, and patch cycles. They can remain active indefinitely if not detected.

**Recommendations:**
- Alert on Windows Security Event ID **4720** (account created) on all servers
- Alert on Event ID **4732** (member added to security group) for `Administrators` and `Remote Desktop Users`
- Review local account lists on servers monthly
- Enforce **Privileged Access Workstations (PAWs)** and **Just-In-Time (JIT) access** for administrative tasks
- Disable or remove local accounts that are not required by role

---

## Lesson 8 — Pivot Between Evidence Sources

**What happened:**  
Each piece of evidence led to the next:
1. Sysmon EID 11 (readme.txt creation) → ransomware binary path
2. Ransomware binary path → MD5 hash via Hashes field
3. EID 4720 (account creation) → net commands via CommandLine search
4. Sysmon EID 8 (CreateRemoteThread) → both process injection AND credential access
5. IIS POST logs → web shell → attrib.exe command

**Why it matters:**  
DFIR is a non-linear process. Each answer opens new questions. Investigators must pivot fluidly between log sources, process relationships, and timeline context.

**Recommendations:**
- Train SOC analysts in multi-source pivoting and log correlation
- Build investigation runbooks for common attack patterns (web shell → process injection → credential access)
- Use a case management platform (e.g., TheHive, Jira) to track pivots and evidence chain-of-custody
- Conduct quarterly purple team exercises using Conti-like TTPs to validate detection and response capability

---

## Recommendations Summary Table

| # | Recommendation | Priority | Effort | Impact |
|---|---------------|---------|--------|--------|
| 1 | Patch CVE-2018-13379, CVE-2018-13374, CVE-2020-0796 immediately | 🔴 Critical | Low | Very High |
| 2 | Implement FIM on Exchange web directories | 🔴 Critical | Medium | Very High |
| 3 | Alert on process execution from user-writable paths | 🔴 Critical | Low | High |
| 4 | Enable LSA Protection (RunAsPPL) | 🔴 Critical | Low | Very High |
| 5 | Ingest and correlate IIS + Sysmon + Security logs in SIEM | 🟠 High | Medium | Very High |
| 6 | Integrate VirusTotal/MISP for automatic hash lookups | 🟠 High | Medium | High |
| 7 | Alert on Windows Security EID 4720, 4732 for servers | 🟠 High | Low | High |
| 8 | Enable PowerShell Script Block Logging | 🟠 High | Low | High |
| 9 | Enable Windows Credential Guard | 🟠 High | Medium | Very High |
| 10 | Conduct purple team exercise — Conti TTPs | 🟡 Medium | High | High |

---

## Post-Incident Action Plan

```
IMMEDIATE (0-24 hours)
├─ Isolate WIN-AOQKG2AS2Q7 from network
├─ Disable account securityninja
├─ Remove web shell i3gfPctK1c2x.aspx
├─ Reset all credentials from affected systems (LSASS was accessed)
└─ Block MD5 290c7dfb01e50cea9e19da81a781af2c at endpoint controls

SHORT-TERM (1-7 days)
├─ Patch CVE-2018-13379, CVE-2018-13374, CVE-2020-0796
├─ Enable LSA Protection (RunAsPPL) on all servers
├─ Implement FIM on Exchange web directories
├─ Deploy SIEM alerts from Detection-Opportunities.md
└─ Review all servers for additional web shells and backdoor accounts

MEDIUM-TERM (1-4 weeks)
├─ Deploy Windows Credential Guard organization-wide
├─ Integrate threat intelligence feeds into SIEM
├─ Build investigation runbooks based on this intrusion
└─ Conduct purple team exercise using Conti TTPs

LONG-TERM (1-3 months)
├─ Establish 72-hour patch SLA for critical CVEs
├─ Implement privileged access management (PAM) solution
├─ Deploy EDR across all endpoints and servers
└─ Review and update Incident Response plan
```

---

*[← Back to README](README.md) | [View Detection Opportunities →](Detection-Opportunities.md) | [View IOCs →](IOC.md)*
