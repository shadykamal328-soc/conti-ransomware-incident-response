# 🛡 MITRE ATT&CK Framework Mapping

**Incident:** Conti Ransomware Intrusion  
**Host:** `WIN-AOQKG2AS2Q7` | Domain: `bellybear.local`  
**Framework Version:** MITRE ATT&CK® Enterprise v14

---

> [!NOTE]
> All technique mappings are grounded in forensic evidence collected during the investigation. Each technique is linked to specific log artifacts, Splunk queries, and observed behavior.

---

## 📋 Table of Contents

- [ATT&CK Navigator Coverage](#attck-navigator-coverage)
- [Full Technique Mapping Table](#full-technique-mapping-table)
- [Tactic-by-Tactic Breakdown](#tactic-by-tactic-breakdown)
- [Technique Details](#technique-details)

---

## ATT&CK Navigator Coverage

The following tactics were observed during this intrusion:

| Tactic | Observed? |
|--------|----------|
| Reconnaissance | Not observed in available logs |
| Resource Development | Not observed in available logs |
| **Initial Access** | ✅ Yes — T1190 |
| **Execution** | ✅ Yes — T1059.001 |
| **Persistence** | ✅ Yes — T1505.003, T1136.001, T1098 |
| Privilege Escalation | ✅ Yes — T1055 (dual-use), T1098 |
| **Defense Evasion** | ✅ Yes — T1055 |
| **Credential Access** | ✅ Yes — T1003.001 |
| Discovery | Not captured in reviewed log scope |
| Lateral Movement | Implied — credentials stolen via LSASS |
| Collection | Implied — data staged before encryption |
| Command & Control | Web shell serves as C2 channel (T1505.003) |
| Exfiltration | Not captured in reviewed log scope |
| **Impact** | ✅ Yes — Ransomware deployment (T1486 implied) |

---

## Full Technique Mapping Table

| MITRE ID | Technique Name | Sub-technique | Tactic(s) | Evidence | Splunk Query |
|---------|---------------|--------------|-----------|---------|-------------|
| [T1190](https://attack.mitre.org/techniques/T1190/) | Exploit Public-Facing Application | — | Initial Access | CVE-2018-13374, CVE-2018-13379, CVE-2020-0796 exploitation of Exchange Server | Threat Intelligence |
| [T1505.003](https://attack.mitre.org/techniques/T1505/003/) | Server Software Component: Web Shell | Web Shell | Persistence, Command & Control | `i3gfPctK1c2x.aspx` deployed at `/owa/auth/` | `index=* POST "*.aspx"` |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Command and Scripting Interpreter: PowerShell | PowerShell | Execution | `powershell.exe` as SourceImage in CreateRemoteThread events | `index=* EventCode=8 host="WIN-AOQKG2AS2Q7"` |
| [T1055](https://attack.mitre.org/techniques/T1055/) | Process Injection | — | Defense Evasion, Privilege Escalation | `powershell.exe` → `unsecapp.exe` via CreateRemoteThread (Sysmon EID 8) | `index=* EventCode=8 host="WIN-AOQKG2AS2Q7"` |
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | OS Credential Dumping: LSASS Memory | LSASS Memory | Credential Access | `lsass.exe` targeted via CreateRemoteThread (Sysmon EID 8) | `index=* EventCode=8 host="WIN-AOQKG2AS2Q7"` |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | Local Account | Persistence | Account `securityninja` created (Windows Security EID 4720) | `index=* EventCode=4720 host="WIN-AOQKG2AS2Q7"` |
| [T1098](https://attack.mitre.org/techniques/T1098/) | Account Manipulation | — | Persistence, Privilege Escalation | `securityninja` added to Administrators and Remote Desktop Users groups | `index=* host="WIN-AOQKG2AS2Q7" CommandLine="*net*"` |

---

## Tactic-by-Tactic Breakdown

---

### 🔴 Initial Access

<details>
<summary><strong>T1190 — Exploit Public-Facing Application</strong></summary>

**What happened:**  
The attacker exploited known vulnerabilities in the internet-facing Microsoft Exchange server and/or Fortinet VPN to gain unauthorized access to the `WIN-AOQKG2AS2Q7` host.

**CVEs Exploited:**
- **CVE-2020-0796** — Microsoft SMBv3 remote code execution (SMBGhost), CVSS 10.0
- **CVE-2018-13374** — Fortinet FortiOS improper access control, CVSS 6.5
- **CVE-2018-13379** — Fortinet SSL VPN path traversal — exposed credential files, CVSS 9.8

**Evidence:** Threat intelligence correlation — these CVEs were active at the time of intrusion and are consistent with Conti group TTPs documented in CISA advisory AA21-265A.

**Detection:**
- Monitor for exploitation signatures in network IDS/IPS
- Alert on new ASPX files in Exchange directories (post-exploitation artifact)

</details>

---

### 🟠 Persistence

<details>
<summary><strong>T1505.003 — Web Shell</strong></summary>

**What happened:**  
An ASPX web shell (`i3gfPctK1c2x.aspx`) was deployed to the Exchange OWA authentication directory, providing the attacker with persistent, authenticated remote code execution.

**File Path:** `C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx`  
**URI:** `/owa/auth/i3gfPctK1c2x.aspx`  
**Access Method:** HTTP POST requests

**Evidence:** IIS logs — POST requests to `*.aspx` within the OWA path.

**Splunk Query:**
```spl
index=* POST "*.aspx"
```

</details>

<details>
<summary><strong>T1136.001 — Create Local Account</strong></summary>

**What happened:**  
The attacker created a local account `securityninja` on `WIN-AOQKG2AS2Q7` to establish a second persistence mechanism independent of the web shell.

**Command:** `net user /add securityninja hardToHack123$`  
**Evidence:** Windows Security Event ID 4720 — New user account created.

**Splunk Query:**
```spl
index=* EventCode=4720 host="WIN-AOQKG2AS2Q7"
```

</details>

<details>
<summary><strong>T1098 — Account Manipulation</strong></summary>

**What happened:**  
After creating the `securityninja` account, the attacker added it to privileged groups to maximize access.

**Commands:**
```cmd
net localgroup administrators securityninja /add
net localgroup "Remote Desktop Users" securityninja /add
```

**Effect:** Full local administrator access + RDP capability for interactive sessions.

**Splunk Query:**
```spl
index=* host="WIN-AOQKG2AS2Q7" CommandLine="*net*"
```

</details>

---

### 🟡 Execution

<details>
<summary><strong>T1059.001 — PowerShell</strong></summary>

**What happened:**  
PowerShell (`powershell.exe`) was used as the primary execution engine for post-exploitation activities, including process injection into `unsecapp.exe`.

**Evidence:** Sysmon Event ID 8 — `SourceImage` field contains `powershell.exe`.

**SourceImage:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

**Splunk Query:**
```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
```

</details>

---

### 🟣 Defense Evasion / Privilege Escalation

<details>
<summary><strong>T1055 — Process Injection</strong></summary>

**What happened:**  
The attacker used `CreateRemoteThread` to inject malicious code from `powershell.exe` into `unsecapp.exe`, a legitimate Windows WMI process. This technique hides malicious activity under the guise of a trusted system process.

**SourceImage:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`  
**TargetImage:** `C:\Windows\System32\wbem\unsecapp.exe`  
**Sysmon Event:** EID 8 — CreateRemoteThread

**Splunk Query:**
```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
```

</details>

---

### 🔵 Credential Access

<details>
<summary><strong>T1003.001 — OS Credential Dumping: LSASS Memory</strong></summary>

**What happened:**  
The `lsass.exe` process (Local Security Authority Subsystem Service) was targeted via `CreateRemoteThread` injection. LSASS holds cached credentials, NTLM hashes, and Kerberos tickets — dumping its memory yields usable credentials for the entire domain.

**TargetImage:** `C:\Windows\System32\lsass.exe`  
**Sysmon Event:** EID 8 — CreateRemoteThread

**Impact of Credential Theft:**
- Domain account passwords / NTLM hashes
- Kerberos TGTs enabling pass-the-ticket attacks
- Potential for full domain compromise via privilege escalation

**Splunk Query:**
```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
```

</details>

---

### 🔴 Impact

<details>
<summary><strong>T1486 — Data Encrypted for Impact (Implied)</strong></summary>

**What happened:**  
The ransomware binary `C:\Users\Administrator\Documents\cmd.exe` (MD5: `290c7dfb01e50cea9e19da81a781af2c`) was executed and began encrypting files and dropping `readme.txt` ransom notes across multiple directories.

The choice of filename (`cmd.exe`) represents deliberate masquerading (T1036.004) to evade detection.

**Evidence:** Sysmon EID 11 — File creation events for `readme.txt` in multiple directories, sourced from the ransomware binary.

**Splunk Query:**
```spl
index=* EventCode=11 TargetFilename="*.txt"
```

</details>

---

## ATT&CK Matrix Summary

```
INITIAL ACCESS    EXECUTION       PERSISTENCE      DEFENSE EVASION   CREDENTIAL ACCESS   IMPACT
──────────────    ─────────────   ─────────────    ───────────────   ─────────────────   ──────
T1190             T1059.001       T1505.003        T1055             T1003.001           T1486*
Exploit           PowerShell      Web Shell        Process           LSASS Memory        Data
Public-Facing                                      Injection         Dumping             Encrypted
Application       
                                  T1136.001                                              
                                  Local Account    
                                  Creation         
                                  
                                  T1098
                                  Account
                                  Manipulation
```
*T1486 implied from ransom note evidence

---

*[← Back to README](README.md) | [View Timeline →](Timeline.md) | [View Splunk Queries →](Splunk-Queries.md)*
