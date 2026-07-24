# 🔔 Detection Opportunities

**Incident:** Conti Ransomware Intrusion  
**Host:** `WIN-AOQKG2AS2Q7` | Domain: `bellybear.local`  
**Purpose:** Actionable detection rules derived from forensic investigation findings

---

> [!IMPORTANT]
> Each detection opportunity below was identified by analyzing attacker behavior during this investigation. Implementing these rules as SIEM alerts will improve detection posture against Conti and similar ransomware-as-a-service (RaaS) intrusions.

---

## 📋 Table of Contents

- [Detection 1 — Executable in User Document Directory](#detection-1--executable-in-user-document-directory)
- [Detection 2 — Ransom Note Mass Creation](#detection-2--ransom-note-mass-creation)
- [Detection 3 — Web Shell POST Requests](#detection-3--web-shell-post-requests)
- [Detection 4 — New ASPX Files in Exchange Directories](#detection-4--new-aspx-files-in-exchange-directories)
- [Detection 5 — PowerShell Process Injection via CreateRemoteThread](#detection-5--powershell-process-injection-via-createremotethread)
- [Detection 6 — LSASS Memory Access](#detection-6--lsass-memory-access)
- [Detection 7 — Backdoor Account Creation](#detection-7--backdoor-account-creation)
- [Detection 8 — Privilege Group Manipulation via Net Commands](#detection-8--privilege-group-manipulation-via-net-commands)
- [Detection 9 — attrib.exe Used on Exchange Web Paths](#detection-9--attribexe-used-on-exchange-web-paths)
- [Detection 10 — CVE Exploitation Indicators](#detection-10--cve-exploitation-indicators)
- [Detection Priority Matrix](#detection-priority-matrix)

---

## Detection 1 — Executable in User Document Directory

**Technique:** File masquerading (T1036.004)  
**Severity:** 🔴 Critical  
**Log Source:** Sysmon Event ID 1 (Process Create) or Event ID 11 (File Create)

**Why it matters:**  
The ransomware binary was placed in `C:\Users\Administrator\Documents\cmd.exe` — a user's Documents folder. Legitimate Windows executables do not reside in user document directories. This is a classic masquerading technique.

**Splunk Detection Rule:**
```spl
index=* EventCode=1
| search Image="C:\\Users\\*\\Documents\\*.exe"
| table _time, Computer, User, Image, CommandLine, ParentImage
| sort -_time
```

**Alert Condition:** Any process execution from `C:\Users\*\Documents\*.exe`

**Response Actions:**
1. Immediately isolate the affected host
2. Kill the suspicious process
3. Collect the binary for malware analysis
4. Check hash against threat intelligence

---

## Detection 2 — Ransom Note Mass Creation

**Technique:** Data Encrypted for Impact (T1486)  
**Severity:** 🔴 Critical  
**Log Source:** Sysmon Event ID 11 (File Create)

**Why it matters:**  
Ransomware drops ransom notes (`readme.txt`) in every encrypted directory. High-frequency `.txt` file creation from a non-standard process path is a strong ransomware indicator.

**Splunk Detection Rule:**
```spl
index=* EventCode=11 TargetFilename="*readme.txt*"
| stats count by Image, Computer
| where count > 5
| table Computer, Image, count
| sort -count
```

**Threshold Tuning:** Alert when a single process creates more than 5 `readme.txt` files in any 60-second window.

**Enhanced Rule — High-Frequency File Creation:**
```spl
index=* EventCode=11
| bin _time span=60s
| stats count by _time, Image, Computer
| where count > 100
| table _time, Computer, Image, count
```

---

## Detection 3 — Web Shell POST Requests

**Technique:** Web Shell (T1505.003)  
**Severity:** 🔴 Critical  
**Log Source:** IIS Logs

**Why it matters:**  
Web shells receive commands via HTTP POST requests. Any POST request to an ASPX file outside of known application directories — especially Exchange OWA paths — is suspicious.

**Splunk Detection Rule:**
```spl
index=* cs_method=POST uri_path="*.aspx"
| stats count by uri_path, c_ip
| where count > 3
| table uri_path, c_ip, count
| sort -count
```

**Baseline Exclusions:**  
Whitelist known legitimate Exchange ASPX endpoints (e.g., OWA login, ECP, autodiscover). Alert on any ASPX file not in your approved baseline.

**High-Fidelity Rule:**
```spl
index=* POST "*.aspx" uri_path="*/owa/auth/*"
| search NOT uri_path IN ("*/owa/auth/logon.aspx", "*/owa/auth/owaauth.aspx")
| table _time, c_ip, uri_path, sc_status
```

---

## Detection 4 — New ASPX Files in Exchange Directories

**Technique:** Web Shell (T1505.003)  
**Severity:** 🔴 Critical  
**Log Source:** Sysmon Event ID 11 (File Create)

**Why it matters:**  
Legitimate Exchange updates are managed by the installer — new ASPX files appearing in Exchange directories outside of patch cycles are unauthorized.

**Splunk Detection Rule:**
```spl
index=* EventCode=11 TargetFilename="*Exchange Server*" TargetFilename="*.aspx"
| table _time, Computer, Image, TargetFilename
| sort -_time
```

**File Integrity Monitoring Alternative:**  
Implement FIM on:  
- `C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\`
- `C:\Program Files\Microsoft\Exchange Server\V15\ClientAccess\`

Alert on any new `.aspx` file creation.

---

## Detection 5 — PowerShell Process Injection via CreateRemoteThread

**Technique:** Process Injection (T1055), PowerShell (T1059.001)  
**Severity:** 🔴 Critical  
**Log Source:** Sysmon Event ID 8 (CreateRemoteThread)

**Why it matters:**  
PowerShell injecting threads into other processes is a classic offensive technique. Legitimate PowerShell operations do not use `CreateRemoteThread` against system processes.

**Splunk Detection Rule:**
```spl
index=* EventCode=8 SourceImage="*powershell.exe*"
| table _time, Computer, SourceImage, TargetImage, NewThreadId, StartAddress
| sort -_time
```

**Alert Condition:** Any `CreateRemoteThread` event where `SourceImage` contains `powershell.exe`.

**Zero-Tolerance Rule — LSASS + PowerShell:**
```spl
index=* EventCode=8 SourceImage="*powershell.exe*" TargetImage="*lsass.exe*"
| eval severity="CRITICAL"
| table _time, Computer, SourceImage, TargetImage, severity
```

---

## Detection 6 — LSASS Memory Access

**Technique:** OS Credential Dumping: LSASS Memory (T1003.001)  
**Severity:** 🔴 Critical  
**Log Source:** Sysmon Event ID 8 (CreateRemoteThread) / Windows Security Event ID 4656

**Why it matters:**  
Any unauthorized process accessing LSASS memory is attempting credential theft. This is a tier-1 alert that requires immediate response.

**Splunk Detection Rule:**
```spl
index=* EventCode=8 TargetImage="*lsass.exe*"
| table _time, Computer, SourceImage, TargetImage, GrantedAccess
| sort -_time
```

**Exclusion Baseline:**  
Whitelist known legitimate LSASS access patterns:
- `C:\Windows\System32\wininit.exe`
- `C:\Windows\System32\services.exe`
- AV/EDR product executables (vendor-specific)

Alert on all others.

---

## Detection 7 — Backdoor Account Creation

**Technique:** Create Local Account (T1136.001)  
**Severity:** 🔴 Critical  
**Log Source:** Windows Security Event ID 4720

**Why it matters:**  
New local accounts on servers — especially during off-hours — are a strong indicator of attacker persistence establishment.

**Splunk Detection Rule:**
```spl
index=* EventCode=4720
| table _time, Computer, SubjectUserName, TargetUserName
| sort -_time
```

**Enhanced Rule — Correlate with Group Addition:**
```spl
index=* (EventCode=4720 OR EventCode=4732)
| eval activity=if(EventCode==4720, "Account Created", "Group Member Added")
| table _time, Computer, SubjectUserName, TargetUserName, activity
| sort _time
```

> [!WARNING]
> Windows Security Event ID 4732 (A member was added to a security-enabled local group) should always be monitored alongside 4720.

---

## Detection 8 — Privilege Group Manipulation via Net Commands

**Technique:** Account Manipulation (T1098)  
**Severity:** 🟠 High  
**Log Source:** Sysmon Event ID 1 (Process Create) / Process CommandLine

**Why it matters:**  
Attackers routinely use `net localgroup` to escalate privileges for newly created backdoor accounts. This command pattern is rarely used by legitimate administrative automation.

**Splunk Detection Rule:**
```spl
index=* CommandLine="*localgroup*administrators*" OR CommandLine="*localgroup*Remote Desktop Users*"
| table _time, Computer, User, CommandLine, ParentImage
| sort -_time
```

**Specific Attacker Command Pattern:**
```spl
index=* CommandLine="*net localgroup*" CommandLine="*/add*"
| table _time, Computer, User, CommandLine
| sort -_time
```

---

## Detection 9 — attrib.exe Used on Exchange Web Paths

**Technique:** Web Shell (T1505.003)  
**Severity:** 🟠 High  
**Log Source:** Process CommandLine logs

**Why it matters:**  
Using `attrib.exe` to modify file attributes in Exchange directories is not a standard administrative task. This indicates an attacker modifying a web shell file.

**Splunk Detection Rule:**
```spl
index=* CommandLine="*attrib*" CommandLine="*Exchange Server*"
| table _time, Computer, User, CommandLine, ParentImage
| sort -_time
```

**Broader Detection — attrib on UNC Paths:**
```spl
index=* Image="*attrib.exe*" CommandLine="*\\\\*"
| table _time, Computer, User, CommandLine
| sort -_time
```

---

## Detection 10 — CVE Exploitation Indicators

**Technique:** Exploit Public-Facing Application (T1190)  
**Severity:** 🔴 Critical  
**Log Source:** Network IDS/IPS, Firewall, IIS Logs

**Why it matters:**  
CVE-2018-13379 exploitation leaves artifacts in VPN logs (path traversal attempts for `/remote/fgt_lang`). Exchange exploitation attempts appear in IIS logs as unusual HTTP methods or paths.

**Network Detection Patterns:**
| CVE | Pattern to Alert |
|-----|----------------|
| CVE-2018-13379 | HTTP GET to `/remote/fgt_lang?lang=/////../../../..//////////dev/cmdb/sslvpn_websession` |
| CVE-2018-13374 | Authentication bypass patterns on Fortinet management interfaces |
| CVE-2020-0796 | SMB packets with compression (port 445) with oversized `OriginalCompressedSegmentSize` |

**Patch Verification Query (Vulnerability Management Integration):**
```spl
| inputlookup asset_inventory.csv
| where patch_date < "2020-01-01" AND product IN ("Fortinet FortiOS", "Windows Server 2019")
| table hostname, product, patch_date, cve_risk
```

---

## Detection Priority Matrix

| Priority | Detection | Technique | Expected Volume | Response SLA |
|---------|-----------|-----------|----------------|-------------|
| P1 | LSASS access by non-system process | T1003.001 | Very Low | **15 minutes** |
| P1 | Executable running from user Documents | T1036.004 | Very Low | **15 minutes** |
| P1 | PowerShell CreateRemoteThread injection | T1055 | Very Low | **15 minutes** |
| P1 | New ASPX file in Exchange auth directory | T1505.003 | Very Low | **15 minutes** |
| P1 | High-frequency readme.txt creation | T1486 | Very Low | **15 minutes** |
| P2 | Web shell POST requests to OWA | T1505.003 | Low | **30 minutes** |
| P2 | New local account on server | T1136.001 | Low | **30 minutes** |
| P2 | net localgroup /add administrators | T1098 | Low | **30 minutes** |
| P3 | attrib.exe on Exchange web paths | T1505.003 | Low | **1 hour** |
| P3 | net user /add commands on servers | T1136.001 | Low | **1 hour** |

---

*[← Back to README](README.md) | [View Lessons Learned →](Lessons-Learned.md) | [View Splunk Queries →](Splunk-Queries.md)*
