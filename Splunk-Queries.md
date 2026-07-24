# 🔍 Splunk Queries — Investigation Reference

**Incident:** Conti Ransomware Intrusion  
**SIEM:** Splunk Enterprise  
**Log Sources:** Sysmon · Windows Security · IIS  
**Host:** `WIN-AOQKG2AS2Q7`

---

> [!TIP]
> All queries below are production-ready Splunk SPL. Copy and run them directly against your Splunk index. Replace `index=*` with your specific index name for better performance in production environments.

---

## 📋 Table of Contents

- [Query 1 — Ransomware File Creation Detection](#query-1--ransomware-file-creation-detection)
- [Query 2 — Sysmon Event ID 11 File Creation](#query-2--sysmon-event-id-11-file-creation)
- [Query 3 — Malware Hash Extraction](#query-3--malware-hash-extraction)
- [Query 4 — Ransom Note Frequency Analysis](#query-4--ransom-note-frequency-analysis)
- [Query 5A — Account Creation Detection](#query-5a--account-creation-detection)
- [Query 5B — Net Command Forensics](#query-5b--net-command-forensics)
- [Query 6 — Process Injection Detection](#query-6--process-injection-detection)
- [Query 7 — LSASS Credential Access](#query-7--lsass-credential-access)
- [Query 8 — Web Shell POST Detection](#query-8--web-shell-post-detection)
- [Query 9 — Web Shell Command Execution](#query-9--web-shell-command-execution)
- [Bonus Hunt Queries](#bonus-hunt-queries)

---

## Query 1 — Ransomware File Creation Detection

**Investigation Purpose:** Identify the executable responsible for creating ransom notes by monitoring Sysmon file creation events filtered for `.txt` files.

```spl
index=* EventCode=11 TargetFilename="*.txt"
```

**Fields of Interest:**
| Field | Description |
|-------|-------------|
| `Image` | The process that created the file — reveals the ransomware binary path |
| `TargetFilename` | The path and name of the created file (e.g., `readme.txt`) |
| `Computer` | The hostname where the event was recorded |
| `User` | The account context under which the file was created |
| `UtcTime` | Timestamp of the file creation event |

**Expected Finding:** `Image = C:\Users\Administrator\Documents\cmd.exe`

**Performance Tip:**
```spl
index=* EventCode=11 TargetFilename="*.txt"
| table _time, Computer, User, Image, TargetFilename
| sort -_time
```

---

## Query 2 — Sysmon Event ID 11 File Creation

**Investigation Purpose:** Confirm the Sysmon event type used to track file creation activity.

```spl
index=* EventCode=11 TargetFilename="*.txt"
```

**Context:** Sysmon Event ID 11 (`FileCreate`) is generated whenever a file is created or overwritten. This makes it invaluable for tracking ransomware activity, web shell drops, and malware staging.

**Sysmon Event ID Reference:**
| Event ID | Name | Use Case |
|---------|------|---------|
| 1 | Process Create | Track new process execution |
| 3 | Network Connection | Track C2 and lateral movement |
| 7 | Image Loaded | Track DLL injection |
| **8** | **CreateRemoteThread** | **Track process injection** |
| **11** | **FileCreate** | **Track file drops and ransom notes** |
| 13 | RegistryEvent | Track registry persistence |
| 22 | DNSEvent | Track DNS-based C2 |

---

## Query 3 — Malware Hash Extraction

**Investigation Purpose:** Extract the MD5 hash of the ransomware binary for threat intelligence correlation.

```spl
index=* Image="C:\Users\Administrator\Documents\cmd.exe" MD5
```

**Fields of Interest:**
| Field | Description |
|-------|-------------|
| `Hashes` | Contains MD5, SHA1, SHA256 hashes of the process image |
| `Image` | Confirms we are looking at the correct process |
| `ProcessId` | Process ID for cross-event correlation |

**Expected Finding:** MD5 = `290c7dfb01e50cea9e19da81a781af2c`

**Enhanced Query — Parse Hash Field:**
```spl
index=* Image="C:\Users\Administrator\Documents\cmd.exe"
| rex field=Hashes "MD5=(?<md5_hash>[A-F0-9]{32})"
| table _time, Image, md5_hash, ProcessId
| dedup md5_hash
```

---

## Query 4 — Ransom Note Frequency Analysis

**Investigation Purpose:** Determine which filename appears most frequently across multiple directories, identifying the ransom note.

```spl
index=* EventCode=11
| stats count by TargetFilename
| sort -count
```

**Expected Finding:** `readme.txt` appears in the highest count across multiple directories.

**Enhanced Query — Show Only Files Created by Ransomware Binary:**
```spl
index=* EventCode=11 Image="C:\Users\Administrator\Documents\cmd.exe"
| stats count by TargetFilename
| sort -count
| head 20
```

**Pivot Query — Find All Directories Containing Ransom Notes:**
```spl
index=* EventCode=11 TargetFilename="*readme.txt*"
| rex field=TargetFilename "(?<directory>.*\\\\)readme\.txt"
| table _time, Computer, directory
| sort _time
```

---

## Query 5A — Account Creation Detection

**Investigation Purpose:** Detect new user account creation on the compromised host using Windows Security Event ID 4720.

```spl
index=* EventCode=4720 host="WIN-AOQKG2AS2Q7"
```

**Fields of Interest:**
| Field | Description |
|-------|-------------|
| `TargetUserName` | The name of the newly created account |
| `SubjectUserName` | The account that performed the creation action |
| `Computer` | Host where the account was created |
| `_time` | Timestamp of account creation |

**Expected Finding:** `TargetUserName = securityninja`

---

## Query 5B — Net Command Forensics

**Investigation Purpose:** Recover the exact command-line used to create and manipulate the backdoor account.

```spl
index=* host="WIN-AOQKG2AS2Q7" CommandLine="*net*"
```

**Expected Findings:**
```cmd
net user /add securityninja hardToHack123$
net localgroup administrators securityninja /add
net localgroup "Remote Desktop Users" securityninja /add
```

**Enhanced Query — Focus on Group Membership Changes:**
```spl
index=* host="WIN-AOQKG2AS2Q7" CommandLine="*localgroup*"
| table _time, User, CommandLine, ParentImage
| sort _time
```

---

## Query 6 — Process Injection Detection

**Investigation Purpose:** Detect process injection via Sysmon Event ID 8 (CreateRemoteThread), identifying both the source and target processes.

```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
```

**Fields of Interest:**
| Field | Description |
|-------|-------------|
| `SourceImage` | The process that initiated the thread injection |
| `TargetImage` | The process that received the injected thread |
| `NewThreadId` | Thread ID of the created remote thread |
| `StartAddress` | Memory address of the injected thread |

**Expected Findings:**
- `SourceImage`: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- `TargetImage`: `C:\Windows\System32\wbem\unsecapp.exe`

**Enhanced Query — Show All Injection Events with Context:**
```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
| table _time, SourceImage, TargetImage, NewThreadId, StartAddress
| sort _time
```

---

## Query 7 — LSASS Credential Access

**Investigation Purpose:** Identify attempts to access LSASS memory for credential dumping using Sysmon Event ID 8.

```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
```

**Key Filter for LSASS Specifically:**
```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7" TargetImage="C:\\Windows\\System32\\lsass.exe"
```

**Expected Finding:** `TargetImage = C:\Windows\System32\lsass.exe`

**Enterprise Detection Query:**
```spl
index=* EventCode=8 TargetImage="*lsass.exe*"
| table _time, Computer, SourceImage, TargetImage, GrantedAccess
| sort -_time
```

> [!WARNING]
> Any `CreateRemoteThread` event targeting `lsass.exe` from a non-system process is a **critical security incident** and requires immediate response.

---

## Query 8 — Web Shell POST Detection

**Investigation Purpose:** Detect HTTP POST requests to ASPX files in IIS logs, indicating web shell interaction.

```spl
index=* POST "*.aspx"
```

**Fields of Interest:**
| Field | Description |
|-------|-------------|
| `uri_path` | The URI of the web shell |
| `cs_method` | HTTP method (POST = command submission to web shell) |
| `c_ip` | Client IP address making the request |
| `sc_status` | HTTP response code |
| `cs_bytes` | Request size — large sizes may indicate data exfiltration |

**Expected Finding:** `uri_path = /owa/auth/i3gfPctK1c2x.aspx`

**Enhanced Query — Focus on OWA Path:**
```spl
index=* POST "*.aspx" uri_path="*/owa/auth/*"
| table _time, c_ip, uri_path, cs_method, sc_status, cs_bytes, sc_bytes
| sort -_time
```

---

## Query 9 — Web Shell Command Execution

**Investigation Purpose:** Recover the exact command used to interact with the web shell — specifically the `attrib.exe` command to modify web shell attributes.

```spl
index=* CommandLine="*i3gfPctK1c2x.aspx*"
```

**Expected Finding:**
```cmd
attrib.exe -r \\win-aoqkg2as2q7.bellybear.local\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx
```

**Context:** The `-r` flag removes the read-only attribute, suggesting the web shell was initially read-only and the attacker needed to modify it.

---

## Bonus Hunt Queries

### Hunt for All Sysmon EID 11 from Suspicious Paths

```spl
index=* EventCode=11
| search NOT Image IN ("C:\\Windows\\*", "C:\\Program Files\\*", "C:\\Program Files (x86)\\*")
| table _time, Computer, Image, TargetFilename
| sort -_time
```

### Hunt for All Remote Thread Injections

```spl
index=* EventCode=8
| table _time, Computer, SourceImage, TargetImage, NewThreadId
| sort -_time
```

### Hunt for Password in CommandLine

```spl
index=* host="WIN-AOQKG2AS2Q7" CommandLine="*net user*"
| table _time, User, CommandLine
```

### Correlate All Attacker Activity by Host

```spl
index=* host="WIN-AOQKG2AS2Q7"
(EventCode=11 OR EventCode=8 OR EventCode=4720)
| table _time, EventCode, User, Image, TargetFilename, TargetImage, SourceImage, CommandLine
| sort _time
```

### Detect Masquerading — cmd.exe Outside System32

```spl
index=* EventCode=1 Image="*cmd.exe*"
| search NOT Image="C:\\Windows\\System32\\cmd.exe"
| search NOT Image="C:\\Windows\\SysWOW64\\cmd.exe"
| table _time, Computer, User, Image, CommandLine, ParentImage
```

---

*[← Back to README](README.md) | [View Attack Chain →](Attack-Chain.md) | [View Detection Opportunities →](Detection-Opportunities.md)*
