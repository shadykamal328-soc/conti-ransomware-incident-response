# ⏱ Attack Timeline

**Incident:** Conti Ransomware Intrusion  
**Affected Host:** `WIN-AOQKG2AS2Q7` | Domain: `bellybear.local`  
**Timeline Type:** Reconstructed from Splunk — Sysmon + Windows Security + IIS logs

---

> [!NOTE]
> Times are relative to the order of forensic discovery. Absolute timestamps were not specified in log data reviewed. The sequence of events is established through log correlation and artifact evidence.

---

## 📋 Table of Contents

- [Phase 1 — Initial Access](#phase-1--initial-access)
- [Phase 2 — Persistence](#phase-2--persistence)
- [Phase 3 — Execution & Lateral Movement](#phase-3--execution--lateral-movement)
- [Phase 4 — Privilege Escalation & Credential Access](#phase-4--privilege-escalation--credential-access)
- [Phase 5 — Impact](#phase-5--impact)
- [Full Timeline Table](#full-timeline-table)
- [Timeline Visualization](#timeline-visualization)

---

## Phase 1 — Initial Access

> **MITRE Tactics:** Initial Access · Persistence

The attacker exploited vulnerabilities in the internet-facing Microsoft Exchange server. CVE-2018-13379 (Fortinet VPN path traversal) was likely leveraged to obtain valid credentials that provided initial network entry. The attacker subsequently exploited Exchange-specific vulnerabilities (CVE-2018-13374, CVE-2020-0796) to achieve code execution on the server.

Following exploitation, the attacker planted an ASPX web shell at:
```
/owa/auth/i3gfPctK1c2x.aspx
```

This web shell provided durable, authenticated remote code execution on the Exchange server, surviving reboots and remaining accessible via HTTP POST requests.

---

## Phase 2 — Persistence

> **MITRE Tactics:** Persistence · Defense Evasion

With the web shell established, the attacker:

1. Used `attrib.exe` with the `-r` flag to remove the read-only attribute from the web shell file, allowing future modification.
2. Created a backdoor local account `securityninja` with password `hardToHack123$`.
3. Added `securityninja` to the `Administrators` local group.
4. Added `securityninja` to the `Remote Desktop Users` local group.

This established two independent persistence mechanisms — the web shell (service-side) and the backdoor account (identity-side).

---

## Phase 3 — Execution & Lateral Movement

> **MITRE Tactics:** Execution · Defense Evasion

PowerShell was used as the primary execution engine. The attacker leveraged PowerShell to:
- Execute post-exploitation commands
- Inject code into `unsecapp.exe` (a legitimate WMI-related system process) via `CreateRemoteThread`

Process injection into `unsecapp.exe` served as a defense evasion mechanism — hiding malicious activity under the guise of a trusted Windows process.

**Sysmon Evidence:**
- `SourceImage`: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- `TargetImage`: `C:\Windows\System32\wbem\unsecapp.exe`
- Event: `CreateRemoteThread` (Sysmon EID 8)

---

## Phase 4 — Privilege Escalation & Credential Access

> **MITRE Tactics:** Credential Access · Privilege Escalation

The attacker targeted `lsass.exe` (Local Security Authority Subsystem Service) for credential dumping. Using `CreateRemoteThread` injection into the LSASS process, the attacker could extract:
- Cached credentials
- NTLM hashes
- Kerberos tickets

These credentials would enable lateral movement across the `bellybear.local` domain, authentication to other systems, and potential pass-the-hash or pass-the-ticket attacks.

**Sysmon Evidence:**
- `TargetImage`: `C:\Windows\System32\lsass.exe`
- Event: `CreateRemoteThread` (Sysmon EID 8)

---

## Phase 5 — Impact

> **MITRE Tactics:** Impact

The ransomware binary — `C:\Users\Administrator\Documents\cmd.exe` — was executed and began creating ransom notes (`readme.txt`) across multiple directories on the system.

**Key indicators:**
- MD5: `290c7dfb01e50cea9e19da81a781af2c`
- Ransom notes found in multiple locations (Sysmon EID 11 — TargetFilename pattern)
- File name deliberately chosen to mimic the legitimate Windows command interpreter

---

## Full Timeline Table

| Seq | Phase | Activity | Evidence Source | Key Artifact | MITRE Technique |
|-----|-------|----------|----------------|-------------|----------------|
| 1 | **Initial Access** | Exploit internet-facing Exchange Server using CVE-2018-13379 / CVE-2018-13374 | Threat Intelligence | CVE-2018-13379, CVE-2018-13374 | T1190 |
| 2 | **Initial Access** | Deploy ASPX web shell to Exchange OWA auth path | IIS Logs (POST *.aspx) | `/owa/auth/i3gfPctK1c2x.aspx` | T1505.003 |
| 3 | **Persistence** | Remove read-only attribute from web shell using `attrib.exe -r` | Process CommandLine logs | `attrib.exe -r \\win-aoqkg2as2q7.bellybear.local\C$\...i3gfPctK1c2x.aspx` | T1505.003 |
| 4 | **Persistence** | Create backdoor account `securityninja` | Windows Security EID 4720 | `net user /add securityninja hardToHack123$` | T1136.001 |
| 5 | **Privilege Escalation** | Add `securityninja` to Administrators group | Process CommandLine logs | `net localgroup administrators securityninja /add` | T1098 |
| 6 | **Persistence** | Add `securityninja` to Remote Desktop Users group | Process CommandLine logs | `net localgroup "Remote Desktop Users" securityninja /add` | T1098 |
| 7 | **Execution** | PowerShell used as execution engine | Sysmon EID 8 | `powershell.exe` as SourceImage | T1059.001 |
| 8 | **Defense Evasion** | Inject into `unsecapp.exe` via CreateRemoteThread | Sysmon EID 8 | SourceImage: `powershell.exe` → TargetImage: `unsecapp.exe` | T1055 |
| 9 | **Credential Access** | Target `lsass.exe` for credential dumping via CreateRemoteThread | Sysmon EID 8 | TargetImage: `C:\Windows\System32\lsass.exe` | T1003.001 |
| 10 | **Impact** | Execute ransomware — `cmd.exe` from Documents folder | Sysmon EID 11 | `C:\Users\Administrator\Documents\cmd.exe` | — |
| 11 | **Impact** | Drop `readme.txt` ransom notes across multiple directories | Sysmon EID 11 | TargetFilename: `*readme.txt*` across multiple paths | — |

---

## Timeline Visualization

```
ATTACKER TIMELINE ─────────────────────────────────────────────────────────────────────────

[Phase 1] INITIAL ACCESS
    │
    ├─ CVE Exploitation → Exchange Server compromise
    └─ Web shell deployed: /owa/auth/i3gfPctK1c2x.aspx
                                │
[Phase 2] PERSISTENCE           │
    │                           │
    ├─ attrib.exe -r → web shell unlocked
    ├─ net user /add securityninja hardToHack123$
    ├─ net localgroup administrators securityninja /add
    └─ net localgroup "Remote Desktop Users" securityninja /add
                                │
[Phase 3] EXECUTION             │
    │                           │
    ├─ powershell.exe → primary execution engine
    └─ CreateRemoteThread → powershell.exe → unsecapp.exe (injection)
                                │
[Phase 4] CREDENTIAL ACCESS     │
    │                           │
    └─ CreateRemoteThread → lsass.exe (credential dump)
                                │
[Phase 5] IMPACT                │
    │                           │
    ├─ cmd.exe (ransomware) executed from Documents/
    └─ readme.txt ransom notes dropped across filesystem

────────────────────────────────────────────────────────────────────────────── END TIMELINE
```

---

*[← Back to README](README.md) | [View IOCs →](IOC.md) | [View MITRE Mapping →](MITRE-ATTACK.md)*
