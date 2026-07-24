# ⛓ Attack Chain

**Incident:** Conti Ransomware Intrusion  
**Host:** `WIN-AOQKG2AS2Q7` | Domain: `bellybear.local`  
**Diagram Type:** Full Intrusion Lifecycle — Mermaid

---

> [!NOTE]
> This document visualizes the complete attacker kill chain from initial exploitation through ransomware deployment. Each node is grounded in forensic evidence from Sysmon, Windows Security, and IIS logs.

---

## Full Attack Chain — Mermaid Diagram

```mermaid
flowchart TD
    A["🌐 Internet\n(Attacker)"]
    B["📧 Exchange Server\nWIN-AOQKG2AS2Q7\nbellybear.local"]
    C["🐚 Web Shell\ni3gfPctK1c2x.aspx\n/owa/auth/"]
    D["💻 PowerShell\npowershell.exe\nExecution Engine"]
    E["👤 User Creation\nnet user /add securityninja\nAdministrators + RDP"]
    F["⬆️ Privilege Escalation\nnet localgroup administrators\nnet localgroup Remote Desktop Users"]
    G["💉 Process Injection\npowershell.exe → unsecapp.exe\nSysmon EID 8 — CreateRemoteThread"]
    H["🔑 Credential Access\nlsass.exe targeted\nNTLM hash & Kerberos ticket dump"]
    I["🦠 Ransomware\nC:\\Users\\Administrator\\Documents\\cmd.exe\nMD5: 290c7dfb01e50cea9e19da81a781af2c"]
    J["📄 Ransom Notes\nreadme.txt\nDropped across multiple directories"]

    A -->|"CVE-2018-13379\nCVE-2018-13374\nCVE-2020-0796"| B
    B -->|"ASPX file written\nto OWA auth path\nT1505.003"| C
    C -->|"attrib.exe -r\nWeb shell unlocked\nHTTP POST commands"| D
    D -->|"EventCode=4720\nT1136.001"| E
    E -->|"net localgroup\nT1098"| F
    F -->|"CreateRemoteThread\nSysmon EID 8\nT1055"| G
    G -->|"CreateRemoteThread\ninto lsass.exe\nT1003.001"| H
    H -->|"Credentials harvested\nRansomware deployed"| I
    I -->|"Sysmon EID 11\nTargetFilename: readme.txt"| J

    style A fill:#1a1a2e,color:#e94560,stroke:#e94560
    style B fill:#16213e,color:#0f3460,stroke:#e94560
    style C fill:#0f3460,color:#fff,stroke:#e94560
    style D fill:#533483,color:#fff,stroke:#e94560
    style E fill:#533483,color:#fff,stroke:#e94560
    style F fill:#533483,color:#fff,stroke:#e94560
    style G fill:#e94560,color:#fff,stroke:#fff
    style H fill:#e94560,color:#fff,stroke:#fff
    style I fill:#c0392b,color:#fff,stroke:#fff
    style J fill:#c0392b,color:#fff,stroke:#fff
```

---

## Attack Chain — Step-by-Step Breakdown

### Step 1 — Internet → Exchange Server

| Item | Detail |
|------|--------|
| **What** | Attacker exploits internet-facing Exchange server |
| **How** | CVE-2018-13379 (Fortinet VPN path traversal) → leaked credentials → network entry; CVE-2018-13374 / CVE-2020-0796 for RCE |
| **Evidence** | Threat intelligence — CVE correlation with Conti group TTPs |
| **MITRE** | T1190 — Exploit Public-Facing Application |

---

### Step 2 — Exchange Server → Web Shell

| Item | Detail |
|------|--------|
| **What** | ASPX web shell deployed to Exchange OWA authentication directory |
| **How** | Web shell file `i3gfPctK1c2x.aspx` written to `/owa/auth/` path |
| **Evidence** | IIS logs — POST requests to `*.aspx` |
| **MITRE** | T1505.003 — Server Software Component: Web Shell |

---

### Step 3 — Web Shell → PowerShell

| Item | Detail |
|------|--------|
| **What** | Web shell used to invoke PowerShell for post-exploitation |
| **How** | HTTP POST commands sent through `i3gfPctK1c2x.aspx` → PowerShell execution |
| **Modified** | `attrib.exe -r` used to remove read-only attribute before use |
| **Evidence** | Process CommandLine logs — `CommandLine="*i3gfPctK1c2x.aspx*"` |
| **MITRE** | T1059.001 — PowerShell |

---

### Step 4 — PowerShell → User Creation

| Item | Detail |
|------|--------|
| **What** | Backdoor local account created for persistent access |
| **Command** | `net user /add securityninja hardToHack123$` |
| **Evidence** | Windows Security Event ID 4720 on `WIN-AOQKG2AS2Q7` |
| **MITRE** | T1136.001 — Create Local Account |

---

### Step 5 — User Creation → Privilege Escalation

| Item | Detail |
|------|--------|
| **What** | Backdoor account added to privileged groups |
| **Commands** | `net localgroup administrators securityninja /add`  `net localgroup "Remote Desktop Users" securityninja /add` |
| **Evidence** | Process CommandLine logs — `CommandLine="*net*"` |
| **MITRE** | T1098 — Account Manipulation |

---

### Step 6 — PowerShell → Process Injection

| Item | Detail |
|------|--------|
| **What** | Malicious code injected into `unsecapp.exe` for defense evasion |
| **How** | PowerShell uses `CreateRemoteThread` to inject into WMI process |
| **SourceImage** | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| **TargetImage** | `C:\Windows\System32\wbem\unsecapp.exe` |
| **Evidence** | Sysmon Event ID 8 — CreateRemoteThread |
| **MITRE** | T1055 — Process Injection |

---

### Step 7 — Process Injection → Credential Access

| Item | Detail |
|------|--------|
| **What** | LSASS memory targeted for credential extraction |
| **How** | CreateRemoteThread injection into `lsass.exe` |
| **TargetImage** | `C:\Windows\System32\lsass.exe` |
| **Evidence** | Sysmon Event ID 8 — CreateRemoteThread targeting lsass.exe |
| **MITRE** | T1003.001 — LSASS Memory |

---

### Step 8 — Credential Access → Ransomware Deployment

| Item | Detail |
|------|--------|
| **What** | Ransomware binary executed after credentials harvested |
| **Binary** | `C:\Users\Administrator\Documents\cmd.exe` |
| **MD5** | `290c7dfb01e50cea9e19da81a781af2c` |
| **Evidence** | Sysmon Event ID 11 — File creation from cmd.exe in Documents/ |
| **MITRE** | T1486 — Data Encrypted for Impact (implied) |

---

### Step 9 — Ransomware → Ransom Notes

| Item | Detail |
|------|--------|
| **What** | Ransom notes (`readme.txt`) dropped across filesystem |
| **How** | Ransomware binary creates `readme.txt` in multiple directories |
| **Evidence** | Sysmon Event ID 11 — TargetFilename matching `*readme.txt*` across multiple paths |
| **MITRE** | T1486 — Data Encrypted for Impact (implied) |

---

## Simplified ASCII Kill Chain

```
┌──────────────────────────────────────────────────────────────┐
│                    CONTI ATTACK CHAIN                         │
│                                                              │
│  [Internet]                                                  │
│       │ CVE-2018-13379 / CVE-2018-13374 / CVE-2020-0796       │
│       ▼                                                      │
│  [Exchange Server: WIN-AOQKG2AS2Q7]                          │
│       │ ASPX web shell deployed                              │
│       ▼                                                      │
│  [Web Shell: i3gfPctK1c2x.aspx]                              │
│       │ HTTP POST → PowerShell execution                     │
│       ▼                                                      │
│  [PowerShell: powershell.exe]                                │
│       │                                                      │
│       ├──→ [User Creation: securityninja]                    │
│       │         └──→ [Privilege Escalation: Admins + RDP]   │
│       │                                                      │
│       ├──→ [Process Injection: unsecapp.exe]                 │
│       │                                                      │
│       └──→ [Credential Access: lsass.exe]                   │
│                   │                                          │
│                   ▼                                          │
│  [Ransomware: cmd.exe from Documents/]                       │
│       │ MD5: 290c7dfb01e50cea9e19da81a781af2c               │
│       ▼                                                      │
│  [Ransom Notes: readme.txt across filesystem]                │
└──────────────────────────────────────────────────────────────┘
```

---

*[← Back to README](README.md) | [View MITRE Mapping →](MITRE-ATTACK.md) | [View Detection Opportunities →](Detection-Opportunities.md)*
