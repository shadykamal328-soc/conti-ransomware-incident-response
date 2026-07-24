# 🚨 Indicators of Compromise (IOC) Report

**Incident:** Conti Ransomware Intrusion  
**Affected Host:** `WIN-AOQKG2AS2Q7`  
**Domain:** `bellybear.local`  
**Report Type:** IOC Master Reference

---

> [!CAUTION]
> All indicators below are extracted directly from forensic evidence. Block, quarantine, or hunt for each IOC across your enterprise environment immediately.

---

## 📋 Table of Contents

- [File IOCs](#-file-iocs)
- [Hash IOCs](#-hash-iocs)
- [Process IOCs](#-process-iocs)
- [User Account IOCs](#-user-account-iocs)
- [Command IOCs](#-command-iocs)
- [Web Shell IOCs](#-web-shell-iocs)
- [Directory IOCs](#-directory-iocs)
- [Network / URI IOCs](#-network--uri-iocs)
- [CVE / Vulnerability IOCs](#-cve--vulnerability-iocs)

---

## 📄 File IOCs

| # | Filename | Full Path | Description | Severity |
|---|----------|-----------|-------------|----------|
| 1 | `cmd.exe` | `C:\Users\Administrator\Documents\cmd.exe` | Ransomware binary masquerading as Windows command interpreter | 🔴 Critical |
| 2 | `readme.txt` | Multiple directories (see Directory IOCs) | Conti ransom note dropped across the filesystem | 🔴 Critical |
| 3 | `i3gfPctK1c2x.aspx` | `C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx` | ASPX web shell providing persistent remote access to Exchange server | 🔴 Critical |

> [!WARNING]
> The ransomware binary deliberately uses the name `cmd.exe` to evade casual inspection. The key anomaly is its **path** — legitimate `cmd.exe` resides in `C:\Windows\System32\`, never in a user's Documents folder.

---

## #️⃣ Hash IOCs

| # | Algorithm | Hash Value | File | Source |
|---|-----------|-----------|------|--------|
| 1 | **MD5** | `290c7dfb01e50cea9e19da81a781af2c` | `cmd.exe` (ransomware) | Sysmon Hashes field — extracted via Splunk |

<details>
<summary><strong>VirusTotal Correlation</strong></summary>

The MD5 hash `290c7dfb01e50cea9e19da81a781af2c` can be submitted to VirusTotal for:
- Malware family confirmation (Conti / Ryuk lineage)
- Detection ratio across AV engines
- Related samples and campaign attribution
- Behavioral sandbox report

**Query VirusTotal:** `https://www.virustotal.com/gui/file/290c7dfb01e50cea9e19da81a781af2c`

</details>

---

## ⚙️ Process IOCs

| # | Process Name | Full Path | Role in Attack | Sysmon Event |
|---|-------------|-----------|---------------|--------------|
| 1 | `cmd.exe` (ransomware) | `C:\Users\Administrator\Documents\cmd.exe` | Ransomware payload — creates ransom notes | EID 11 (File Create) |
| 2 | `powershell.exe` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | Primary attacker execution engine; process injection source | EID 8 (CreateRemoteThread) |
| 3 | `unsecapp.exe` | `C:\Windows\System32\wbem\unsecapp.exe` | Process injection target — used for defense evasion | EID 8 (CreateRemoteThread) |
| 4 | `lsass.exe` | `C:\Windows\System32\lsass.exe` | Credential dumping target — LSASS memory access | EID 8 (CreateRemoteThread) |
| 5 | `attrib.exe` | `C:\Windows\System32\attrib.exe` | Used to remove read-only attribute from web shell | Process CommandLine |

---

## 👤 User Account IOCs

| # | Username | Account Type | Created By | Groups Added | Purpose |
|---|---------|-------------|-----------|-------------|---------|
| 1 | `securityninja` | Local Account | Attacker (via `net user`) | `Administrators`, `Remote Desktop Users` | Backdoor persistent access account |

<details>
<summary><strong>Account Creation Details</strong></summary>

**Windows Security Event ID 4720** — New user account created on `WIN-AOQKG2AS2Q7`.

Commands executed by the attacker:
```cmd
net user /add securityninja hardToHack123$
net localgroup administrators securityninja /add
net localgroup "Remote Desktop Users" securityninja /add
```

This account was created to provide:
- **Persistent local access** even if the web shell was removed
- **Administrator privileges** for full system control
- **RDP access** for interactive remote sessions

</details>

---

## 💻 Command IOCs

| # | Command | Purpose | MITRE Technique |
|---|---------|---------|----------------|
| 1 | `net user /add securityninja hardToHack123$` | Create backdoor local account | T1136.001 |
| 2 | `net localgroup administrators securityninja /add` | Elevate account to Administrator | T1098 |
| 3 | `net localgroup "Remote Desktop Users" securityninja /add` | Enable RDP access for backdoor account | T1098 |
| 4 | `attrib.exe -r \\win-aoqkg2as2q7.bellybear.local\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx` | Remove read-only attribute from web shell file | T1505.003 |

---

## 🌐 Web Shell IOCs

| # | Filename | URI Path | File Type | Location |
|---|---------|---------|-----------|---------|
| 1 | `i3gfPctK1c2x.aspx` | `/owa/auth/i3gfPctK1c2x.aspx` | ASP.NET Web Shell | `C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\` |

<details>
<summary><strong>Web Shell Analysis</strong></summary>

**Detection Method:** IIS log analysis — HTTP POST requests to `*.aspx` files within Exchange OWA directories.

**Indicators:**
- Filename uses random-looking alphanumeric string (`i3gfPctK1c2x`) — typical of dynamically generated web shell names
- Located in the Exchange OWA **auth** path — legitimate ASPX files in this path are well-known; any additions are suspicious
- Accessed via HTTP POST requests indicating command submission
- UNC path manipulation via `attrib.exe` suggests it was initially read-only

**Hunt Query:**
```spl
index=* POST "*.aspx" uri_path="/owa/auth/*"
```

</details>

---

## 📂 Directory IOCs

| # | Directory / Path | Significance |
|---|-----------------|-------------|
| 1 | `C:\Users\Administrator\Documents\` | Location of ransomware binary `cmd.exe` |
| 2 | `C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\` | Web shell deployment directory |
| 3 | Multiple filesystem directories | `readme.txt` ransom note dropped across filesystem (see Q04) |

---

## 🔗 Network / URI IOCs

| # | Type | Value | Description |
|---|------|-------|-------------|
| 1 | URI Path | `/owa/auth/i3gfPctK1c2x.aspx` | Web shell access URI on Exchange OWA |
| 2 | UNC Path | `\\win-aoqkg2as2q7.bellybear.local\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx` | Full UNC path referenced in attrib.exe command |
| 3 | Hostname | `WIN-AOQKG2AS2Q7` | Compromised Exchange server hostname |
| 4 | Domain | `bellybear.local` | Active Directory domain of compromised host |

---

## 🔓 CVE / Vulnerability IOCs

| # | CVE | Affected Product | CVSS | Description |
|---|-----|-----------------|------|-------------|
| 1 | **CVE-2020-0796** | Microsoft SMBv3 | 10.0 (Critical) | SMBGhost — Remote code execution via SMBv3 compression |
| 2 | **CVE-2018-13374** | Fortinet FortiOS / FortiAP | 6.5 (Medium) | Improper access control — default credential exposure |
| 3 | **CVE-2018-13379** | Fortinet FortiOS SSL VPN | 9.8 (Critical) | Path traversal in SSL VPN web portal — credential file exposure |

> [!NOTE]
> CVE-2018-13379 is a widely-abused Fortinet VPN vulnerability used by multiple ransomware groups including Conti for initial network access. Leaked credentials from this vulnerability are often sold on darknet forums and used in subsequent intrusions.

---

## 🔍 Splunk Hunt Queries for IOC Validation

```spl
| Comment "Hunt for ransomware binary by path"
index=* Image="C:\Users\Administrator\Documents\cmd.exe"

| Comment "Hunt for ransom note creation"
index=* EventCode=11 TargetFilename="*readme.txt*"

| Comment "Hunt for web shell POST requests"  
index=* POST "*.aspx" uri_path="*/owa/auth/*"

| Comment "Hunt for backdoor account"
index=* EventCode=4720 TargetUserName="securityninja"

| Comment "Hunt for LSASS access"
index=* EventCode=8 TargetImage="C:\Windows\System32\lsass.exe"

| Comment "Hunt for process injection from PowerShell"
index=* EventCode=8 SourceImage="*powershell.exe*"
```

---

*[← Back to README](README.md)*
