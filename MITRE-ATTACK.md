# ATT&CK mapping

[Overview](README.md)

> TryHackMe training lab.

| Tactic | Technique | Evidence | Confidence |
|---|---|---|---|
| Initial Access | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | None in the logs. Suggested by a web shell on an Exchange server. | Suspected |
| Execution | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell | Source of the first Sysmon 8 event | Confirmed |
| Persistence | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) Web Shell | POST requests to an unknown `.aspx` file | Confirmed |
| Persistence | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) Local Account | Security 4720 and `net user` | Confirmed |
| Persistence, Privilege Escalation | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation | `net localgroup` for two groups | Confirmed |
| Defense Evasion | [T1222.001](https://attack.mitre.org/techniques/T1222/001/) Windows File and Directory Permissions Modification | `attrib.exe -r` on the web shell | Confirmed |
| Defense Evasion | [T1055](https://attack.mitre.org/techniques/T1055/) Process Injection | Sysmon 8, PowerShell into a WMI process | Confirmed |
| Defense Evasion | [T1036.005](https://attack.mitre.org/techniques/T1036/005/) Match Legitimate Resource Name or Location | Windows program name in a user's folder | Confirmed |
| Credential Access | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) LSASS Memory | Sysmon 8 into LSASS | Likely. Access is shown, theft is not. |
| Impact | [T1486](https://attack.mitre.org/techniques/T1486/) Data Encrypted for Impact | Ransom notes and the reported outage | Likely. Encryption itself is not logged. |

Tactic names can differ slightly between ATT&CK versions. The technique IDs are the reference.
