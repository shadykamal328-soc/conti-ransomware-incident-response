# Conti Ransomware Investigation (TryHackMe lab)

A Splunk investigation of a ransomware attack on a Microsoft Exchange server, using Sysmon, Windows Security and IIS logs.

> **This is a training lab, not a real incident.** The data comes from the TryHackMe room [Conti](https://tryhackme.com/room/contiransomwarehgh) (medium). The pages in [`Questions/`](Questions/) explain how I worked each step and leave out the room's answers: lab values appear as placeholders such as `<web-shell>.aspx`.

| | |
|---|---|
| **Role** | SOC analyst, working alone |
| **SIEM** | Splunk |
| **Log sources** | Sysmon, Windows Security, IIS |
| **Affected host** | `WIN-AOQKG2AS2Q7` (Exchange server, domain `bellybear.local`) |
| **Starting point** | Staff cannot log in to Outlook, and strange text files appear on the server |
| **Outcome** | Attack traced from a web shell to the ransom notes |

## What happened

The attacker had a web shell in the Exchange login folder. From there they ran commands as SYSTEM, injected code into a trusted Windows process, reached LSASS, created an administrator account with remote desktop access, and ran ransomware disguised as a Windows program.

All of the steps below took place in about 17 minutes on 8 September 2021.

| Time (UTC) | Event | Log source | ATT&CK | Page |
|---|---|---|---|---|
| 19:52:09 | `attrib.exe` clears the read-only flag on the web shell | Sysmon | T1505.003, T1222.001 | [Q08](Questions/Q08.md), [Q09](Questions/Q09.md) |
| 19:54:12 | PowerShell starts a thread inside a trusted WMI process | Sysmon 8 | T1059.001, T1055 | [Q06](Questions/Q06.md) |
| 19:55:30 | The injected process starts a thread inside LSASS | Sysmon 8 | T1003.001 | [Q07](Questions/Q07.md) |
| 20:04:10 | New local account, then added to Administrators and Remote Desktop Users | Security 4720, Sysmon | T1136.001, T1098 | [Q05](Questions/Q05.md) |
| 20:08:34 | Latest of 18 text files written by the ransomware | Sysmon 11 | T1036.005, T1486 | [Q01](Questions/Q01.md), [Q04](Questions/Q04.md) |

Times are converted to UTC to match the IIS logs.

## How I worked it

1. Started from the visible damage, the ransom notes, and found the process that wrote them.
2. Took that program's hash for a threat intelligence lookup.
3. Checked for new accounts and the commands that created them.
4. Looked for one process starting threads inside another, which exposed the injection and the LSASS access.
5. Searched the IIS logs for POST requests to unfamiliar `.aspx` pages and found the web shell.
6. Searched command lines for the web shell's name to see what was done to it.

## Investigation pages

| Page | Topic |
|---|---|
| [Q01](Questions/Q01.md) | Finding the ransomware on disk |
| [Q02](Questions/Q02.md) | Choosing the right Sysmon event |
| [Q03](Questions/Q03.md) | Extracting the file hash |
| [Q04](Questions/Q04.md) | Finding the ransom note |
| [Q05](Questions/Q05.md) | The backdoor account |
| [Q06](Questions/Q06.md) | Process injection |
| [Q07](Questions/Q07.md) | Credential access through LSASS |
| [Q08](Questions/Q08.md) | Finding the web shell |
| [Q09](Questions/Q09.md) | The command run against the web shell |
| [Q10](Questions/Q10.md) | Researching Conti's known CVEs |

## Detection ideas

| Behaviour | Where to look |
|---|---|
| A Windows program name running from a user's folder | Sysmon 1 |
| The same new file name appearing in many folders | Sysmon 11 |
| PowerShell starting a thread in another process | Sysmon 8 |
| An unexpected process touching LSASS | Sysmon 8 and 10 |
| New local account added to Administrators within minutes | Security 4720 and 4732 |
| POST requests to an unknown `.aspx` file under `/owa/auth/` | IIS |

More in [Detection-Opportunities.md](Detection-Opportunities.md).

## Limits of the evidence

- **Initial access is not proven.** The logs show the web shell in use, not the exploit that put it there. The CVEs in Q10 come from public reporting on Conti, not from this host.
- **Credential theft is likely, not confirmed.** The logs show a thread started in LSASS, not what was read.
- **Lateral movement was not investigated.** The data covers one host.

## Lessons learned

- Start from the damage and work backwards. Each finding gave the next search term.
- Check the path, not only the name. The ransomware used the name of a real Windows program.
- One log source is not enough. Sysmon showed the processes, but the web shell only stood out in the IIS logs.
- Separate what the logs prove from what threat intelligence suggests.

## Other files

[Incident report](Conti_Ransomware_Incident_Report.md) · [Timeline](Timeline.md) · [Attack chain](Attack-Chain.md) · [ATT&CK mapping](MITRE-ATTACK.md) · [IOCs](IOC.md) · [Splunk queries](Splunk-Queries.md) · [Lessons learned](Lessons-Learned.md)

## References

- [TryHackMe: Conti](https://tryhackme.com/room/contiransomwarehgh)
- [CISA advisory AA21-265A: Conti Ransomware](https://www.cisa.gov/news-events/alerts/2021/09/22/conti-ransomware)
- [MITRE ATT&CK: Conti](https://attack.mitre.org/software/S0575/)
- [Sysmon documentation](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

---

Shady Kamal, SOC Analyst (Tier 1), Cairo · [Portfolio](https://shadykamal328-soc.github.io/) · [LinkedIn](https://www.linkedin.com/in/shady-kamal-19682a25b)
