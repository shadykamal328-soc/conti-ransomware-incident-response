# Timeline

[Overview](README.md)

> TryHackMe training lab. Placeholders replace the room's answers.

All times are UTC, 8 September 2021, on `WIN-AOQKG2AS2Q7`. Splunk displayed the events seven hours earlier. I converted them so they line up with the IIS logs, which are written in UTC.

| Time | What happened | Evidence | Page |
|---|---|---|---|
| Before 19:52:09 | Web shell already on the server. How it got there is not shown. | IIS, Sysmon | [Q08](Questions/Q08.md) |
| 19:52:09 | `attrib.exe -r` run on the web shell as SYSTEM, from the IIS folder | Sysmon command line | [Q09](Questions/Q09.md) |
| 19:54:12 | PowerShell starts a thread in `<trusted-wmi-process>` | Sysmon 8 | [Q06](Questions/Q06.md) |
| 19:55:30 | `<trusted-wmi-process>` starts a thread in LSASS | Sysmon 8 | [Q07](Questions/Q07.md) |
| 20:04:10 | Local account created, then added to two groups | Security 4720, Sysmon command lines | [Q05](Questions/Q05.md) |
| 20:08:34 | Latest of 18 text files written by the ransomware | Sysmon 11 | [Q01](Questions/Q01.md), [Q04](Questions/Q04.md) |

## What the timing shows

- LSASS was reached about three minutes after the first command in this timeline.
- About 13 minutes passed between the LSASS access and the last ransom note. An alert on that access was a real chance to limit the damage.
