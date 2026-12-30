# Indicators

[Overview](README.md)

> TryHackMe training lab. Exact values are left out because they are answers in the room. The table shows what I collected and how each item would be used.

| Type | What was collected | Use | Page |
|---|---|---|---|
| File path | Ransomware in a user's folder, named like a Windows program | Search other hosts for the same path | [Q01](Questions/Q01.md) |
| File hash | Hashes of the ransomware | Look up in threat intelligence, block by SHA256 | [Q03](Questions/Q03.md) |
| File name | Ransom note | Measure how many folders and hosts are affected | [Q04](Questions/Q04.md) |
| Account | Local administrator created by the attacker | Disable it and search for its logins | [Q05](Questions/Q05.md) |
| URL path | Web shell under `/owa/auth/` | Search web logs, collect client IPs | [Q08](Questions/Q08.md) |
| Command line | `attrib.exe -r` on the web shell | Search for the same action on other web servers | [Q09](Questions/Q09.md) |

## Which ones last

Hashes, file names and account names are easy for an attacker to change. The behaviour behind them is harder to change, so the [detection ideas](Detection-Opportunities.md) focus on that.
