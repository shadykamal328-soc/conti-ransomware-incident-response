# Incident report: ransomware on an Exchange server

[Overview](README.md)

> Written as practice for a TryHackMe training lab. This is not a real incident.

| | |
|---|---|
| **Severity** | Critical |
| **Verdict** | True positive |
| **Host** | `WIN-AOQKG2AS2Q7`, Exchange server, `bellybear.local` |
| **Activity window** | 8 September 2021, 19:52 to 20:08 UTC |
| **Decision** | Escalate to incident response |

## Summary

Staff could not log in to Outlook, and ransom notes were found on the Exchange server. An attacker was using a web shell and running commands as SYSTEM. They injected code into a trusted Windows process, accessed LSASS, created an administrator account with remote desktop access, and ran ransomware.

## Evidence

- **Web shell:** four POST requests to an unknown `.aspx` file under `/owa/auth/`.
- **Command from the web server:** `attrib.exe` run as SYSTEM from the IIS folder.
- **Injection:** PowerShell into a WMI process, then that process into LSASS 78 seconds later.
- **Backdoor account:** created and added to Administrators and Remote Desktop Users.
- **Ransomware:** 18 text files written by a program in a user's folder.

Exact times are in the [timeline](Timeline.md).

## Impact

- Email is unavailable.
- Files on the server are likely encrypted.
- Credentials used on the server should be treated as stolen.

## Not known

- How the attacker got in.
- Whether other hosts were reached.
- Whether data was copied out. The ransom note claims it was, but the logs I reviewed do not show it.

## Recommended actions

1. Isolate the server and keep it powered on for memory collection.
2. Disable the attacker's account and block the client IPs seen on the web shell.
3. Reset credentials, starting with administrators and service accounts.
4. Search all servers for the same indicators and behaviour.
5. Rebuild from a backup made before the web shell appeared.
