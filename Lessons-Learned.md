# Lessons learned

[Overview](README.md)

> TryHackMe training lab.

## About the attack

| Lesson | What it means for defenders |
|---|---|
| The web shell came before everything else | Watch for new `.aspx` files in Exchange web folders |
| The attacker had SYSTEM rights before touching LSASS | Turn on LSA protection and Credential Guard early |
| The new account was a second way back in | Removing the web shell alone would not have ended the incident |
| The ransom notes came last | Alerts on the earlier steps are the ones that prevent damage |

## About my own work

- **Counting full paths misled me.** Each ransom note has a different path, so each one counts once. Counting folders per file name gives the right picture.
- **A network path is not proof of remote access.** The `attrib` command used `\\server\C$`, but its working directory pointed to the web server on the same host.
- **Read every result.** The search for injection returned two events. The second one was the LSASS access.
- **Threat intelligence is not evidence.** CVEs linked to a group do not show how this server was breached.

## What I would do first in a real case

1. Isolate the server without switching it off, so memory can be collected.
2. Keep copies of the ransomware, the web shell and the logs.
3. Disable the new account and block the client IPs seen on the web shell.
4. Reset credentials used on the server, starting with administrators.
5. Search other servers for the same web shell, account and behaviour.
6. Escalate with the timeline and a clear note on what is still unknown.
