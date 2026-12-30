# Attack chain

[Overview](README.md)

> TryHackMe training lab. Placeholders replace the room's answers.

```mermaid
flowchart TD
    A["Way in<br/>not shown in the logs"] -.-> B["Web shell<br/>in the Outlook login folder"]
    B --> C["Commands as SYSTEM<br/>attrib on the web shell"]
    C --> D["PowerShell"]
    D --> E["Injection into a<br/>trusted WMI process"]
    E --> F["LSASS access"]
    F --> G["New administrator account<br/>with remote desktop"]
    G --> H["Ransomware named like<br/>a Windows program"]
    H --> I["Ransom notes<br/>in many folders"]
```

The dotted line marks a step the logs do not prove. The arrows show the order of events, not proof that each step caused the next.

| Step | ATT&CK | Page |
|---|---|---|
| Web shell | T1505.003 | [Q08](Questions/Q08.md), [Q09](Questions/Q09.md) |
| PowerShell and injection | T1059.001, T1055 | [Q06](Questions/Q06.md) |
| LSASS access | T1003.001 | [Q07](Questions/Q07.md) |
| New administrator account | T1136.001, T1098 | [Q05](Questions/Q05.md) |
| Ransomware and notes | T1036.005, T1486 | [Q01](Questions/Q01.md), [Q04](Questions/Q04.md) |
