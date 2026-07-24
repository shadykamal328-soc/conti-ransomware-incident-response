# Conti Ransomware Investigation – Incident Response Case Study

> Portfolio project based on a lab environment. This report documents the investigation methodology, Splunk queries, findings, evidence placeholders, MITRE ATT&CK mappings, and conclusions. Replace each **Figure** placeholder with the corresponding screenshots.

# Table of Contents

1. Introduction
2. Investigation Workflow
3. Question 1 – Identify Ransomware Location
4. Question 2 – Identify Sysmon Event ID
5. Question 3 – Extract Malware MD5
6. Question 4 – Identify File Created in Multiple Locations
7. Question 5 – Identify User Creation Command
8. Question 6 – Investigate Process Migration
9. Question 7 – Identify Credential Access Target
10. Question 8 – Identify Web Shell
11. Question 9 – Identify Web Shell Execution Command
12. Question 10 – Threat Intelligence (CVEs)
13. IOC Summary
14. MITRE ATT&CK Mapping
15. Lessons Learned
16. Conclusion

---

# Investigation Workflow

- Analyze Sysmon events.
- Correlate with Windows Security logs.
- Pivot into IIS logs.
- Extract Indicators of Compromise (IOCs).
- Map attacker behavior to MITRE ATT&CK.

---

# Question 1 – Identify the Location of the Ransomware

## Objective
Identify the executable responsible for creating the ransom notes.

## Splunk Query
```spl
index=* EventCode=11 TargetFilename="*.txt"
```

## Investigation
Review Sysmon Event ID 11 file creation events and inspect the Image field.

## Evidence
Figure 1 – Initial Incident
Figure 2 – Splunk Search
Figure 3 – Suspicious Process

## Answer
`C:\Users\Administrator\Documents\cmd.exe`

## Why?
Executable created multiple ransom notes from an abnormal user directory.

---

# Question 2 – Sysmon Event ID

## Answer
`11`

## Why?
Sysmon Event ID 11 records file creation events.

---

# Question 3 – Malware MD5

## Splunk Query
```spl
index=* Image="C:\Users\Administrator\Documents\cmd.exe" MD5
```

## Investigation
Pivot from the ransomware binary and inspect the Hashes field.

## Evidence
Figure – Hash field

## Answer
`290c7dfb01e50cea9e19da81a781af2c`

## Analyst Note
The sample can be validated in VirusTotal.

---

# Question 4 – File Saved to Multiple Locations

## Splunk Query
```spl
index=* EventCode=11
| stats count by TargetFilename
| sort -count
```

## Answer
`readme.txt`

## Why?
The ransom note appeared in multiple folders.

---

# Question 5 – Command Used to Create a User

## Step 1
```spl
index=* EventCode=4720 host="WIN-AOQKG2AS2Q7"
```

## Step 2
```spl
index=* host="WIN-AOQKG2AS2Q7" CommandLine="*net*"
```

## Answer
```cmd
net user /add securityninja hardToHack123$
```

Additional attacker activity:
```cmd
net localgroup administrators securityninja /add
net localgroup "Remote Desktop Users" securityninja /add
```

MITRE:
- T1136.001
- T1098

---

# Question 6 – Process Migration

## Splunk Query
```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
```

## Findings

SourceImage

`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`

TargetImage

`C:\Windows\System32\wbem\unsecapp.exe`

MITRE:
- T1055
- T1059.001

---

# Question 7 – Credential Access

## Splunk Query
```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
```

## Answer

`C:\Windows\System32\lsass.exe`

MITRE:
- T1003.001

---

# Question 8 – Web Shell

## Splunk Query
```spl
index=* POST "*.aspx"
```

## Findings

Suspicious URI:

`/owa/auth/i3gfPctK1c2x.aspx`

## Answer

`i3gfPctK1c2x.aspx`

MITRE:
- T1505.003
- T1190

---

# Question 9 – Web Shell Execution

## Splunk Query
```spl
index=* CommandLine="*i3gfPctK1c2x.aspx*"
```

## Answer

```cmd
attrib.exe -r \\win-aoqkg2as2q7.bellybear.local\C$\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\i3gfPctK1c2x.aspx
```

---

# Question 10 – Threat Intelligence

## CVEs

- CVE-2020-0796
- CVE-2018-13374
- CVE-2018-13379

## Note
These CVEs were identified using external threat intelligence rather than local logs.

---

# IOC Summary

| Type | Value |
|------|-------|
| Malware | C:\Users\Administrator\Documents\cmd.exe |
| MD5 | 290c7dfb01e50cea9e19da81a781af2c |
| Web Shell | i3gfPctK1c2x.aspx |
| Ransom Note | readme.txt |
| User | securityninja |
| Target Process | lsass.exe |
| Injected Process | unsecapp.exe |

# MITRE ATT&CK

- T1190
- T1505.003
- T1055
- T1059.001
- T1003.001
- T1136.001
- T1098

# Lessons Learned

- Correlate multiple log sources.
- Validate indicators before concluding.
- Pivot between Sysmon, Security, and IIS logs.
- Document evidence for every finding.

# Conclusion

This repository demonstrates an end-to-end investigation of a simulated Conti ransomware intrusion using Splunk, Sysmon, Windows Security logs, IIS logs, and threat intelligence. The focus is on investigation methodology rather than simply presenting challenge answers.
