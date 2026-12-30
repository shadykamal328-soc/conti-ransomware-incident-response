# Detection ideas

[Overview](README.md)

> Based on a TryHackMe training lab. These are starting points and have not been tuned on production data.

Listed roughly in the order of the attack, earliest first.

## 1. New web page file in an Exchange folder

```spl
index=* EventCode=11 TargetFilename="*\\owa\\auth\\*.aspx"
| table _time, host, Image, TargetFilename
```

**ATT&CK:** T1505.003 · **False positives:** Exchange updates.

## 2. Web server starting a command-line tool

```spl
index=* EventCode=1 CurrentDirectory="*\\inetsrv\\*"
    (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\attrib.exe")
| table _time, host, User, Image, CommandLine, ParentImage
```

**ATT&CK:** T1505.003 · **False positives:** some admin scripts and web applications.

## 3. PowerShell starting a thread in another process

```spl
index=* EventCode=8 SourceImage="*\\powershell.exe"
| table _time, host, SourceImage, TargetImage, StartModule
```

**ATT&CK:** T1055, T1059.001 · **False positives:** some security and monitoring tools.

## 4. Unusual process touching LSASS

```spl
index=* (EventCode=8 OR EventCode=10) TargetImage="*\\lsass.exe"
| stats count by host, EventCode, SourceImage
| sort count
```

**ATT&CK:** T1003.001 · **False positives:** antivirus, EDR and some system processes. Build a list of known sources first.

## 5. New account quickly added to a group

```spl
index=* (EventCode=4720 OR EventCode=4732)
| bin _time span=10m
| stats dc(EventCode) as steps, values(EventCode) as events by _time, host
| where steps = 2
```

**ATT&CK:** T1136.001, T1098 · **False positives:** normal IT account setup. Check change tickets.

## 6. Program running from a Documents folder

```spl
index=* EventCode=1 Image="C:\\Users\\*\\Documents\\*.exe"
| table _time, host, User, Image, CommandLine, ParentImage
```

**ATT&CK:** T1036.005 · **False positives:** portable tools, mostly on workstations.

## 7. Same file name written to many folders

```spl
index=* EventCode=11
| rex field=TargetFilename "^(?<folder>.*)\\\\(?<file>[^\\\\]+)$"
| bin _time span=5m
| stats dc(folder) as folders by _time, host, Image, file
| where folders > 10
```

**ATT&CK:** T1486 · **False positives:** installers and updates. This one fires after encryption has started.
