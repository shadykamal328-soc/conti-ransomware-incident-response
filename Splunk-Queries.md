# Splunk queries

[Overview](README.md)

> TryHackMe training lab. Values in `<angle brackets>` replace the room's answers. `index=*` is fine in a small lab. In production, name the index and limit the time range.

**Which program wrote the text files?**

```spl
index=* EventCode=11 TargetFilename="*.txt"
| stats count by Image
```

**What is its hash?**

```spl
index=* Image="<ransomware-path>"
| rex field=_raw "SHA256=(?<sha256>[A-Fa-f0-9]{64})"
| where isnotnull(sha256)
| table _time, Image, sha256
```

**Which file name was dropped in the most folders?**

```spl
index=* EventCode=11
| rex field=TargetFilename "^(?<folder>.*)\\\\(?<file>[^\\\\]+)$"
| stats dc(folder) as folders, values(Image) as writer by file
| sort - folders
```

**Which accounts were created?**

```spl
index=* EventCode=4720 host="WIN-AOQKG2AS2Q7"
```

**Which commands created them?**

```spl
index=* host="WIN-AOQKG2AS2Q7" CommandLine="*net*"
| table _time, User, CommandLine, ParentImage
```

**Did any process start a thread in another one?**

```spl
index=* EventCode=8 host="WIN-AOQKG2AS2Q7"
| sort _time
| table _time, SourceImage, TargetImage
```

**Which pages rarely receive POST requests?**

```spl
index=* sourcetype=iis cs_method=POST "*.aspx"
| stats count by cs_uri_stem
| sort count
```

**What was done to the web shell?**

```spl
index=* CommandLine="*<web-shell>.aspx*"
| table _time, User, CommandLine, CurrentDirectory, ParentCommandLine
```

Detection searches are in [Detection-Opportunities.md](Detection-Opportunities.md).
