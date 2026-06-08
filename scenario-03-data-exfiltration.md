# Threat Hunt Scenario 03 — Suspected Data Exfiltration from PIP'd Employee

**Platform:** Microsoft Defender for Endpoint (MDE) / Microsoft Sentinel  
**Difficulty:** Intermediate  
**MITRE ATT&CK Techniques:** T1560.001 (Archive via Utility), T1048 (Exfiltration Over Alternative Protocol), T1059.001 (PowerShell)

---

## Scenario Overview

An employee (referred to here as "John Doe") working in a sensitive department was recently placed on a Performance Improvement Plan (PIP). Following a confrontational reaction, management suspects John may attempt to steal proprietary data before leaving the organization. Security is tasked with monitoring his corporate device for signs of data staging and exfiltration.

John has local administrator rights on his device and faces no application restrictions, increasing the risk surface considerably.

---

## Hypothesis

> "A disgruntled employee with admin rights may be archiving sensitive files using compression tools and exfiltrating them to an external destination (e.g., personal cloud storage or a USB-equivalent endpoint)."

---

## Data Sources

| Table | Purpose |
|---|---|
| `DeviceFileEvents` | Detect file archiving/staging activity |
| `DeviceProcessEvents` | Identify compression tool execution |
| `DeviceNetworkEvents` | Detect outbound data transfers |

---

## Hunt Steps

### 1. Preparation

Focus on known archive utilities as the initial pivot. Compression is a classic staging technique before exfiltration — it reduces transfer size and obscures file contents. Watch for creation of `.zip`, `.rar`, `.7z` archives, especially in unusual locations.

### 2. Data Collection

Confirm all three tables contain recent activity for the target device (`windows-target-`). Identify the normal baseline of file and network activity to make anomalies easier to spot.

### 3. Data Analysis

Search for execution of archive utilities first, then pivot to file and network events around the same timestamp.

**Query — Detect archive utility execution:**

```kql
let archive_applications = dynamic([
    "winrar.exe", "7z.exe", "winzip32.exe", "peazip.exe",
    "Bandizip.exe", "UniExtract.exe", "POWERARC.EXE",
    "IZArc.exe", "AshampooZIP.exe", "FreeArc.exe"
]);
let VMName = "windows-target-";
DeviceProcessEvents
| where DeviceName == VMName
| where FileName has_any(archive_applications)
| order by Timestamp desc
```

**Query — File activity around the time of archive process execution:**

```kql
let specificTime = datetime(YYYY-MM-DDTHH:MM:SSZ); // Replace with timestamp from above
let VMName = "windows-target-";
DeviceFileEvents
| where Timestamp between ((specificTime - 1m) .. (specificTime + 1m))
| where DeviceName == VMName
| order by Timestamp desc
```

**Query — Network activity around the same time:**

```kql
let VMName = "windows-target-";
let specificTime = datetime(YYYY-MM-DDTHH:MM:SSZ); // Replace with timestamp from above
DeviceNetworkEvents
| where Timestamp between ((specificTime - 2m) .. (specificTime + 2m))
| where DeviceName == VMName
| order by Timestamp desc
```

### 4. Investigation

- Identify what files were archived and their source path (sensitive directories are a key indicator).
- Determine the destination of any outbound network connections made after archiving (personal cloud, external IP, etc.).
- Map to MITRE ATT&CK: T1560.001 (Archive via Utility), T1048 (Exfiltration Over Alternative Protocol), T1059.001 (PowerShell).

### 5. Response

- Isolate the device to prevent further exfiltration.
- Preserve forensic evidence (do not wipe before imaging).
- Escalate to HR and Legal given the insider threat context.
- Identify all files staged or sent externally and assess data sensitivity and breach notification obligations (e.g., PIPEDA if PII was involved).
- Revoke the employee's access credentials and remote access immediately.

### 6. Documentation

Document: process name and command line used, files archived (names, paths, sizes), archive destination path, outbound network connections (destination IPs, domains, ports), timestamps of all events, and MITRE TTPs identified.

### 7. Lessons Learned / Improvements

- Implement Data Loss Prevention (DLP) controls to flag or block bulk file compression and uploads to personal cloud services.
- Restrict local admin rights via least-privilege access controls — employees on a PIP should have elevated scrutiny applied proactively.
- Set up User and Entity Behavior Analytics (UEBA) rules to alert on anomalous file access volumes for at-risk accounts.
- Establish an insider threat monitoring program with defined triggers for enhanced monitoring (e.g., PIP status, resignation notice).

---

## Timeline Summary

*Document your findings here during the hunt.*

| Timestamp | Event | File / Process | Destination | Notes |
|---|---|---|---|---|
| | | | | |

---

*Part of a four-scenario threat hunting lab series built on Microsoft Defender for Endpoint.*
