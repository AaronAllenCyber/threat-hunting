# Threat Hunt Scenario 04 — Zero-Day Ransomware Outbreak (PwnCrypt)

**Platform:** Microsoft Defender for Endpoint (MDE) / Microsoft Sentinel  
**Difficulty:** Intermediate  
**MITRE ATT&CK Techniques:** T1486 (Data Encrypted for Impact), T1059.001 (PowerShell), T1204.002 (Malicious File Execution), T1105 (Ingress Tool Transfer)

---

## Scenario Overview

A new ransomware strain named **PwnCrypt** has been reported in the news. It uses a PowerShell-based payload to encrypt files via AES-256, targeting directories such as `C:\Users\Public\Desktop`. Encrypted files are renamed with a `.pwncrypt` extension prepended to the original extension (e.g., `hello.txt` → `hello.pwncrypt.txt`).

The CISO has directed the security team to investigate whether PwnCrypt has reached the corporate network. The organization's security posture is still maturing — no user awareness training is in place — making successful delivery a plausible risk.

---

## Hypothesis

> "PwnCrypt ransomware may have been executed on one or more corporate endpoints. The known IOC — files with `.pwncrypt` in the name — can be used as the initial hunt pivot. The PowerShell delivery mechanism should be traceable via process events."

---

## Data Sources

| Table | Purpose |
|---|---|
| `DeviceFileEvents` | Detect presence of `.pwncrypt` encrypted files |
| `DeviceProcessEvents` | Trace the PowerShell process that delivered/executed the payload |

---

## Hunt Steps

### 1. Preparation

The known IOC is the `.pwncrypt` file extension pattern. This is a high-confidence indicator — begin the hunt there, then pivot to process activity to establish the full attack chain from initial access through encryption.

### 2. Data Collection

Confirm `DeviceFileEvents` and `DeviceProcessEvents` contain recent logs for all in-scope devices. Focus initial queries on the `windows-target-` VM where the payload was simulated.

### 3. Data Analysis

Search for the `.pwncrypt` file IOC first, then use the timestamp to pivot into process events.

**Query — Search for PwnCrypt file IOC:**

```kql
let VMName = "windows-target-";
DeviceFileEvents
| where DeviceName == VMName
| where FileName contains ".pwncrypt"
| order by Timestamp desc
```

**Query — Process activity around the time of file encryption:**

```kql
let VMName = "windows-target-";
let specificTime = datetime(YYYY-MM-DDTHH:MM:SSZ); // Replace with first .pwncrypt file timestamp
DeviceProcessEvents
| where DeviceName == VMName
| where Timestamp between ((specificTime - 3m) .. (specificTime + 3m))
| order by Timestamp desc
```

### 4. Investigation

- Identify the parent process that launched the ransomware payload.
- Trace how the PowerShell script was delivered to the device (download cradle, email attachment, etc.).
- Determine the full scope: how many files were encrypted, which directories were targeted, and whether the ransomware reached any other devices.
- Map to MITRE ATT&CK:
  - **T1486** — Data Encrypted for Impact
  - **T1059.001** — Command and Scripting Interpreter: PowerShell
  - **T1105** — Ingress Tool Transfer (if script was downloaded via `Invoke-WebRequest`)
  - **T1204.002** — User Execution: Malicious File

### 5. Response

- Isolate the affected device immediately to prevent lateral spread.
- Do **not** pay any ransom — assess whether clean backups are available for recovery.
- Identify and quarantine the PowerShell payload file.
- Scan other network-connected devices for the `.pwncrypt` IOC.
- Recover encrypted files from backup; if no backup exists, document what was lost.

### 6. Documentation

Document: first observed `.pwncrypt` file timestamp, total files encrypted, targeted directories, PowerShell process chain (parent → child), script delivery method, lateral spread scope (if any), and recovery actions taken.

### 7. Lessons Learned / Improvements

- Implement PowerShell constrained language mode and script block logging to detect and deter malicious scripts.
- Enforce application allowlisting to prevent unauthorized script execution.
- Deploy and enforce a backup policy with offline/immutable copies — ransomware recovery depends on it.
- Conduct user security awareness training focused on phishing and malicious file execution.
- Create automated detection rules for mass file rename events (`.pwncrypt` pattern) to enable real-time alerting rather than reactive hunting.

---

## Timeline Summary

*Document your findings here during the hunt.*

| Timestamp | Event | File / Process | Notes |
|---|---|---|---|
| | First `.pwncrypt` file created | | |
| | PowerShell payload executed | | |
| | | | |

---

*Part of a four-scenario threat hunting lab series built on Microsoft Defender for Endpoint.*
