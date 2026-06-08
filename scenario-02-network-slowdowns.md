# Threat Hunt Scenario 02 — Sudden Network Slowdowns (Internal Port Scan)

**Platform:** Microsoft Defender for Endpoint (MDE) / Microsoft Sentinel  
**Difficulty:** Beginner–Intermediate  
**MITRE ATT&CK Techniques:** T1046 (Network Service Discovery), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer)

---

## Scenario Overview

The server team reports significant network performance degradation on older devices attached to the `10.0.0.0/16` network. External DDoS has been ruled out. The security team suspects an internal source is causing the degradation — either large file transfers or an internal port scan.

The environment permits unrestricted PowerShell execution and all intra-network traffic is implicitly trusted by default, creating meaningful exposure to insider threats and compromised internal hosts.

---

## Hypothesis

> "An internal host may be conducting a port scan against other devices on the 10.0.0.0/16 network. Given unrestricted PowerShell access, a script-based scanner is the most likely delivery mechanism."

---

## Data Sources

| Table | Purpose |
|---|---|
| `DeviceNetworkEvents` | Detect excessive failed/successful connection attempts |
| `DeviceFileEvents` | Identify suspicious file drops (e.g., scanner scripts) |
| `DeviceProcessEvents` | Trace the process responsible for network activity |

---

## Hunt Steps

### 1. Preparation

Focus on internal-to-internal traffic. High volumes of `ConnectionFailed` events from a single internal IP against many distinct remote IPs/ports are the primary IOC for a port scan. Large volumes of `ConnectionSuccess` events to unusual ports could indicate data exfiltration or C2.

### 2. Data Collection

Confirm all three tables contain recent logs for devices on the `10.0.0.0/16` subnet. Verify PowerShell execution logging is enabled (`DeviceProcessEvents` captures this).

### 3. Data Analysis

Identify internal IPs generating abnormally high failed connection counts, then pivot to understand what process triggered the traffic.

**Query — Count failed connections by source IP:**

```kql
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| summarize FailedConnectionAttempts = count() by DeviceName, ActionType, LocalIP, RemoteIP
| order by FailedConnectionAttempts desc
```

**Query — Scope of failed connections for a suspicious IP:**

```kql
let IPInQuestion = "10.0.0.X"; // Replace with discovered IP
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| where LocalIP == IPInQuestion
| summarize FailedConnectionAttempts = count() by DeviceName, ActionType, LocalIP
| order by FailedConnectionAttempts desc
```

**Query — Detailed failed connection log for suspicious IP:**

```kql
let IPInQuestion = "10.0.0.X";
DeviceNetworkEvents
| where ActionType == "ConnectionFailed"
| where LocalIP == IPInQuestion
| order by Timestamp desc
```

**Query — Process activity around time of suspicious network events:**

```kql
let VMName = "windows-target-";
let specificTime = datetime(YYYY-MM-DDTHH:MM:SSZ); // Replace with timestamp from above
DeviceProcessEvents
| where Timestamp between ((specificTime - 10m) .. (specificTime + 10m))
| where DeviceName == VMName
| order by Timestamp desc
| project Timestamp, FileName, InitiatingProcessCommandLine
```

### 4. Investigation

- Identify the PowerShell command or script responsible for the connection flood.
- Confirm whether the script was dropped from an external source (`DeviceFileEvents`).
- Map to MITRE ATT&CK: T1046 (Network Service Discovery / Port Scan), T1059.001 (PowerShell), T1105 (Ingress Tool Transfer).

### 5. Response

- Isolate the offending device from the network.
- Kill the malicious process and quarantine/delete the scanner script.
- Review how the script arrived on the device (phishing, web download, lateral movement).
- Consider restricting PowerShell execution via AppLocker or constrained language mode.

### 6. Documentation

Document: source device and IP, script filename and delivery method, time window of port scan activity, number of hosts/ports targeted, MITRE TTPs, and remediation steps taken.

### 7. Lessons Learned / Improvements

- Implement east-west network monitoring and internal traffic baselines — abnormal connection rates should trigger alerts.
- Restrict unrestricted PowerShell use via execution policy enforcement and script block logging.
- Segment the internal network so shared services hosts cannot be freely scanned.
- Enable `Microsoft Defender Firewall` logging on endpoints for additional visibility.

---

## Timeline Summary

*Document your findings here during the hunt.*

| Timestamp | Event | Source IP | Device | Notes |
|---|---|---|---|---|
| | | | | |

---

*Part of a four-scenario threat hunting lab series built on Microsoft Defender for Endpoint.*
