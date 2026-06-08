# Threat Hunt Scenario 01 — Devices Accidentally Exposed to the Internet

**Platform:** Microsoft Defender for Endpoint (MDE) / Microsoft Sentinel  
**Difficulty:** Beginner–Intermediate  
**MITRE ATT&CK Techniques:** T1110 (Brute Force), T1078 (Valid Accounts), T1133 (External Remote Services)

---

## Scenario Overview

During routine maintenance, the security team discovers that several VMs in the shared services cluster (DNS, Domain Services, DHCP) have been inadvertently exposed to the public internet. The goal is to identify any misconfigured VMs and determine whether external threat actors attempted — or succeeded — in brute-forcing their way in.

Some older devices lack account lockout policies for excessive failed login attempts, making them particularly vulnerable to credential-stuffing and brute force attacks.

---

## Hypothesis

> "VMs exposed to the internet may have been targeted by brute force login attempts. Given the absence of account lockout controls on legacy devices, one or more external IPs may have successfully authenticated."

---

## Data Sources

| Table | Purpose |
|---|---|
| `DeviceInfo` | Confirm device exposure and identity |
| `DeviceLogonEvents` | Track failed and successful login attempts |

---

## Hunt Steps

### 1. Preparation

Define the scope: shared services cluster VMs unexpectedly reachable from the internet. Focus on remote logon types (Network, Interactive, RemoteInteractive, Unlock) and high volumes of failed attempts from external IPs.

### 2. Data Collection

Confirm `DeviceLogonEvents` contains recent data for the devices in scope. Note any gaps in logging that might indicate tampering or misconfig.

### 3. Data Analysis

Identify external IPs generating the highest volume of failed logons. Cross-reference those IPs against successful logon events to detect brute force successes.

**Query — Top failed logon sources:**

```kql
DeviceLogonEvents
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonFailed"
| where isnotempty(RemoteIP)
| summarize Attempts = count() by ActionType, RemoteIP, DeviceName
| order by Attempts desc
```

**Query — Check if top offending IPs ever succeeded:**

```kql
let RemoteIPsInQuestion = dynamic(["<IP1>", "<IP2>", "<IP3>"]);
DeviceLogonEvents
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonSuccess"
| where RemoteIP has_any(RemoteIPsInQuestion)
```

**Query — Full brute force correlation (failed + successful by same IP):**

```kql
let FailedLogons = DeviceLogonEvents
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonFailed"
| where isnotempty(RemoteIP)
| summarize FailedLogonAttempts = count() by ActionType, RemoteIP, DeviceName
| order by FailedLogonAttempts;

let SuccessfulLogons = DeviceLogonEvents
| where LogonType has_any("Network", "Interactive", "RemoteInteractive", "Unlock")
| where ActionType == "LogonSuccess"
| where isnotempty(RemoteIP)
| summarize SuccessfulLogons = count() by ActionType, RemoteIP, DeviceName, AccountName
| order by SuccessfulLogons;

FailedLogons
| join SuccessfulLogons on RemoteIP
| project RemoteIP, DeviceName, FailedLogonAttempts, SuccessfulLogons, AccountName
```

### 4. Investigation

- For any IP with both failed and successful logons, review what occurred on that device immediately after the successful login (new processes, file creation, lateral movement).
- Map findings to MITRE ATT&CK: T1110 (Brute Force), T1078 (Valid Accounts).

### 5. Response

- Isolate any compromised devices immediately.
- Revoke and rotate credentials for any accounts that were successfully accessed by external IPs.
- Remediate the network misconfiguration exposing the devices to the internet.
- Review firewall and NSG rules to block inbound RDP/SMB from the internet.

### 6. Documentation

Document: affected devices, external IPs involved, timestamps of first/last failed attempt, timestamps of any successful logins, accounts compromised, and remediation actions taken.

### 7. Lessons Learned / Improvements

- Enforce account lockout policies on **all** devices, including legacy systems.
- Implement network segmentation so shared services VMs are not reachable from the internet.
- Add alerting for sudden spikes in `LogonFailed` events from external IPs.
- Regular attack surface reviews to catch misconfigured public-facing resources.

---

## Timeline Summary

*Document your findings here during the hunt.*

| Timestamp | Event | Source IP | Device | Notes |
|---|---|---|---|---|
| | | | | |

---

*Part of a four-scenario threat hunting lab series built on Microsoft Defender for Endpoint.*
