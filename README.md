# Splunk EDR Lab — Sysmon + Universal Forwarder Threat Detection

An endpoint detection and response (EDR) lab built from scratch: Sysmon deployed on a Windows Server endpoint, forwarding rich telemetry through Splunk Universal Forwarder into Splunk Enterprise, with three real attack techniques simulated and detected via SPL.

**License:** MIT · **Purpose:** education & awareness only · **Splunk:** 10.6.2.5 · **Sysmon:** v15.22

> ⚠️ Educational and security-awareness purposes only. All activity analyzed here was generated in an isolated home lab (VirtualBox, Internal Network, no internet-facing systems). See [Legal & Ethical Use](#legal--ethical-use).

## Architecture

```
Windows Server (endpoint)
   ├── Sysmon (process, file, network telemetry)
   └── Splunk Universal Forwarder
              │
              ▼
     Splunk Enterprise (Kali Linux, host)
              │
              ▼
     SPL Detections + MITRE ATT&CK mapping
```

| Component | Role |
|---|---|
| Windows Server | Monitored endpoint, domain-joined (master.local) |
| Sysmon | Deep telemetry sensor (SwiftOnSecurity config) |
| Splunk Universal Forwarder | Ships Windows Event Logs + Sysmon logs |
| Splunk Enterprise | Central log analysis and detection engine |

## What was done

1. Installed Sysmon on the Windows Server endpoint with the SwiftOnSecurity configuration
2. Installed and configured Splunk Universal Forwarder to ship Security, System, Application, Directory Service, and Sysmon logs
3. Configured `inputs.conf` to explicitly enable the `Microsoft-Windows-Sysmon/Operational` channel
4. Verified end-to-end log flow into Splunk (9,800+ events across 5 distinct Windows log sources)
5. Simulated three real-world attack techniques
6. Wrote and validated SPL detection queries for each technique
7. Mapped every detection to its corresponding MITRE ATT&CK technique

## Attack Simulations & Detections

| # | Attack | MITRE ATT&CK | Detection Query | Result |
|---|---|---|---|---|
| 1 | Base64-encoded PowerShell command | T1059.001 | `CommandLine="*-enc*"` | ✅ Detected |
| 2 | Certutil LOLBin (fake download) | T1105 / T1140 | `Image="*certutil.exe*"` | ✅ Detected |
| 3 | Suspicious parent-child process (cmd → powershell) | T1059.001 | `ParentImage="*cmd.exe*" Image="*powershell.exe*"` | ✅ Detected |

See [WRITEUP.md](WRITEUP.md) for the full technical breakdown, including raw Sysmon fields (CommandLine, Hashes, ParentImage, ParentCommandLine) captured for each detection.

## Screenshots

All screenshots are in the `screenshots/` folder, numbered in order (01-14), covering the full setup-to-detection pipeline.

## Legal & Ethical Use

This project was carried out entirely in an isolated home lab (VirtualBox Internal Network, no internet-facing systems). No real or unauthorized systems were targeted. All "malicious" commands used safe, non-functional payloads (requests to `example.com`, harmless `Write-Host` output).
