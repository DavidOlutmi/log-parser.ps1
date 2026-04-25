# Windows Event Log Parser & Incident Detection Tool

## Overview

This project is a PowerShell-based Security Event Log parser and alerting system designed to simulate real-world SOC (Security Operations Center) detection workflows.

It ingests Windows Security logs, applies detection logic, correlates events into incidents, assigns risk scores, and generates alerts with reporting and email notification.

The goal of this project is to demonstrate hands-on SOC analyst and DFIR (Digital Forensics & Incident Response) capabilities using real system logs.

---

## Features

### Log Parsing
- Collects Security logs using Get-WinEvent
- Converts raw logs into structured objects
- Extracts key fields:
  - Timestamp
  - Event ID
  - Severity level
  - Message content

### Priority and Severity Scoring
- Assigns priority based on:
  - Log severity (Critical, Error, Warning, Info)
  - High-risk Event IDs:
    - 4625 – Failed login
    - 4624 – Successful login
    - 4672 – Admin privileges assigned
    - 4648 – Explicit credentials used
    - 7045 – Service installation
    - 1102 – Log cleared

### Detection Rules

#### Frequency-Based Detection
- Detects excessive failed logins (brute force behavior)

#### Risk Scoring Engine
- Assigns cumulative risk score across events

#### Correlation-Based Detection
Identifies attack patterns within a time window:

- Brute Force: Multiple failed logins
- Credential Abuse: Credential use combined with failed logins
- Credential Compromise: Failed logins followed by a successful login
- Privilege Escalation: Admin privileges assigned
- Anti-Forensics: Security logs cleared

### Incident Generation
- Groups events within a time window (default: 2 minutes)
- Builds a structured incident object:
  - Incident type
  - Risk score
  - Time range
  - Associated events

### Reporting
- Exports logs to CSV:
  - Sorted by priority
  - Includes escalation flags

File format:
SecurityReport_YYYY-MM-DD_HH-MM.csv

### Email Alerting
- Sends alert when risk threshold is exceeded
- Includes:
  - Incident type
  - Risk score
  - Event summary
  - CSV report attachment

---

## Configuration

Create a config.ps1 file in the same directory:

```powershell
$EmailFrom  = "your_email@gmail.com"
$EmailTo    = "recipient_email@gmail.com"
$AppPassword = "your_app_password"
$SmtpServer = "smtp.gmail.com"
$SmtpPort   = 587
$Threshold  = 100
