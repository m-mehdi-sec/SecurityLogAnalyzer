# Security Log Analyzer

A PowerShell-based security log analysis and detection tool for
authentication monitoring, event correlation, and structured reporting.

## Overview

SecurityLogAnalyzer is an educational security automation project
that analyzes simulated security logs and identifies suspicious
authentication patterns.

The project demonstrates how raw log entries can be transformed
into structured detection alerts containing timestamps, IP addresses,
usernames, and supporting evidence.

The objective is to support initial Security Operations Center (SOC)
alert triage while developing practical skills in security automation,
detection engineering, log analysis, and AI-assisted development.

## Features

- Structured authentication event parsing and validation
- Failed-login aggregation by source IP address
- Account compromise correlation
- Password spray detection using rolling time windows
- Invalid authentication event detection
- Configurable detection thresholds
- Structured CSV and JSON reports
- Evidence preservation and alert enrichment
- Duplicate alert prevention
- Error handling and stale-report cleanup
- Automated unit and integration testing

## Requirements

- PowerShell 7.0 or later
- Tested on Windows 11 with PowerShell 7.7.0
- No external PowerShell modules required

## Project structure

```text
SecurityLogAnalyzer/
├── config/
│   └── detection-rules.psd1
├── docs/
│   ├── ai-review.md
│   └── testing.md
├── input/
│   ├── security.log
│   └── advanced_security.log
├── output/                  # Generated at runtime
│   ├── analysis.log
│   ├── failed_logins.log
│   ├── security_report.csv
│   ├── advanced_alerts.csv
│   └── advanced_alerts.json
├── scripts/
│   └── analyze.ps1
├── tests/
│   └── Test-SecurityLogAnalyzer.ps1
├── .gitignore
└── README.md
```

## Usage

Run the following commands from the project root using PowerShell 7.

### Standard analysis

```powershell
.\scripts\analyze.ps1
```

The default input is `input/security.log`.

### Advanced analysis

```powershell
.\scripts\analyze.ps1 -LogPath .\input\advanced_security.log
```

The `LogPath` parameter allows a different input file to be selected.

### Inspect generated alerts

CSV:

```powershell
Import-Csv .\output\advanced_alerts.csv | Format-List *
```

JSON:

```powershell
Get-Content .\output\advanced_alerts.json -Raw |
    ConvertFrom-Json | Format-List *
```

The output directory is created automatically.

## Analysis workflow

1. Load and validate the detection configuration.
2. Read and classify the selected security log.
3. Parse and validate authentication events.
4. Correlate related events using detection rules.
5. Aggregate valid failed logins by IP address.
6. Generate structured reports with supporting evidence.

### Supported security events

| Event | Classification |
| --- | --- |
| Login failed | WARNING |
| Unauthorized access | WARNING |
| Permission denied | WARNING |
| Connection refused | ERROR |
| Login successful | INFO |
| File accessed | INFO |

Unrecognized event messages are classified as `UNKNOWN`.

Authentication events are converted into structured PowerShell
objects. Timestamps, usernames, and IPv4 addresses are validated
before events are used in correlation.

Timestamps must follow the `yyyy-MM-dd HH:mm:ss` format.
IPv4 addresses must contain four valid decimal octets.

Invalid authentication events are excluded from IP-based detection
and aggregation. Recognized failed-login messages are preserved
in the raw failed-login report, including invalid events.

## Detection rules

The following thresholds are the default configuration values.

| Rule | Detection condition | Time window |
| --- | --- | --- |
| Basic failed-login threshold | At least 3 valid failed logins from one IP | Entire input log |
| POSSIBLE_ACCOUNT_COMPROMISE | At least 3 failed logins followed by a successful login for the same account and IP | 10 minutes |
| POSSIBLE_PASSWORD_SPRAY | Failed logins against at least 3 unique accounts from one IP | Rolling 10 minutes |
| INVALID_LOG_ENTRY | Missing or invalid authentication fields | Not applicable |

### Basic failed-login threshold

Valid failed login events are grouped by IP address.
Counts reaching the configured threshold receive a `WARNING`
status. Lower counts receive an `INFO` status.

### POSSIBLE_ACCOUNT_COMPROMISE

Events are grouped by username and IP address and sorted
chronologically.

A successful login must occur within the configured time window
of the earliest qualifying failed attempt.

Each successful login closes the current sequence of failed
attempts, preventing those attempts from being reused in
subsequent compromise alerts.

### POSSIBLE_PASSWORD_SPRAY

Failed login events are evaluated within a rolling time window.

Repeated attempts against the same account do not increase
the unique-account count.

Overlapping qualifying windows sharing failed login events
are merged into a single alert per connected event chain.
The merged chain may span more than the configured window,
but each qualifying window must satisfy the configured limit.

### INVALID_LOG_ENTRY

Recognized authentication events containing missing or invalid
timestamps, usernames, or IPv4 addresses generate individual alerts.

The original log entry, line number, and validation error are
preserved for investigation.

All three advanced detection rules generate alerts with
`WARNING` severity. Time-window boundaries are inclusive.

## Configuration

Detection thresholds are defined in `config/detection-rules.psd1`.

| Setting | Default |
| --- | ---: |
| BasicFailedLoginThreshold | 3 |
| AccountCompromiseMinFailures | 3 |
| AccountCompromiseWindowMinutes | 10 |
| PasswordSprayMinUniqueAccounts | 3 |
| PasswordSprayWindowMinutes | 10 |

All required settings must contain positive 32-bit integers.
Missing or invalid settings cause the analysis to terminate
with an error.

Thresholds can be adjusted without modifying the detection engine.

## Generated reports

| File | Purpose |
| --- | --- |
| analysis.log | Timestamped execution history |
| failed_logins.log | Original failed-login events |
| security_report.csv | Valid failed-login counts and status by IP |
| advanced_alerts.csv | Structured detection alerts |
| advanced_alerts.json | Machine-readable detection alerts |

### Alert schema

| Field | Description |
| --- | --- |
| RuleName | Detection rule identifier |
| Severity | Alert severity |
| IPAddress | Associated source IP address |
| Username | Associated account, when applicable |
| FirstSeen | First relevant event timestamp |
| LastSeen | Last relevant event timestamp |
| Evidence | Supporting original log entries |
| UniqueAccountCount | Number of distinct accounts |
| LineNumber | Invalid log entry line number |
| ValidationError | Reason for validation failure |

CSV reports represent multiple evidence lines using a pipe separator.
JSON reports preserve evidence as an array of strings and use
`null` for missing or non-applicable fields.

JSON reports always contain an array, including when there are
zero or one alerts.

### Report integrity and error handling

Generated reports are overwritten rather than appended,
preventing duplicate results across repeated executions.

When no advanced alerts are detected, the CSV report contains
only its headers and the JSON report contains an empty array.

On analysis failure, the analyzer attempts to remove generated
reports to prevent stale or incomplete results from being used.
Cleanup failures are reported.

The execution log is preserved and appended to across runs.
Failed analyses return exit code `1`.

Generated output files are excluded from version control.

## Expected results

Results using the default detection configuration:

| Metric | Standard log | Advanced log |
| --- | ---: | ---: |
| Total log lines | 15 | 23 |
| Failed login events | 7 | 12 |
| Valid failed login events | 7 | 11 |
| Invalid authentication events | 0 | 1 |
| Advanced alerts | 1 | 3 |

### Advanced detection results

| Rule | Source IP | Account or finding | Time period |
| --- | --- | --- | --- |
| POSSIBLE_ACCOUNT_COMPROMISE | 192.168.1.50 | admin | 08:01:14-08:06:42 |
| POSSIBLE_PASSWORD_SPRAY | 10.0.0.90 | 4 unique accounts | 08:10:00-08:13:00 |
| INVALID_LOG_ENTRY | not_an_ip | guest, line 23 | 08:17:00 |

All event timestamps refer to the simulated log dated 2026-12-01.

## Testing and verification

Run the automated test suite:

```powershell
pwsh -NoProfile -File .\tests\Test-SecurityLogAnalyzer.ps1
```

Latest verified result:

```text
Summary: Passed 44; Failed 0; Total 44
```

The test suite covers parsing, detection logic, configuration,
report generation, error handling, and regression testing.

Integration tests run in isolated temporary directories without
modifying the project's original input logs or generated reports.

| Rule | Positive test | Negative test |
| --- | --- | --- |
| Account compromise | Three failures followed by a success for the same account and IP within 10 minutes | Success after 10 minutes and one second from the earliest of three failures |
| Password spray | Three unique accounts targeted from one IP within 10 minutes | Repeated failures against fewer than three unique accounts |
| Invalid log entry | Authentication event with an invalid IPv4 address | Valid authentication event |

All listed cases produced the expected results.

See [Testing and Verification](docs/testing.md) for detailed
test coverage and methodology.

## AI-assisted development

GitHub Copilot Agent was used to support implementation,
troubleshooting, and test development.

Generated code and test results were critically reviewed and
independently verified before acceptance.

Twenty review findings were documented and addressed, including
implementation defects, incorrect test assertions, insufficient
test coverage, and unnecessary code.

See [AI-Assisted Development and Code Review](docs/ai-review.md)
for the findings, corrections, verification, and lessons learned.

## Known limitations

- Designed for simulated security logs, not production monitoring.
- Supports a specific authentication log format and IPv4 addresses.
- The basic failed-login threshold has no time window.
- Account correlation relies on the recorded username and source IP.
- Distributed authentication attacks are not correlated across IPs.
- Shared IP addresses and legitimate authentication failures may
  generate false positives.
- Missing log events can affect detection accuracy.
- Timestamps are interpreted within the log's common time zone.
- Production-scale performance has not been evaluated.

Detection alerts require investigation before an incident can
be confirmed.

## Development reflection

### Detection rule complexity

Password spray detection required the most detailed specification
because it combines rolling time windows, unique-account counting,
and overlapping event-chain handling.

Counting failed attempts alone would not have been sufficient.

### Correlation accuracy

Account compromise detection was verified through positive and
negative tests involving different usernames, IP addresses,
and time-window boundaries.

### Alerts and confirmed incidents

A detection alert indicates that observed events match a
defined suspicious pattern. A confirmed incident requires
additional investigation, context, and supporting evidence.

Structured alerts support initial SOC triage by presenting
relevant timestamps, IP addresses, accounts, and original
evidence in a consistent format.

### Production readiness

Production use would require broader log-format support,
performance testing, detection tuning, secure log handling,
improved identity context, and integration with existing
security monitoring platforms.

## Author

**Muhammad Mehdi**

IT Security Developer Student

Focused on SOC operations, Blue Team security, threat detection, and security automation.

[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/m-mehdi-sec)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/m-mehdi-sec)
