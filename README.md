# Security Log Analyzer

## Project overview and purpose

Security Log Analyzer is a small PowerShell project for reading simulated security events, classifying log lines, summarizing failed logins by IP address, and exporting results. It is an educational example, not a production intrusion detection system.

## Requirements

- PowerShell 5.1 or later.
- The input log at `input/security.log`.
- No external modules are required.

## Programming language

The analyzer is written in PowerShell.

## Project structure

```text
SecurityLogAnalyzer/
├── input/
│   └── security.log
├── output/                  # Generated at runtime
│   ├── analysis.log
│   ├── failed_logins.log
│   └── security_report.csv
├── scripts/
│   └── analyze.ps1
├── .gitignore
└── README.md
```

## Usage instructions

From the project root, run:

```powershell
.\scripts\analyze.ps1
```

The script reads `input/security.log`, displays classifications and summaries in the terminal, and writes its outputs to `output/`. The output directory is created if it does not exist.

## Supported security events

Each input line is classified and displayed as follows:

| Event text | Classification |
| --- | --- |
| `Login failed` | WARNING |
| `Unauthorized access` | WARNING |
| `Permission denied` | WARNING |
| `Connection refused` | ERROR |
| `Login successful` | INFO |
| `File accessed` | INFO |

Other lines are displayed as `UNKNOWN`.

## IP extraction and grouping

The analyzer extracts IPv4 addresses from the `ip=` field on `Login failed` lines only. Its regular expression accepts four decimal octets in the range 0–255. Missing or invalid values are ignored for IP grouping; repeated valid addresses are retained before grouping. Failed-login events without a valid IP are still included in the total event count and `failed_logins.log`.

## Detection rule

Valid IP addresses are grouped by occurrence and sorted from the highest count to the lowest. An IP with **three or more** failed login attempts is assigned `WARNING`; an IP with fewer attempts is assigned `INFO`. This rule has no time window.

## Generated output files

- `output/analysis.log` — timestamped execution messages at `INFO`, `WARNING`, or `ERROR` level. It is appended to on each run.
- `output/failed_logins.log` — complete input lines containing failed login events.
- `output/security_report.csv` — grouped results with exactly three columns: `IPAddress`, `FailedLogins`, and `Status`.

The two reports are overwritten on each successful run to prevent stale or duplicate entries. If the input log is missing, the script removes those reports so previous results are not mistaken for current ones.

## Error handling

The script reports a clear error if the input log cannot be found or read. File and report write failures are surfaced through the existing error handler and recorded in `analysis.log` when that log remains writable. A failed run exits with an error. If writing the execution log itself fails, the error is displayed in the terminal.

## Testing and verification

The following five assignment quality assurance tests completed successfully:

1. **Baseline analysis:** The 15-line sample produced 7 failed-login events. `192.168.1.50` had 5 attempts (`WARNING`); `10.0.0.25` and `192.168.1.60` had 1 each (`INFO`).
2. **Missing input file:** Temporarily renaming the input produced a clear error and exit code 1; stale reports were removed.
3. **Restored input file:** The original input was restored byte-for-byte, and normal analysis resumed.
4. **Dynamic count after adding a failed login:** Adding one failed login from `192.168.1.50` changed the total from 7 to 8 and that IP's count from 5 to 6.
5. **Repeat runs:** Two runs against the original input each produced 7 failed-login lines and 3 CSV data rows. The reports were identical between runs, with no appended duplicates.

**Additional verification:** Repeated valid IPv4 addresses were retained. Missing or invalid addresses, and an IP on a non-failed-login line, were ignored.

## Known limitations

- The input data is simulated; a `WARNING` or other detection result does not prove that an intrusion occurred.
- Event classification uses simple text matching rather than a formal log schema.
- Only IPv4 addresses in the `ip=` field on failed-login events are grouped. IPv6 and other address formats are not supported.
- Grouping and the three-attempt rule do not account for time windows, users, or other context.
- Failed-login events with missing or invalid IP addresses are not included in the per-IP CSV.

## AI-assisted development

GitHub Copilot Agent was used to support incremental development, troubleshooting, testing, and documentation. The generated implementation and analysis results were reviewed and verified throughout development.
## Author

**Muhammad Mehdi**

IT Security Developer Student

Focused on SOC operations, Blue Team security, threat detection, and security automation.

[![GitHub](https://img.shields.io/badge/GitHub-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/m-mehdi-sec)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat-square&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/m-mehdi-sec)
