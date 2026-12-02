# Testing and Verification

## Purpose

The test suite verifies the accuracy, reliability, and consistency
of SecurityLogAnalyzer using simulated security logs and controlled
authentication events.

Testing covers individual detection functions, complete analysis
executions, configuration validation, report integrity, and error
handling.

## Test environment

| Component | Details |
| --- | --- |
| Operating system | Windows 11 |
| PowerShell | 7.7.0 |
| Test framework | Native PowerShell assertions |
| External dependencies | None |
| Input data | Simulated security logs |
| Test script | tests/Test-SecurityLogAnalyzer.ps1 |

The final project targets PowerShell 7.

## Running the tests

Execute the following command from the project root:

```powershell
pwsh -NoProfile -File .\tests\Test-SecurityLogAnalyzer.ps1
```

Each test reports a PASS or FAIL result.

The test runner returns exit code 0 when all tests pass
and exit code 1 when a test fails.

## Test methodology

### Unit testing

The test runner uses the PowerShell Abstract Syntax Tree (AST)
to extract function definitions from the analysis engine without
executing the complete analysis workflow.

Individual functions are tested using controlled log entries
and structured authentication events.

Expected results are defined explicitly and compared against
actual results using native PowerShell assertions.

### Integration testing

Integration tests execute the complete analysis script in
isolated temporary project directories.

Each isolated project contains copies of the analysis script
and simulated input logs, together with a dedicated test
configuration.

Temporary directories are removed after execution.

The original input logs, active configuration, and generated
project reports are not modified by the integration tests.

### Regression testing

Regression tests verify that new functionality does not break
previously working behavior.

Coverage includes default execution, repeated analysis,
report replacement, configuration changes, and failure handling.

## Test coverage

### 1. Structured parsing and validation

| Test case | Expected behavior |
| --- | --- |
| Valid failed login | Parse and validate the event |
| Valid successful login | Parse and validate the event |
| Out-of-range IPv4 address | Reject the invalid address |
| Malformed timestamp suffix | Reject the malformed timestamp |
| Missing timestamp | Mark the event as invalid |
| Missing username | Mark the event as invalid |
| Unrelated event containing login-related text | Ignore it as an authentication event |

Result: 7/7 passed.

### 2. Account compromise correlation

| Test case | Expected behavior |
| --- | --- |
| Exactly 10 minutes | Generate one alert |
| 10 minutes and one second | Generate no alert |
| Expired failure excluded from evidence | Include only qualifying events |
| Different username | Generate no alert |
| Different IP address | Generate no alert |
| Successful login closes the sequence | Prevent duplicate compromise alerts |

Result: 6/6 passed.

### 3. Password spray correlation

| Test case | Expected behavior |
| --- | --- |
| Exactly 10 minutes | Generate one alert |
| 10 minutes and one second | Generate no alert |
| Crossing fixed time boundaries | Detect activity using a rolling window |
| Overlapping 20-minute event chain | Merge related windows into one alert |
| Nearby separate event chains | Generate two separate alerts |
| Repeated usernames | Count distinct accounts rather than total attempts |

Result: 6/6 passed.

### 4. Invalid log entry detection

| Test case | Expected behavior |
| --- | --- |
| Invalid IP | Generate an invalid-entry alert |
| Out-of-range IPv4 | Generate an invalid-entry alert |
| Empty username | Report the missing username |
| Missing IP | Report the missing IP address |
| Invalid timestamp | Report the timestamp error |
| Multiple validation errors | Preserve all relevant validation errors |
| Valid login event | Generate no invalid-entry alert |
| Unrelated event and null parser result | Generate no false alert |

Result: 8/8 passed.

### 5. Integration and regression

| Test case | Expected behavior |
| --- | --- |
| Default execution without parameters | Analyze the original input log |
| Repeated advanced execution | Preserve identical report contents |
| Recognized failed-login messages | Count and export only actual failed-login events |
| Custom basic failed-login threshold | Apply the configured threshold |
| Custom account-compromise failure threshold | Apply the configured minimum failure count |
| Custom account-compromise time window | Apply the configured correlation window |
| Custom password-spray account threshold | Apply the configured unique-account threshold |
| Custom password-spray time window | Apply the configured rolling window |
| Missing configuration file | Report an error and return exit code 1 |
| Missing required configuration setting | Reject the configuration |
| Invalid configuration values | Reject invalid types and non-positive values |
| Whole-valued floating-point configuration | Reject non-integer data types |
| Configuration outside the Int32 range | Reject out-of-range values |
| Configuration error cleanup | Remove stale reports and retain the execution log |
| Missing input | Report the error and remove stale reports |
| Export failure | Attempt independent report cleanup and preserve execution history |
| Replacement of existing alerts | Produce a header-only CSV and an empty JSON array |

Result: 17/17 passed.

## Report integrity

Repeated executions are verified using SHA-256 file hashes
for the following generated reports:

- failed_logins.log
- security_report.csv
- advanced_alerts.csv
- advanced_alerts.json

Matching hashes confirm that identical input and configuration
produce identical report contents in the tested scenarios.

The execution log is excluded from hash comparisons because
it intentionally records additional execution messages.

CSV and JSON verification also covers:

- Consistent detection results and timestamps.
- Preservation of original supporting evidence.
- Numeric account counts and line numbers in JSON.
- Null values for missing or non-applicable JSON fields.
- JSON array representation for zero, one, or multiple alerts.
- Replacement of previous reports when no alerts are detected.

## Failure handling

Controlled failure scenarios verify that the analyzer returns
a non-zero exit code and attempts to remove stale or incomplete
generated reports.

Cleanup failures are reported without preventing independent
cleanup attempts for the remaining reports.

The export-failure test verifies that existing execution history
is preserved and that an invalid directory destination is not
removed recursively.

## Baseline verification

### Standard input

| Metric | Expected result |
| --- | ---: |
| Total log lines | 15 |
| Failed login events | 7 |
| Failed logins from 192.168.1.50 | 5 |
| Advanced alerts | 1 |

### Advanced input

| Metric | Expected result |
| --- | ---: |
| Total log lines | 23 |
| Failed login events | 12 |
| Valid failed login events | 11 |
| Valid authentication events | 16 |
| Invalid authentication events | 1 |
| Failed logins from 192.168.1.50 | 5 |
| Failed logins from 10.0.0.90 | 4 |
| Advanced alerts | 3 |

The advanced input produces one account compromise alert,
one password spray alert, and one invalid log entry alert.

## Final verification results

| Test category | Passed | Failed |
| --- | ---: | ---: |
| Structured parsing and validation | 7 | 0 |
| Account compromise correlation | 6 | 0 |
| Password spray correlation | 6 | 0 |
| Invalid log entry detection | 8 | 0 |
| Integration and regression | 17 | 0 |
| Total | 44 | 0 |

Final verified execution:

```text
Summary: Passed 44; Failed 0; Total 44
```

Verification date: 2026-12-02.

PowerShell syntax validation and Git whitespace checks
were also completed successfully.

## AI-assisted test development

GitHub Copilot Agent supported the implementation of automated
tests and the investigation of test failures.

Generated tests were critically reviewed to identify incorrect
assertions, missing boundary conditions, incomplete regression
coverage, and configuration dependencies.

Earlier independent verification included 31 test cases.
These cases formed the basis of the automated test suite,
which was subsequently expanded to 44 tests.

The earlier and final test counts are not cumulative.

See [AI-Assisted Development and Code Review](ai-review.md)
for documented findings, corrections, and verification.

## Testing limitations

The test results demonstrate correct behavior for the
implemented rules and controlled test scenarios.

They do not establish production readiness or guarantee
detection of all authentication attacks.

Production use would require broader log-format coverage,
large-volume performance testing, detection tuning,
additional failure scenarios, and validation against
representative operational environments.
