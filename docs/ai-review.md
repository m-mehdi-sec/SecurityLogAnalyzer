# AI-Assisted Development and Code Review

## Purpose

GitHub Copilot is used as a coding assistant during the development
of SecurityLogAnalyzer. Generated code and test results are reviewed
and verified before being accepted.

AI-generated output is not treated as inherently correct.

## Review Findings

### AI-001 - Incorrect Expected Log Count

- Category: Test accuracy
- Issue: GitHub Copilot initially expected 22 log lines instead of 23.
- Impact: A working implementation failed the automated test.
- Correction: The expected count was changed to 23.
- Verification: Both input modes were subsequently verified manually.
- Status: Resolved.

### AI-002 - Incorrect Array Comparison

- Category: PowerShell test logic
- Issue: The -notmatch operator was used incorrectly on an array.
- Impact: The integration test reported a failure despite working
  application behavior.
- Correction: The assertion was replaced with Select-String -Quiet
  and a Boolean check.
- Verification: Raw failed-event count, export and IP aggregation independently verified.
- Status: Resolved.

### AI-003 - Insufficient Timestamp Boundary

- Category: Input validation
- Issue: The timestamp regex did not require a proper boundary
  after the seconds.
- Example: 2026-12-01 08:00:01XYZ
- Impact: A malformed timestamp could be accepted as valid.
- Correction: A timestamp boundary check was introduced.
- Verification: Focused positive and negative parser tests independently verified.
- Status: Resolved.

### AI-004 - Overly Broad Event Matching

- Category: Detection accuracy
- Issue: Login event phrases were matched anywhere in a log line.
- Impact: Unrelated events could be incorrectly classified as
  authentication events.
- Correction: Login event matching was restricted to the event
  message following a recognized severity field.
- Verification: Focused positive and negative parser tests independently verified.
- Status: Resolved.

### AI-005 - Insufficient Boundary Test Coverage

- Category: Test coverage
- Issue: The negative time-window test placed all failed login
  attempts outside the allowed window.
- Impact: The test did not sufficiently verify behavior immediately
  beyond the 10-minute boundary.
- Correction: Independent tests were added for exactly 10 minutes,
  10 minutes and one second, and expired attempts.
- Verification: All six independent correlation tests passed.
- Code changes required: No.
- Status: Resolved.

### AI-006 - Incomplete Rolling Window Test Coverage

- Category: Test coverage
- Issue: The initial overlapping-window test used events that
  all occurred within a single 10-minute period.
- Impact: Rolling-window behavior and event-chain merging
  across longer periods were not sufficiently verified.
- Correction: Independent tests covered fixed time boundaries,
  overlapping 20-minute chains, nearby separate chains,
  and repeated usernames.
- Verification: All six independent tests passed.
  The advanced log produced exactly one expected password
  spray alert with four unique accounts.
- Code changes required: No.
- Status: Resolved.

### AI-007 - Incorrect Test Assertions

- Category: Test accuracy
- Issue: The initial test expected an empty username to be null.
  The multiple-error test also counted words instead of
  checking individual validation errors.
- Impact: Tests could fail incorrectly or provide misleading
  validation results.
- Correction: Use IsNullOrWhiteSpace and verify each expected
  validation error individually.
- Verification: All eight independent parser and alert tests passed.
- Status: Resolved.

### AI-008 - Missing Null Guard

- Category: Detection accuracy
- Issue: The initial detector could treat a null parser result
  as an invalid login event.
- Impact: Unrelated log entries could generate false alerts
  when null results were retained in the input array.
- Correction: Check that the event is not null before
  evaluating its validation status.
- Verification: All eight independent tests passed, including a test with null entries.
- Status: Resolved.

### AI-009 - Incomplete Export Regression Coverage

- Category: Test coverage
- Issue: The default input was tested with an explicit path.
  Header-only export was tested against a new file rather
  than an existing report containing alerts.
- Impact: Default parameter behavior and replacement of
  previous alerts were not fully verified.
- Correction: Independent regression tests covered default
  execution, repeated execution, missing-input cleanup,
  and replacement of existing alerts with a header-only report.
- Verification: All four independent regression tests passed.
- Code changes required: No.
- Status: Resolved.

### AI-010 - PowerShell Version Compatibility

- Category: Test execution
- Issue: The test runner's error handling interrupted an expected
  failure test under Windows PowerShell 5.1.
- Impact: A valid error-handling scenario could incorrectly fail.
- Correction: Error handling was scoped to the child-process
  invocation and restored afterward.
- Verification: The test suite passed under both PowerShell versions
  during development.
- Note: The final project standard was subsequently changed to
  PowerShell 7.
- Status: Resolved.

### AI-011 - Incomplete Persistent Regression Coverage

- Category: Test coverage
- Issue: The automated test suite checked repeated report counts
  without comparing file contents. The empty-report test also
  used an artificial stale report.
- Impact: Changes to report contents or incomplete replacement
  of previous results could remain undetected.
- Correction: SHA-256 hash comparisons were added, and the
  empty-report test was updated to replace actual generated alerts.
- Verification: Repeated executions produced identical report hashes,
  and previous alerts were replaced by empty reports.
- Status: Resolved.

### AI-012 - Incorrect Expected Failed Login Count

- Category: Test accuracy
- Issue: A configuration test used an incorrect expected
  failed-login count.
- Impact: Correct aggregation behavior could fail the test.
- Correction: The expected count was corrected to five failed
  attempts for the relevant source IP address.
- Verification: Default and custom threshold tests produced
  the expected counts and detection statuses.
- Status: Resolved.

### AI-013 - Incomplete Configuration Error Cleanup

- Category: Error handling
- Issue: Report cleanup depended on specific configuration
  error messages that did not cover every validation failure.
- Impact: Generated reports from a previous execution could
  remain after a configuration error.
- Correction: Configuration error handling was expanded.
  General report cleanup was subsequently strengthened further
  under AI-018.
- Verification: Invalid-configuration and stale-report cleanup
  tests passed.
- Status: Resolved.

### AI-014 - Overly Permissive Configuration Validation

- Category: Input validation
- Issue: Whole-valued floating-point numbers could be accepted
  despite the requirement for integer configuration values.
- Impact: Configuration validation did not enforce the
  documented data type.
- Correction: Required settings were restricted to positive
  32-bit integers.
- Verification: Tests covered invalid numeric types, non-positive
  values, missing values, and out-of-range integers.
- Status: Resolved.

### AI-015 - Test Dependency on User Configuration

- Category: Test isolation
- Issue: Automated tests depended on the active project
  configuration while assuming fixed default thresholds.
- Impact: Legitimate configuration changes could cause
  unrelated test failures.
- Correction: Tests were given independent default settings
  and isolated configuration files.
- Verification: The test suite passed with deliberately modified
  project configuration values without changing the original
  configuration file.
- Status: Resolved.

### AI-016 - JSON Serialization and PowerShell Compatibility

- Category: Report serialization
- Issue: Initial JSON tests encountered differences in array
  deserialization between PowerShell versions. Empty-array
  serialization also differed from the expected representation.
- Impact: JSON regression tests could fail because of runtime
  behavior rather than detection logic.
- Correction: Array handling was corrected and empty reports
  were explicitly serialized as an empty JSON array.
- Verification: Zero-alert, single-alert, and multiple-alert
  report scenarios were verified.
- Note: The final implementation targets PowerShell 7.
- Status: Resolved.

### AI-017 - Inconsistent JSON Null Representation

- Category: Report consistency
- Issue: Non-applicable username fields were exported as empty
  strings instead of null values.
- Impact: Missing data was represented inconsistently in
  machine-readable reports.
- Correction: Missing and non-applicable username, IP address,
  and validation-error fields were normalized to null.
  Original non-empty invalid values were preserved.
- Verification: JSON assertions covered password spray alerts,
  missing usernames, missing IP addresses, and CSV/JSON consistency.
- Status: Resolved.

### AI-018 - Incomplete Report Cleanup on Failure

- Category: Error handling
- Issue: Report cleanup was limited to selected failure
  scenarios, and a cleanup error could interrupt the removal
  of remaining reports.
- Impact: Stale or incomplete reports could remain available
  after an unsuccessful analysis.
- Correction: Cleanup was extended to all handled analysis
  failures, with independent removal attempts for each report.
  Invalid JSON destinations are rejected without recursively
  removing directories.
- Verification: Export failure and cleanup tests passed.
  Existing execution-log history was preserved.
- Status: Resolved.

### AI-019 - Inconsistent Event Recognition

- Category: Detection accuracy
- Issue: Raw failed-login counting and event classification
  still used broad text matching after the structured parser
  had been corrected.
- Impact: Unrelated events containing login-related text
  could be incorrectly counted or classified.
- Correction: Failed-login counting and export were based
  on recognized authentication events. Event classification
  was restricted to supported event messages.
- Verification: Integration tests confirmed correct classification,
  failed-login counts, evidence order, and exclusion of invalid
  events from IP-based aggregation.
- Status: Resolved.

### AI-020 - Redundant Code and Path Handling

- Category: Code quality
- Issue: The final review identified an unused variable,
  redundant event filtering, an unused named regex capture,
  and inconsistent literal-path handling.
- Impact: Unnecessary code reduced maintainability, while
  wildcard-aware path handling was inconsistent with other
  file operations.
- Correction: Redundant code was removed and configuration
  loading was changed to use LiteralPath.
- Verification: All 44 automated tests passed under PowerShell 7.
  Syntax validation and git diff --check also passed.
- Status: Resolved.

## Lessons Learned

- AI-generated code can contain logical and validation errors.
- AI-generated tests can produce misleading results.
- Expected results must be checked against known test data.
- Positive and negative test cases are both necessary.
- Human oversight and independent verification remain essential.
- A detection alert is not automatically a confirmed incident.
- AI is a development assistant, not a replacement for technical
  understanding or professional judgment.
