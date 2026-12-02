#Requires -Version 7.0

$ErrorActionPreference = "Stop"
$script:PassedTests = 0
$script:FailedTests = 0
$script:TotalTests = 0

$repositoryRoot = Split-Path -Parent $PSScriptRoot
$productionScriptPath = Join-Path $repositoryRoot "scripts\analyze.ps1"
$securityLogPath = Join-Path $repositoryRoot "input\security.log"
$advancedLogPath = Join-Path $repositoryRoot "input\advanced_security.log"

try {
    $tokens = $null
    $parseErrors = $null
    $productionAst = [System.Management.Automation.Language.Parser]::ParseFile(
        $productionScriptPath,
        [ref]$tokens,
        [ref]$parseErrors
    )
    if ($parseErrors.Count -gt 0) {
        throw ($parseErrors | Out-String)
    }

    $requiredFunctions = @(
        "Import-DetectionConfiguration",
        "ConvertTo-LoginEvent",
        "Find-PossibleAccountCompromise",
        "Find-PossiblePasswordSpray",
        "Find-InvalidLogEntries",
        "Export-AdvancedAlerts",
        "Export-AdvancedAlertsJson"
    )
    $functionNodes = @(
        $productionAst.FindAll(
            { param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] },
            $true
        )
    )
    $functionDefinitions = @(
        foreach ($functionName in $requiredFunctions) {
            $functionNode = $functionNodes | Where-Object { $_.Name -ceq $functionName } | Select-Object -First 1
            if ($null -eq $functionNode) {
                throw "Required function '$functionName' was not found."
            }
            $functionNode.Extent.Text
        }
    )
    . ([scriptblock]::Create(($functionDefinitions -join [Environment]::NewLine)))
    $script:DefaultDetectionRules = @{
        BasicFailedLoginThreshold       = 3
        AccountCompromiseMinFailures    = 3
        AccountCompromiseWindowMinutes  = 10
        PasswordSprayMinUniqueAccounts  = 3
        PasswordSprayWindowMinutes      = 10
    }
}
catch {
    Write-Host "[FAIL] Test setup - $($_.Exception.Message)"
    Write-Host "Summary: Passed 0; Failed 1; Total 1"
    exit 1
}

$script:PowerShellExecutable = (Get-Process -Id $PID).Path
if ([string]::IsNullOrWhiteSpace($script:PowerShellExecutable) -or [IO.Path]::GetFileNameWithoutExtension($script:PowerShellExecutable) -ne "pwsh") {
    Write-Host "[FAIL] Test setup - Run this test suite with pwsh.exe."
    Write-Host "Summary: Passed 0; Failed 1; Total 1"
    exit 1
}

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )

    if (-not $Condition) {
        throw $Message
    }
}

function Assert-Equal {
    param(
        $Actual,
        $Expected,
        [string]$Message
    )

    if ($null -eq $Actual -or $null -eq $Expected) {
        $isEqual = ($null -eq $Actual -and $null -eq $Expected)
    }
    elseif ($Actual -is [datetime] -and $Expected -is [datetime]) {
        $isEqual = ($Actual.Ticks -eq $Expected.Ticks)
    }
    elseif ($Actual -is [string] -and $Expected -is [string]) {
        $isEqual = [string]::Equals($Actual, $Expected, [StringComparison]::Ordinal)
    }
    else {
        $isEqual = ($Actual -eq $Expected)
    }

    if (-not $isEqual) {
        throw "$Message (expected '$Expected'; got '$Actual')."
    }
}

function Assert-Contains {
    param(
        [string]$Text,
        [string]$ExpectedText,
        [string]$Message
    )

    if ($null -eq $Text -or $Text.IndexOf($ExpectedText, [StringComparison]::Ordinal) -lt 0) {
        throw $Message
    }
}

function Invoke-TestCase {
    param(
        [string]$Name,
        [scriptblock]$Test
    )

    $script:TotalTests++
    try {
        & $Test
        $script:PassedTests++
        Write-Host "[PASS] $Name"
    }
    catch {
        $script:FailedTests++
        Write-Host "[FAIL] $Name - $($_.Exception.Message)"
    }
}

function New-TestLoginEvent {
    param(
        [string]$Time,
        [string]$EventType,
        [string]$Username,
        [string]$IPAddress = "192.0.2.10",
        [int]$LineNumber,
        [bool]$IsValid = $true
    )

    $timestamp = [datetime]::ParseExact(
        $Time,
        "yyyy-MM-dd HH:mm:ss",
        [Globalization.CultureInfo]::InvariantCulture
    )

    [PSCustomObject]@{
        Timestamp       = $timestamp
        EventType       = $EventType
        Username        = $Username
        IPAddress       = $IPAddress
        LineNumber      = $LineNumber
        RawLine         = "$Time $EventType user=$Username ip=$IPAddress"
        IsValid         = $IsValid
        ValidationError = if ($IsValid) { $null } else { "Simulated invalid event." }
    }
}

function New-IsolatedProject {
    $projectPath = Join-Path ([IO.Path]::GetTempPath()) ("SecurityLogAnalyzer-test-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path (Join-Path $projectPath "scripts") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $projectPath "input") -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $projectPath "config") -Force | Out-Null
    Copy-Item -LiteralPath $productionScriptPath -Destination (Join-Path $projectPath "scripts\analyze.ps1")
    Copy-Item -LiteralPath $securityLogPath, $advancedLogPath -Destination (Join-Path $projectPath "input")
    Set-TestConfiguration -ProjectPath $projectPath
    $projectPath
}

function Get-TestConfigurationContent {
    param(
        [hashtable]$Overrides = @{},
        [hashtable]$RawLiterals = @{},
        [string[]]$OmittedSettings = @()
    )

    $settings = [ordered]@{
        BasicFailedLoginThreshold       = 3
        AccountCompromiseMinFailures    = 3
        AccountCompromiseWindowMinutes  = 10
        PasswordSprayMinUniqueAccounts  = 3
        PasswordSprayWindowMinutes      = 10
    }
    foreach ($setting in $Overrides.Keys) {
        $settings[$setting] = $Overrides[$setting]
    }

    $lines = @("@{")
    foreach ($setting in $settings.Keys) {
        if ($OmittedSettings -contains $setting) {
            continue
        }

        $value = $settings[$setting]
        if ($RawLiterals.ContainsKey($setting)) {
            $literal = $RawLiterals[$setting]
        }
        elseif ($null -eq $value) {
            $literal = '$null'
        }
        elseif ($value -is [string]) {
            $literal = "'" + $value.Replace("'", "''") + "'"
        }
        elseif ($value -is [bool]) {
            $literal = if ($value) { '$true' } else { '$false' }
        }
        else {
            $literal = [Convert]::ToString($value, [Globalization.CultureInfo]::InvariantCulture)
        }

        $lines += "    $setting = $literal"
    }
    $lines += "}"
    $lines -join "`r`n"
}

function Set-TestConfiguration {
    param(
        [string]$ProjectPath,
        [hashtable]$Overrides = @{},
        [hashtable]$RawLiterals = @{},
        [string[]]$OmittedSettings = @()
    )

    $configurationPath = Join-Path $ProjectPath "config\detection-rules.psd1"
    Set-Content -LiteralPath $configurationPath -Value (Get-TestConfigurationContent -Overrides $Overrides -RawLiterals $RawLiterals -OmittedSettings $OmittedSettings) -Encoding UTF8
}

function Get-ReportHashes {
    param([string]$ProjectPath)

    $hashes = @{}
    foreach ($reportName in @("advanced_alerts.csv", "advanced_alerts.json", "failed_logins.log", "security_report.csv")) {
        $reportPath = Join-Path $ProjectPath "output\$reportName"
        $hashes[$reportName] = (Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash
    }
    $hashes
}

function Invoke-Analyzer {
    param(
        [string]$ScriptPath,
        [string]$LogPath,
        [switch]$UseDefaultInput
    )

    $previousErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        if ($UseDefaultInput) {
            $output = & $script:PowerShellExecutable -NoLogo -NoProfile -File $ScriptPath 2>&1 | Out-String
        }
        else {
            $output = & $script:PowerShellExecutable -NoLogo -NoProfile -File $ScriptPath -LogPath $LogPath 2>&1 | Out-String
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }

    [PSCustomObject]@{
        ExitCode = $exitCode
        Output   = $output
    }
}

Write-Host "`n1. Structured parsing and validation"

Invoke-TestCase "Valid failed login" {
    $rawLine = "2026-12-01 08:00:01 WARNING Login failed user=alice ip=192.168.1.10"
    $event = ConvertTo-LoginEvent -RawLine $rawLine -LineNumber 1
    Assert-True $event.IsValid "Expected a valid failed login."
    Assert-Equal $event.EventType "Login failed" "Unexpected event type."
    Assert-Equal $event.Username "alice" "Unexpected username."
    Assert-Equal $event.IPAddress "192.168.1.10" "Unexpected IP address."
    Assert-Equal $event.LineNumber 1 "Unexpected line number."
    Assert-Equal $event.RawLine $rawLine "Raw line was not preserved."
    Assert-Equal $event.Timestamp ([datetime]::ParseExact("2026-12-01 08:00:01", "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)) "Timestamp was not parsed."
}

Invoke-TestCase "Valid successful login" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:02 INFO Login successful user=bob ip=192.168.1.20" -LineNumber 2
    Assert-True $event.IsValid "Expected a valid successful login."
    Assert-Equal $event.EventType "Login successful" "Unexpected event type."
}

Invoke-TestCase "Out-of-range IPv4 address" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:03 WARNING Login failed user=alice ip=999.999.999.999" -LineNumber 3
    Assert-True (-not $event.IsValid) "Out-of-range IPv4 address was accepted."
    Assert-Equal $event.IPAddress "999.999.999.999" "Invalid IP was not preserved."
    Assert-Contains $event.ValidationError "IPv4" "IPv4 validation reason was missing."
}

Invoke-TestCase "Malformed timestamp suffix" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:01XYZ WARNING Login failed user=alice ip=192.168.1.10" -LineNumber 4
    Assert-True ($null -ne $event -and -not $event.IsValid) "Malformed timestamp login was not retained as invalid."
    Assert-Equal $event.Timestamp $null "Malformed timestamp should remain null."
}

Invoke-TestCase "Missing timestamp" {
    $event = ConvertTo-LoginEvent -RawLine "WARNING Login failed user=alice ip=192.168.1.10" -LineNumber 5
    Assert-True ($null -ne $event -and -not $event.IsValid) "Login without a timestamp was not retained."
    Assert-Equal $event.Timestamp $null "Missing timestamp should remain null."
}

Invoke-TestCase "Missing username" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:06 WARNING Login failed user= ip=192.168.1.10" -LineNumber 6
    Assert-True (-not $event.IsValid) "Empty username was accepted."
    Assert-True ([string]::IsNullOrWhiteSpace($event.Username)) "Empty username value was not preserved."
}

Invoke-TestCase "Unrelated event containing login-related text" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:07 INFO File accessed user=alice detail=Login failed" -LineNumber 7
    Assert-Equal $event $null "Unrelated event was classified as a login."
}

Write-Host "`n2. Account compromise correlation"

Invoke-TestCase "Exactly 10 minutes" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:02:00" "Login failed" "alice" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:05:00" "Login failed" "alice" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:10:00" "Login successful" "alice" -LineNumber 4)
    )
    $alerts = @(Find-PossibleAccountCompromise -LoginEvents $events -MinimumFailures $script:DefaultDetectionRules.AccountCompromiseMinFailures -WindowMinutes $script:DefaultDetectionRules.AccountCompromiseWindowMinutes)
    Assert-Equal $alerts.Count 1 "Expected one account-compromise alert."
    Assert-Equal $alerts[0].FirstSeen ([datetime]::ParseExact("2026-12-01 08:00:00", "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)) "Unexpected FirstSeen."
    Assert-Equal $alerts[0].LastSeen ([datetime]::ParseExact("2026-12-01 08:10:00", "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)) "Unexpected LastSeen."
    Assert-Equal $alerts[0].Evidence.Count 4 "Expected three failed events and one success in evidence."
}

Invoke-TestCase "10 minutes and one second" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:02:00" "Login failed" "alice" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:03:00" "Login failed" "alice" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:10:01" "Login successful" "alice" -LineNumber 4)
    )
    Assert-Equal @(Find-PossibleAccountCompromise -LoginEvents $events -MinimumFailures $script:DefaultDetectionRules.AccountCompromiseMinFailures -WindowMinutes $script:DefaultDetectionRules.AccountCompromiseWindowMinutes).Count 0 "Expired three-failure sequence should not alert."
}

Invoke-TestCase "Expired failure excluded from evidence" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:05:00" "Login failed" "alice" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:06:00" "Login failed" "alice" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:07:00" "Login failed" "alice" -LineNumber 4),
        (New-TestLoginEvent "2026-12-01 08:15:00" "Login successful" "alice" -LineNumber 5)
    )
    $alerts = @(Find-PossibleAccountCompromise -LoginEvents $events -MinimumFailures $script:DefaultDetectionRules.AccountCompromiseMinFailures -WindowMinutes $script:DefaultDetectionRules.AccountCompromiseWindowMinutes)
    Assert-Equal $alerts.Count 1 "Expected a qualifying alert."
    Assert-Equal $alerts[0].Evidence.Count 4 "Expired attempt should not appear in evidence."
    Assert-Equal $alerts[0].FirstSeen ([datetime]::ParseExact("2026-12-01 08:05:00", "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)) "FirstSeen should be the earliest unexpired failure."
    Assert-True (@($alerts[0].Evidence | Where-Object LineNumber -eq 1).Count -eq 0) "Expired failure was included."
}

Invoke-TestCase "Different username" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:01:00" "Login failed" "alice" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:02:00" "Login failed" "alice" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:03:00" "Login successful" "bob" -LineNumber 4)
    )
    Assert-Equal @(Find-PossibleAccountCompromise -LoginEvents $events -MinimumFailures $script:DefaultDetectionRules.AccountCompromiseMinFailures -WindowMinutes $script:DefaultDetectionRules.AccountCompromiseWindowMinutes).Count 0 "Different username should not complete the chain."
}

Invoke-TestCase "Different IP address" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" "192.0.2.10" 1),
        (New-TestLoginEvent "2026-12-01 08:01:00" "Login failed" "alice" "192.0.2.10" 2),
        (New-TestLoginEvent "2026-12-01 08:02:00" "Login failed" "alice" "192.0.2.10" 3),
        (New-TestLoginEvent "2026-12-01 08:03:00" "Login successful" "alice" "192.0.2.11" 4)
    )
    Assert-Equal @(Find-PossibleAccountCompromise -LoginEvents $events -MinimumFailures $script:DefaultDetectionRules.AccountCompromiseMinFailures -WindowMinutes $script:DefaultDetectionRules.AccountCompromiseWindowMinutes).Count 0 "Different IP should not complete the chain."
}

Invoke-TestCase "No duplicate alert after a successful login" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:01:00" "Login failed" "alice" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:02:00" "Login failed" "alice" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:03:00" "Login successful" "alice" -LineNumber 4),
        (New-TestLoginEvent "2026-12-01 08:04:00" "Login successful" "alice" -LineNumber 5)
    )
    Assert-Equal @(Find-PossibleAccountCompromise -LoginEvents $events -MinimumFailures $script:DefaultDetectionRules.AccountCompromiseMinFailures -WindowMinutes $script:DefaultDetectionRules.AccountCompromiseWindowMinutes).Count 1 "Closed chain should generate only one alert."
}

Write-Host "`n3. Password spray correlation"

Invoke-TestCase "Exactly 10 minutes" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:05:00" "Login failed" "bob" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:10:00" "Login failed" "charlie" -LineNumber 3)
    )
    $alerts = @(Find-PossiblePasswordSpray -LoginEvents $events -MinimumUniqueAccounts $script:DefaultDetectionRules.PasswordSprayMinUniqueAccounts -WindowMinutes $script:DefaultDetectionRules.PasswordSprayWindowMinutes)
    Assert-Equal $alerts.Count 1 "Exact 10-minute window should alert."
    Assert-Equal $alerts[0].UniqueAccountCount 3 "Expected three unique accounts."
    Assert-Equal $alerts[0].Evidence.Count 3 "Expected all failed events in evidence."
}

Invoke-TestCase "10 minutes and one second" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:05:00" "Login failed" "bob" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:10:01" "Login failed" "charlie" -LineNumber 3)
    )
    Assert-Equal @(Find-PossiblePasswordSpray -LoginEvents $events -MinimumUniqueAccounts $script:DefaultDetectionRules.PasswordSprayMinUniqueAccounts -WindowMinutes $script:DefaultDetectionRules.PasswordSprayWindowMinutes).Count 0 "Window beyond 10 minutes should not alert."
}

Invoke-TestCase "Crossing fixed time boundaries" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:55:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 09:00:00" "Login failed" "bob" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 09:05:00" "Login failed" "charlie" -LineNumber 3)
    )
    $alerts = @(Find-PossiblePasswordSpray -LoginEvents $events -MinimumUniqueAccounts $script:DefaultDetectionRules.PasswordSprayMinUniqueAccounts -WindowMinutes $script:DefaultDetectionRules.PasswordSprayWindowMinutes)
    Assert-Equal $alerts.Count 1 "Rolling window crossing an hour boundary should alert."
    Assert-Equal $alerts[0].Evidence.Count 3 "Cross-boundary evidence is incomplete."
}

Invoke-TestCase "Overlapping 20-minute event chain" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:05:00" "Login failed" "bob" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:10:00" "Login failed" "charlie" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:15:00" "Login failed" "alice" -LineNumber 4),
        (New-TestLoginEvent "2026-12-01 08:20:00" "Login failed" "bob" -LineNumber 5)
    )
    $alerts = @(Find-PossiblePasswordSpray -LoginEvents $events -MinimumUniqueAccounts $script:DefaultDetectionRules.PasswordSprayMinUniqueAccounts -WindowMinutes $script:DefaultDetectionRules.PasswordSprayWindowMinutes)
    Assert-Equal $alerts.Count 1 "Overlapping windows should merge into one chain."
    Assert-Equal $alerts[0].FirstSeen ([datetime]::ParseExact("2026-12-01 08:00:00", "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)) "Unexpected chain start."
    Assert-Equal $alerts[0].LastSeen ([datetime]::ParseExact("2026-12-01 08:20:00", "yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)) "Unexpected chain end."
    Assert-Equal $alerts[0].Evidence.Count 5 "Merged chain should preserve all five events."
}

Invoke-TestCase "Nearby separate event chains" {
    $events = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:00:30" "Login failed" "bob" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:01:00" "Login failed" "charlie" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:11:02" "Login failed" "diana" -LineNumber 4),
        (New-TestLoginEvent "2026-12-01 08:11:03" "Login failed" "eve" -LineNumber 5),
        (New-TestLoginEvent "2026-12-01 08:11:04" "Login failed" "frank" -LineNumber 6)
    )
    $alerts = @(Find-PossiblePasswordSpray -LoginEvents $events -MinimumUniqueAccounts $script:DefaultDetectionRules.PasswordSprayMinUniqueAccounts -WindowMinutes $script:DefaultDetectionRules.PasswordSprayWindowMinutes)
    Assert-Equal $alerts.Count 2 "Non-overlapping event chains should remain separate."
    Assert-Equal $alerts[0].Evidence.Count 3 "First chain evidence is incorrect."
    Assert-Equal $alerts[1].Evidence.Count 3 "Second chain evidence is incorrect."
}

Invoke-TestCase "Repeated usernames and unique-account counting" {
    $twoUsers = @(
        (New-TestLoginEvent "2026-12-01 08:00:00" "Login failed" "alice" -LineNumber 1),
        (New-TestLoginEvent "2026-12-01 08:01:00" "Login failed" "alice" -LineNumber 2),
        (New-TestLoginEvent "2026-12-01 08:02:00" "Login failed" "bob" -LineNumber 3),
        (New-TestLoginEvent "2026-12-01 08:03:00" "Login failed" "bob" -LineNumber 4)
    )
    Assert-Equal @(Find-PossiblePasswordSpray -LoginEvents $twoUsers -MinimumUniqueAccounts $script:DefaultDetectionRules.PasswordSprayMinUniqueAccounts -WindowMinutes $script:DefaultDetectionRules.PasswordSprayWindowMinutes).Count 0 "Repeated attempts against two accounts should not qualify."

    $threeUsers = @(
        $twoUsers
        (New-TestLoginEvent "2026-12-01 08:04:00" "Login failed" "charlie" -LineNumber 5)
    )
    $alerts = @(Find-PossiblePasswordSpray -LoginEvents $threeUsers -MinimumUniqueAccounts $script:DefaultDetectionRules.PasswordSprayMinUniqueAccounts -WindowMinutes $script:DefaultDetectionRules.PasswordSprayWindowMinutes)
    Assert-Equal $alerts.Count 1 "Three distinct accounts should qualify."
    Assert-Equal $alerts[0].UniqueAccountCount 3 "Repeated attempts inflated unique account count."
    Assert-Equal $alerts[0].Evidence.Count 5 "Repeated failed events should remain as evidence."
}

Write-Host "`n4. Invalid log entry detection"

Invoke-TestCase "Invalid IP" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:00 WARNING Login failed user=guest ip=not_an_ip" -LineNumber 1
    $alerts = @(Find-InvalidLogEntries -LoginEvents @($event))
    Assert-Equal $alerts.Count 1 "Invalid IP should produce one alert."
    Assert-Equal $alerts[0].IPAddress "not_an_ip" "Invalid IP was not preserved."
    Assert-Equal $alerts[0].Evidence $event.RawLine "Raw evidence was not preserved."
}

Invoke-TestCase "Out-of-range IPv4" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:00 WARNING Login failed user=guest ip=999.999.999.999" -LineNumber 2
    Assert-Equal @(Find-InvalidLogEntries -LoginEvents @($event)).Count 1 "Out-of-range IP should produce one alert."
}

Invoke-TestCase "Empty username" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:00 WARNING Login failed user= ip=192.0.2.10" -LineNumber 3
    $alerts = @(Find-InvalidLogEntries -LoginEvents @($event))
    Assert-Equal $alerts.Count 1 "Empty username should produce one alert."
    Assert-True ([string]::IsNullOrWhiteSpace($alerts[0].Username)) "Empty username should not be invented."

    $temporaryPath = Join-Path ([IO.Path]::GetTempPath()) ("SecurityLogAnalyzer-empty-user-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $temporaryPath -Force | Out-Null
    try {
        $jsonReportPath = Join-Path $temporaryPath "alerts.json"
        Export-AdvancedAlertsJson -Alerts $alerts -Path $jsonReportPath
        $jsonAlert = @(ConvertFrom-Json -InputObject (Get-Content -LiteralPath $jsonReportPath -Raw))[0]
        Assert-Equal $jsonAlert.Username $null "Empty JSON username should be null."
        Assert-Equal $jsonAlert.IPAddress "192.0.2.10" "Valid IP address was not preserved."
    }
    finally {
        Remove-Item -LiteralPath $temporaryPath -Recurse -Force
    }
}

Invoke-TestCase "Missing IP" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:00 WARNING Login failed user=guest" -LineNumber 4
    $alerts = @(Find-InvalidLogEntries -LoginEvents @($event))
    Assert-Equal $alerts.Count 1 "Missing IP should produce one alert."
    Assert-Equal $alerts[0].IPAddress $null "Missing IP should remain null."

    $temporaryPath = Join-Path ([IO.Path]::GetTempPath()) ("SecurityLogAnalyzer-missing-ip-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $temporaryPath -Force | Out-Null
    try {
        $jsonReportPath = Join-Path $temporaryPath "alerts.json"
        Export-AdvancedAlertsJson -Alerts $alerts -Path $jsonReportPath
        $jsonAlert = @(ConvertFrom-Json -InputObject (Get-Content -LiteralPath $jsonReportPath -Raw))[0]
        Assert-Equal $jsonAlert.IPAddress $null "Missing JSON IP address should be null."
        Assert-Equal $jsonAlert.Username "guest" "Username was not preserved."
        Assert-True (-not [string]::IsNullOrWhiteSpace($jsonAlert.ValidationError)) "Missing IP validation error should be preserved."
    }
    finally {
        Remove-Item -LiteralPath $temporaryPath -Recurse -Force
    }
}

Invoke-TestCase "Invalid timestamp" {
    $event = ConvertTo-LoginEvent -RawLine "bad-date 08:00:00 WARNING Login failed user=guest ip=192.0.2.10" -LineNumber 5
    $alerts = @(Find-InvalidLogEntries -LoginEvents @($event))
    Assert-Equal $alerts.Count 1 "Invalid timestamp should produce one alert."
    Assert-Equal $alerts[0].FirstSeen $null "FirstSeen should remain null."
    Assert-Equal $alerts[0].LastSeen $null "LastSeen should remain null."

    $temporaryPath = Join-Path ([IO.Path]::GetTempPath()) ("SecurityLogAnalyzer-null-time-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $temporaryPath -Force | Out-Null
    try {
        $reportPath = Join-Path $temporaryPath "alerts.csv"
        Export-AdvancedAlerts -Alerts $alerts -Path $reportPath
        $exportedAlert = @(Import-Csv -LiteralPath $reportPath)[0]
        Assert-Equal $exportedAlert.FirstSeen "" "Null FirstSeen should export as an empty field."
        Assert-Equal $exportedAlert.LastSeen "" "Null LastSeen should export as an empty field."

        $jsonReportPath = Join-Path $temporaryPath "alerts.json"
        Export-AdvancedAlertsJson -Alerts $alerts -Path $jsonReportPath
        $jsonContent = Get-Content -LiteralPath $jsonReportPath -Raw
        Assert-True ($jsonContent.TrimStart().StartsWith("[", [StringComparison]::Ordinal)) "JSON report should be a top-level array."
        $jsonRows = @(ConvertFrom-Json -InputObject $jsonContent)
        Assert-Equal $jsonRows.Count 1 "Expected one JSON invalid-entry alert."
        Assert-Equal $jsonRows[0].FirstSeen $null "Missing JSON FirstSeen should remain null."
        Assert-Equal $jsonRows[0].LastSeen $null "Missing JSON LastSeen should remain null."
        Assert-Equal $jsonRows[0].UniqueAccountCount $null "Non-applicable account count should remain null."
        Assert-Equal $jsonRows[0].Evidence.Count 1 "Invalid-entry evidence should be a one-line array."
        Assert-Equal $jsonRows[0].Evidence[0] $event.RawLine "Invalid-entry JSON evidence changed."

        $failedExportPath = Join-Path $temporaryPath "missing-parent\alerts.json"
        $exportError = $null
        try {
            Export-AdvancedAlertsJson -Alerts $alerts -Path $failedExportPath
        }
        catch {
            $exportError = $_.Exception.Message
        }
        Assert-True ($null -ne $exportError) "Invalid JSON destination should report an export failure."
        Assert-Contains $exportError "Unable to export advanced alerts JSON" "JSON export failure was not reported clearly."
    }
    finally {
        Remove-Item -LiteralPath $temporaryPath -Recurse -Force
    }
}

Invoke-TestCase "Multiple validation errors" {
    $event = ConvertTo-LoginEvent -RawLine "bad-date 08:00:00 WARNING Login failed user= ip=999.999.999.999" -LineNumber 6
    $alerts = @(Find-InvalidLogEntries -LoginEvents @($event))
    Assert-Equal $alerts.Count 1 "Multiple errors should still produce one alert."
    Assert-Contains $alerts[0].ValidationError "Timestamp" "Timestamp reason is missing."
    Assert-Contains $alerts[0].ValidationError "Username" "Username reason is missing."
    Assert-Contains $alerts[0].ValidationError "IPv4" "IP reason is missing."
}

Invoke-TestCase "Valid login event" {
    $event = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:00 INFO Login successful user=guest ip=192.0.2.10" -LineNumber 7
    Assert-Equal @(Find-InvalidLogEntries -LoginEvents @($event)).Count 0 "Valid login should not produce an invalid-entry alert."
}

Invoke-TestCase "Unrelated event and null parser result" {
    $unrelated = ConvertTo-LoginEvent -RawLine "2026-12-01 08:00:00 INFO File accessed user=guest detail=Login failed" -LineNumber 8
    Assert-Equal $unrelated $null "Unrelated event should not parse as a login."
    Assert-Equal @(Find-InvalidLogEntries -LoginEvents @($unrelated)).Count 0 "Null parser result should not produce an alert."
}

Write-Host "`n5. Integration and regression"

Invoke-TestCase "Default execution without parameters" {
    $projectPath = New-IsolatedProject
    try {
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        Push-Location ([IO.Path]::GetTempPath())
        try {
            $run = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
        }
        finally {
            Pop-Location
        }
        Assert-Equal $run.ExitCode 0 "Default execution failed."

        $rows = @(Import-Csv -LiteralPath (Join-Path $projectPath "output\advanced_alerts.csv"))
        Assert-Equal $rows.Count 1 "Default log should produce one advanced alert."
        Assert-Equal $rows[0].RuleName "POSSIBLE_ACCOUNT_COMPROMISE" "Unexpected default advanced alert."
        Assert-Equal $rows[0].FirstSeen "2026-12-01 08:01:14" "Default alert FirstSeen changed."
        Assert-Equal $rows[0].LastSeen "2026-12-01 08:06:42" "Default alert LastSeen changed."
        Assert-Equal $rows[0].Username "admin" "Default alert username changed."
        Assert-Equal $rows[0].IPAddress "192.168.1.50" "Default alert IP changed."

        $jsonReportPath = Join-Path $projectPath "output\advanced_alerts.json"
        $jsonContent = Get-Content -LiteralPath $jsonReportPath -Raw
        Assert-True ($jsonContent.TrimStart().StartsWith("[", [StringComparison]::Ordinal)) "Single JSON alert should remain in a top-level array."
        $jsonRows = @(ConvertFrom-Json -InputObject $jsonContent)
        Assert-Equal $jsonRows.Count 1 "Default execution should export one JSON alert."
        $expectedJsonProperties = @("RuleName", "Severity", "IPAddress", "Username", "FirstSeen", "LastSeen", "Evidence", "UniqueAccountCount", "LineNumber", "ValidationError")
        $actualJsonProperties = @($jsonRows[0].PSObject.Properties | Select-Object -ExpandProperty Name)
        Assert-Equal ($actualJsonProperties -join ",") ($expectedJsonProperties -join ",") "JSON alert properties do not match the schema."
        Assert-Equal $jsonRows[0].RuleName $rows[0].RuleName "CSV and JSON rule names differ."
        Assert-Equal $jsonRows[0].FirstSeen $rows[0].FirstSeen "CSV and JSON FirstSeen values differ."
        Assert-Equal $jsonRows[0].LastSeen $rows[0].LastSeen "CSV and JSON LastSeen values differ."
        Assert-Equal $jsonRows[0].UniqueAccountCount $null "Non-applicable unique account count should be null."
        Assert-Equal $jsonRows[0].LineNumber $null "Non-applicable line number should be null."
        Assert-Equal $jsonRows[0].ValidationError $null "Non-applicable validation error should be null."
        Assert-Equal @($jsonRows[0].Evidence).Count 4 "Default account alert should preserve four evidence lines."
        Assert-Equal (@($jsonRows[0].Evidence) -join " | ") $rows[0].Evidence "CSV and JSON evidence differ."

        Assert-Equal @(Get-Content -LiteralPath (Join-Path $projectPath "output\failed_logins.log")).Count 7 "Default failed-login report changed."
        Assert-Equal @(Import-Csv -LiteralPath (Join-Path $projectPath "output\security_report.csv")).Count 3 "Default security report changed."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Repeated advanced execution without duplicate alerts" {
    $projectPath = New-IsolatedProject
    try {
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $advancedPath = Join-Path $projectPath "input\advanced_security.log"
        $firstRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $advancedPath
        Assert-Equal $firstRun.ExitCode 0 "First advanced execution failed."
        $firstHashes = Get-ReportHashes -ProjectPath $projectPath
        $secondRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $advancedPath
        Assert-Equal $secondRun.ExitCode 0 "Second advanced execution failed."
        $secondHashes = Get-ReportHashes -ProjectPath $projectPath
        foreach ($reportName in $firstHashes.Keys) {
            Assert-Equal $secondHashes[$reportName] $firstHashes[$reportName] "Repeated execution changed '$reportName'."
        }

        $rows = @(Import-Csv -LiteralPath (Join-Path $projectPath "output\advanced_alerts.csv"))
        $jsonReportPath = Join-Path $projectPath "output\advanced_alerts.json"
        $jsonContent = Get-Content -LiteralPath $jsonReportPath -Raw
        $jsonRows = @(ConvertFrom-Json -InputObject $jsonContent)
        Assert-Equal $rows.Count 3 "Repeated execution appended duplicate advanced alerts."
        Assert-Equal $jsonRows.Count 3 "JSON report should contain all three advanced alerts."
        foreach ($ruleName in @("POSSIBLE_ACCOUNT_COMPROMISE", "POSSIBLE_PASSWORD_SPRAY", "INVALID_LOG_ENTRY")) {
            Assert-Equal @($rows | Where-Object RuleName -eq $ruleName).Count 1 "Expected one $ruleName row."
            Assert-Equal @($jsonRows | Where-Object RuleName -eq $ruleName).Count 1 "Expected one JSON $ruleName row."
        }

        $expectedJsonProperties = @("RuleName", "Severity", "IPAddress", "Username", "FirstSeen", "LastSeen", "Evidence", "UniqueAccountCount", "LineNumber", "ValidationError")
        foreach ($jsonAlert in $jsonRows) {
            $actualJsonProperties = @($jsonAlert.PSObject.Properties | Select-Object -ExpandProperty Name)
            Assert-Equal ($actualJsonProperties -join ",") ($expectedJsonProperties -join ",") "JSON alert properties do not match the schema."
        }

        $advancedLines = @(Get-Content -LiteralPath $advancedPath)
        $accountAlert = $rows | Where-Object RuleName -eq "POSSIBLE_ACCOUNT_COMPROMISE"
        $jsonAccountAlert = $jsonRows | Where-Object RuleName -eq "POSSIBLE_ACCOUNT_COMPROMISE"
        $accountEvidence = @($advancedLines[1], $advancedLines[2], $advancedLines[3], $advancedLines[9]) -join " | "
        Assert-Equal $accountAlert.Evidence $accountEvidence "Account-compromise evidence was not serialized in full."
        Assert-Equal $accountAlert.FirstSeen "2026-12-01 08:01:14" "Account-compromise FirstSeen changed."
        Assert-Equal $accountAlert.LastSeen "2026-12-01 08:06:42" "Account-compromise LastSeen changed."
        Assert-Equal @($jsonAccountAlert.Evidence).Count 4 "Account-compromise JSON evidence should contain four lines."
        Assert-Equal (@($jsonAccountAlert.Evidence) -join " | ") $accountAlert.Evidence "Account-compromise CSV and JSON evidence differ."
        Assert-Equal $jsonAccountAlert.FirstSeen $accountAlert.FirstSeen "Account-compromise CSV and JSON FirstSeen differ."

        $sprayAlert = $rows | Where-Object RuleName -eq "POSSIBLE_PASSWORD_SPRAY"
        $jsonSprayAlert = $jsonRows | Where-Object RuleName -eq "POSSIBLE_PASSWORD_SPRAY"
        $sprayEvidence = @($advancedLines[15], $advancedLines[16], $advancedLines[17], $advancedLines[18]) -join " | "
        Assert-Equal $sprayAlert.UniqueAccountCount "4" "Password-spray account count changed."
        Assert-Equal $sprayAlert.Evidence $sprayEvidence "Password-spray evidence was not serialized in full."
        Assert-Equal $jsonSprayAlert.UniqueAccountCount 4 "Password-spray JSON account count changed."
        Assert-Equal $jsonSprayAlert.Username $null "Non-applicable password-spray username should be null."
        Assert-True ($jsonSprayAlert.UniqueAccountCount -is [int] -or $jsonSprayAlert.UniqueAccountCount -is [long]) "Password-spray JSON account count should be an integer."
        Assert-Equal @($jsonSprayAlert.Evidence).Count 4 "Password-spray JSON evidence should contain four lines."
        Assert-Equal (@($jsonSprayAlert.Evidence) -join " | ") $sprayAlert.Evidence "Password-spray CSV and JSON evidence differ."

        $invalidAlert = $rows | Where-Object RuleName -eq "INVALID_LOG_ENTRY"
        $jsonInvalidAlert = $jsonRows | Where-Object RuleName -eq "INVALID_LOG_ENTRY"
        Assert-Equal $invalidAlert.LineNumber "23" "Invalid-entry line number changed."
        Assert-Equal $invalidAlert.Username "guest" "Invalid-entry username changed."
        Assert-Equal $invalidAlert.IPAddress "not_an_ip" "Invalid IP was not preserved in the report."
        Assert-Contains $invalidAlert.ValidationError "IPv4" "Invalid-entry reason was not exported."
        Assert-Equal $invalidAlert.Evidence $advancedLines[22] "Invalid-entry raw evidence was not preserved."
        Assert-Equal $jsonInvalidAlert.LineNumber 23 "Invalid-entry JSON line number changed."
        Assert-True ($jsonInvalidAlert.LineNumber -is [int] -or $jsonInvalidAlert.LineNumber -is [long]) "Invalid-entry JSON line number should be an integer."
        Assert-Equal $jsonInvalidAlert.IPAddress "not_an_ip" "JSON report did not preserve the invalid IP."
        Assert-Contains $jsonInvalidAlert.ValidationError "IPv4" "JSON invalid-entry reason was not exported."
        Assert-Equal @($jsonInvalidAlert.Evidence).Count 1 "Invalid-entry JSON evidence should be a one-line array."
        Assert-Equal $jsonInvalidAlert.Evidence[0] $advancedLines[22] "Invalid-entry JSON evidence changed."
        foreach ($csvAlert in $rows) {
            $matchingJsonAlert = $jsonRows | Where-Object RuleName -eq $csvAlert.RuleName
            Assert-Equal $matchingJsonAlert.Severity $csvAlert.Severity "CSV and JSON severity differ for $($csvAlert.RuleName)."
            $expectedIPAddress = if ([string]::IsNullOrEmpty($csvAlert.IPAddress)) { $null } else { $csvAlert.IPAddress }
            $expectedUsername = if ([string]::IsNullOrEmpty($csvAlert.Username)) { $null } else { $csvAlert.Username }
            Assert-Equal $matchingJsonAlert.IPAddress $expectedIPAddress "CSV and JSON IP address differ for $($csvAlert.RuleName)."
            Assert-Equal $matchingJsonAlert.Username $expectedUsername "CSV and JSON username differ for $($csvAlert.RuleName)."
            Assert-Equal $matchingJsonAlert.FirstSeen $csvAlert.FirstSeen "CSV and JSON FirstSeen differ for $($csvAlert.RuleName)."
            Assert-Equal $matchingJsonAlert.LastSeen $csvAlert.LastSeen "CSV and JSON LastSeen differ for $($csvAlert.RuleName)."
            Assert-Equal (@($matchingJsonAlert.Evidence) -join " | ") $csvAlert.Evidence "CSV and JSON evidence differ for $($csvAlert.RuleName)."
            $expectedUniqueAccountCount = if ([string]::IsNullOrEmpty($csvAlert.UniqueAccountCount)) { $null } else { [int]$csvAlert.UniqueAccountCount }
            $expectedLineNumber = if ([string]::IsNullOrEmpty($csvAlert.LineNumber)) { $null } else { [int]$csvAlert.LineNumber }
            $expectedValidationError = if ([string]::IsNullOrEmpty($csvAlert.ValidationError)) { $null } else { $csvAlert.ValidationError }
            Assert-Equal $matchingJsonAlert.UniqueAccountCount $expectedUniqueAccountCount "CSV and JSON account count differ for $($csvAlert.RuleName)."
            Assert-Equal $matchingJsonAlert.LineNumber $expectedLineNumber "CSV and JSON line number differ for $($csvAlert.RuleName)."
            Assert-Equal $matchingJsonAlert.ValidationError $expectedValidationError "CSV and JSON validation errors differ for $($csvAlert.RuleName)."
        }

        Assert-Equal @(Get-Content -LiteralPath (Join-Path $projectPath "output\failed_logins.log")).Count 12 "Advanced failed-login report changed."
        Assert-Equal @(Import-Csv -LiteralPath (Join-Path $projectPath "output\security_report.csv")).Count 4 "Advanced security report changed."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Only recognized failed-login messages are counted and exported" {
    $projectPath = New-IsolatedProject
    try {
        $fixtureLines = @(
            "2026-12-02 09:00:00 INFO File accessed user=alice detail=Login failed",
            "2026-12-02 09:01:00 INFO Login successful user=alice ip=192.0.2.10 detail=Login failed",
            "2026-12-02 09:02:00 ERROR Permission denied user=service detail=Login failed",
            "2026-12-02 09:03:00 ERROR Connection refused ip=192.0.2.20 detail=Login failed",
            "2026-12-02 09:04:00 ERROR Unauthorized access user=guest detail=Login failed",
            "2026-12-02 09:05:00 WARNING Login failed user=guest ip=not_an_ip",
            "2026-12-02 09:06:00 WARNING Login failed user=bob ip=192.0.2.10"
        )
        $fixturePath = Join-Path $projectPath "input\event-recognition.log"
        Set-Content -LiteralPath $fixturePath -Value $fixtureLines -Encoding UTF8

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $run = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $run.ExitCode 0 "Event-recognition analysis failed."
        Assert-Contains $run.Output "[INFO] $($fixtureLines[0])" "File accessed detail text changed its classification."
        Assert-Contains $run.Output "[INFO] $($fixtureLines[1])" "Successful-login detail text changed its classification."
        Assert-Contains $run.Output "[WARNING] $($fixtureLines[2])" "Permission denied classification changed."
        Assert-Contains $run.Output "[ERROR] $($fixtureLines[3])" "Connection refused classification changed."
        Assert-Contains $run.Output "[WARNING] $($fixtureLines[4])" "Unauthorized access classification changed."
        Assert-Contains $run.Output "Total failed login events: 2" "Unrelated detail text was counted as failed logins."

        $failedLoginReport = @(Get-Content -LiteralPath (Join-Path $projectPath "output\failed_logins.log"))
        Assert-Equal $failedLoginReport.Count 2 "Raw failed-login report contains unrelated lines or omitted invalid failures."
        Assert-Equal $failedLoginReport[0] $fixtureLines[5] "Invalid failed-login raw line or order changed."
        Assert-Equal $failedLoginReport[1] $fixtureLines[6] "Valid failed-login raw line or order changed."

        $securityRows = @(Import-Csv -LiteralPath (Join-Path $projectPath "output\security_report.csv"))
        Assert-Equal $securityRows.Count 1 "Invalid failed login was included in IP-based detection."
        Assert-Equal $securityRows[0].IPAddress "192.0.2.10" "Valid failed-login IP aggregation changed."
        Assert-Equal $securityRows[0].FailedLogins "1" "Valid failed-login count changed."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Custom basic failed-login threshold" {
    $projectPath = New-IsolatedProject
    try {
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $defaultRun = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
        Assert-Equal $defaultRun.ExitCode 0 "Default-threshold execution failed."
        $securityReportPath = Join-Path $projectPath "output\security_report.csv"
        $defaultIpRow = @(Import-Csv -LiteralPath $securityReportPath | Where-Object IPAddress -eq "192.168.1.50")[0]
        Assert-Equal $defaultIpRow.FailedLogins "5" "Default failed-login count changed."
        Assert-Equal $defaultIpRow.Status "WARNING" "Default threshold should flag five failures."

        Set-TestConfiguration -ProjectPath $projectPath -Overrides @{ BasicFailedLoginThreshold = 6 }
        $customRun = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
        Assert-Equal $customRun.ExitCode 0 "Custom-threshold execution failed."
        $customIpRow = @(Import-Csv -LiteralPath $securityReportPath | Where-Object IPAddress -eq "192.168.1.50")[0]
        Assert-Equal $customIpRow.FailedLogins "5" "Custom threshold changed the reported count."
        Assert-Equal $customIpRow.Status "INFO" "Custom threshold did not change the detection result."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Custom account-compromise failure threshold" {
    $projectPath = New-IsolatedProject
    try {
        $fixturePath = Join-Path $projectPath "input\account-threshold.log"
        Set-Content -LiteralPath $fixturePath -Value @(
            "2026-12-01 08:00:00 WARNING Login failed user=alice ip=192.0.2.10",
            "2026-12-01 08:01:00 WARNING Login failed user=alice ip=192.0.2.10",
            "2026-12-01 08:02:00 INFO Login successful user=alice ip=192.0.2.10"
        ) -Encoding UTF8

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $defaultRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $defaultRun.ExitCode 0 "Default account-threshold execution failed."
        $reportPath = Join-Path $projectPath "output\advanced_alerts.csv"
        Assert-Equal @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_ACCOUNT_COMPROMISE").Count 0 "Default three-failure threshold unexpectedly alerted."

        Set-TestConfiguration -ProjectPath $projectPath -Overrides @{ AccountCompromiseMinFailures = 2 }
        $customRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $customRun.ExitCode 0 "Custom account-threshold execution failed."
        $alert = @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_ACCOUNT_COMPROMISE")
        Assert-Equal $alert.Count 1 "Custom failure threshold did not produce an alert."
        Assert-Equal @($alert[0].Evidence -split " \| ").Count 3 "Custom-threshold evidence is incomplete."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Custom account-compromise time window" {
    $projectPath = New-IsolatedProject
    try {
        $fixturePath = Join-Path $projectPath "input\account-window.log"
        Set-Content -LiteralPath $fixturePath -Value @(
            "2026-12-01 08:00:00 WARNING Login failed user=alice ip=192.0.2.10",
            "2026-12-01 08:01:00 WARNING Login failed user=alice ip=192.0.2.10",
            "2026-12-01 08:02:00 WARNING Login failed user=alice ip=192.0.2.10",
            "2026-12-01 08:11:00 INFO Login successful user=alice ip=192.0.2.10"
        ) -Encoding UTF8

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $defaultRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $defaultRun.ExitCode 0 "Default account-window execution failed."
        $reportPath = Join-Path $projectPath "output\advanced_alerts.csv"
        Assert-Equal @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_ACCOUNT_COMPROMISE").Count 0 "Default ten-minute window unexpectedly alerted."

        Set-TestConfiguration -ProjectPath $projectPath -Overrides @{ AccountCompromiseWindowMinutes = 11 }
        $customRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $customRun.ExitCode 0 "Custom account-window execution failed."
        $alert = @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_ACCOUNT_COMPROMISE")
        Assert-Equal $alert.Count 1 "Custom account window did not include the earliest failure."
        Assert-Equal $alert[0].FirstSeen "2026-12-01 08:00:00" "Custom account window evidence began at the wrong time."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Custom password-spray account threshold" {
    $projectPath = New-IsolatedProject
    try {
        $fixturePath = Join-Path $projectPath "input\spray-threshold.log"
        Set-Content -LiteralPath $fixturePath -Value @(
            "2026-12-01 08:00:00 WARNING Login failed user=alice ip=192.0.2.10",
            "2026-12-01 08:01:00 WARNING Login failed user=bob ip=192.0.2.10"
        ) -Encoding UTF8

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $defaultRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $defaultRun.ExitCode 0 "Default spray-threshold execution failed."
        $reportPath = Join-Path $projectPath "output\advanced_alerts.csv"
        Assert-Equal @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_PASSWORD_SPRAY").Count 0 "Default three-account threshold unexpectedly alerted."

        Set-TestConfiguration -ProjectPath $projectPath -Overrides @{ PasswordSprayMinUniqueAccounts = 2 }
        $customRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $customRun.ExitCode 0 "Custom spray-threshold execution failed."
        $alert = @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_PASSWORD_SPRAY")
        Assert-Equal $alert.Count 1 "Custom unique-account threshold did not produce an alert."
        Assert-Equal $alert[0].UniqueAccountCount "2" "Custom spray alert has the wrong unique account count."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Custom password-spray time window" {
    $projectPath = New-IsolatedProject
    try {
        $fixturePath = Join-Path $projectPath "input\spray-window.log"
        Set-Content -LiteralPath $fixturePath -Value @(
            "2026-12-01 08:00:00 WARNING Login failed user=alice ip=192.0.2.10",
            "2026-12-01 08:05:00 WARNING Login failed user=bob ip=192.0.2.10",
            "2026-12-01 08:12:00 WARNING Login failed user=charlie ip=192.0.2.10"
        ) -Encoding UTF8

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $defaultRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $defaultRun.ExitCode 0 "Default spray-window execution failed."
        $reportPath = Join-Path $projectPath "output\advanced_alerts.csv"
        Assert-Equal @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_PASSWORD_SPRAY").Count 0 "Default ten-minute spray window unexpectedly alerted."

        Set-TestConfiguration -ProjectPath $projectPath -Overrides @{ PasswordSprayWindowMinutes = 12 }
        $customRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $fixturePath
        Assert-Equal $customRun.ExitCode 0 "Custom spray-window execution failed."
        $alert = @(Import-Csv -LiteralPath $reportPath | Where-Object RuleName -eq "POSSIBLE_PASSWORD_SPRAY")
        Assert-Equal $alert.Count 1 "Custom spray window did not include all three accounts."
        Assert-Equal $alert[0].FirstSeen "2026-12-01 08:00:00" "Custom spray window evidence began at the wrong time."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Missing configuration file" {
    $projectPath = New-IsolatedProject
    try {
        Remove-Item -LiteralPath (Join-Path $projectPath "config\detection-rules.psd1")
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $run = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
        Assert-Equal $run.ExitCode 1 "Missing configuration should return exit code 1."
        Assert-Contains $run.Output "Detection configuration error" "Missing configuration error was not reported."
        Assert-Contains $run.Output "detection-rules.psd1" "Missing configuration path was not reported."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Missing required configuration setting" {
    $projectPath = New-IsolatedProject
    try {
        Set-TestConfiguration -ProjectPath $projectPath -OmittedSettings @("PasswordSprayWindowMinutes")
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $run = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
        Assert-Equal $run.ExitCode 1 "Missing setting should return exit code 1."
        Assert-Contains $run.Output "PasswordSprayWindowMinutes" "Missing setting was not identified."
        Assert-Contains $run.Output "missing required settings" "Missing-setting validation was not reported."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Invalid configuration values" {
    $projectPath = New-IsolatedProject
    try {
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $invalidValues = @(
            @{ Name = "string"; Value = "3" },
            @{ Name = "Boolean"; Value = $true },
            @{ Name = "fractional"; Value = 2.5 },
            @{ Name = "zero"; Value = 0 },
            @{ Name = "negative"; Value = -1 },
            @{ Name = "null"; Value = $null }
        )
        foreach ($invalidValue in $invalidValues) {
            Set-TestConfiguration -ProjectPath $projectPath -Overrides @{ AccountCompromiseMinFailures = $invalidValue.Value }
            $run = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
            Assert-Equal $run.ExitCode 1 "$($invalidValue.Name) configuration value should return exit code 1."
            Assert-Contains $run.Output "AccountCompromiseMinFailures" "$($invalidValue.Name) setting was not identified."
            Assert-Contains $run.Output "positive 32-bit integers" "$($invalidValue.Name) validation message was unclear."
        }
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Whole-valued floating-point configuration is rejected" {
    $projectPath = New-IsolatedProject
    try {
        Set-TestConfiguration `
            -ProjectPath $projectPath `
            -Overrides @{ AccountCompromiseMinFailures = 3 } `
            -RawLiterals @{ AccountCompromiseMinFailures = "3.0" }
        $configurationPath = Join-Path $projectPath "config\detection-rules.psd1"
        $configurationText = Get-Content -LiteralPath $configurationPath -Raw
        Assert-Contains $configurationText "AccountCompromiseMinFailures = 3.0" "Configuration did not contain a floating-point literal."

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $run = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
        Assert-Equal $run.ExitCode 1 "Whole-valued floating-point setting should return exit code 1."
        Assert-Contains $run.Output "AccountCompromiseMinFailures" "Floating-point setting was not identified."
        Assert-Contains $run.Output "positive 32-bit integers" "Floating-point validation message was unclear."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Configuration values outside the Int32 range are rejected" {
    $projectPath = New-IsolatedProject
    try {
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        foreach ($literal in @("2147483648", "-2147483649")) {
            Set-TestConfiguration `
                -ProjectPath $projectPath `
                -Overrides @{ AccountCompromiseMinFailures = 3 } `
                -RawLiterals @{ AccountCompromiseMinFailures = $literal }
            $run = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
            Assert-Equal $run.ExitCode 1 "Out-of-range Int32 value '$literal' should return exit code 1."
            Assert-Contains $run.Output "AccountCompromiseMinFailures" "Out-of-range setting '$literal' was not identified."
            Assert-Contains $run.Output "positive 32-bit integers" "Out-of-range validation message was unclear."
        }
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Configuration errors remove stale reports and preserve execution log" {
    $projectPath = New-IsolatedProject
    try {
        $outputPath = Join-Path $projectPath "output"
        New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
        foreach ($reportName in @("advanced_alerts.csv", "advanced_alerts.json", "failed_logins.log", "security_report.csv")) {
            Set-Content -LiteralPath (Join-Path $outputPath $reportName) -Value "stale report"
        }
        $analysisLogPath = Join-Path $outputPath "analysis.log"
        Set-Content -LiteralPath $analysisLogPath -Value "existing execution log"
        Set-TestConfiguration -ProjectPath $projectPath -Overrides @{ PasswordSprayWindowMinutes = 0 }

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $run = Invoke-Analyzer -ScriptPath $scriptPath -UseDefaultInput
        Assert-Equal $run.ExitCode 1 "Invalid configuration should return exit code 1."
        foreach ($reportName in @("advanced_alerts.csv", "advanced_alerts.json", "failed_logins.log", "security_report.csv")) {
            Assert-True (-not (Test-Path -LiteralPath (Join-Path $outputPath $reportName))) "Stale report '$reportName' was not removed."
        }
        Assert-True (Test-Path -LiteralPath $analysisLogPath -PathType Leaf) "Execution log was removed."
        Assert-Contains (Get-Content -LiteralPath $analysisLogPath -Raw) "Analysis failed" "Configuration error was not logged."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Missing input and stale-report cleanup" {
    $projectPath = New-IsolatedProject
    try {
        $outputPath = Join-Path $projectPath "output"
        New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
        foreach ($reportName in @("advanced_alerts.csv", "advanced_alerts.json", "failed_logins.log", "security_report.csv")) {
            Set-Content -LiteralPath (Join-Path $outputPath $reportName) -Value "stale report"
        }

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $missingPath = Join-Path $projectPath "input\missing.log"
        $run = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $missingPath
        Assert-Equal $run.ExitCode 1 "Missing input should return exit code 1."
        Assert-Contains $run.Output "Log file not found" "Missing-input error was not reported."
        foreach ($reportName in @("advanced_alerts.csv", "advanced_alerts.json", "failed_logins.log", "security_report.csv")) {
            Assert-True (-not (Test-Path -LiteralPath (Join-Path $outputPath $reportName))) "Stale report '$reportName' was not removed."
        }
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Export failure cleans reports independently and preserves the execution log" {
    $projectPath = New-IsolatedProject
    try {
        $outputPath = Join-Path $projectPath "output"
        New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
        $analysisLogPath = Join-Path $outputPath "analysis.log"
        Set-Content -LiteralPath $analysisLogPath -Value "pre-existing analysis history"

        $securityReportPath = Join-Path $outputPath "security_report.csv"
        Set-Content -LiteralPath $securityReportPath -Value "protected stale report"
        [IO.File]::SetAttributes($securityReportPath, [IO.FileAttributes]::ReadOnly)
        Set-Content -LiteralPath (Join-Path $outputPath "failed_logins.log") -Value "stale failed-login report"
        $jsonReportPath = Join-Path $outputPath "advanced_alerts.json"
        New-Item -ItemType Directory -Path $jsonReportPath | Out-Null

        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $advancedPath = Join-Path $projectPath "input\advanced_security.log"
        $run = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $advancedPath
        Assert-Equal $run.ExitCode 1 "Directory JSON destination should fail analysis."
        Assert-Contains $run.Output "JSON report destination" "JSON directory destination was not rejected."
        Assert-Contains $run.Output "unable to remove generated reports" "Cleanup failure was not reported."
        Assert-Contains $run.Output $securityReportPath "Protected report cleanup failure did not identify its path."

        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outputPath "advanced_alerts.csv") -PathType Leaf)) "Advanced CSV report was not cleaned after export failure."
        Assert-True (-not (Test-Path -LiteralPath (Join-Path $outputPath "failed_logins.log") -PathType Leaf)) "Failed-login report was not cleaned after export failure."
        Assert-True (Test-Path -LiteralPath $securityReportPath -PathType Leaf) "Failed cleanup should leave the protected report and report the failure."
        Assert-True (Test-Path -LiteralPath $jsonReportPath -PathType Container) "Report cleanup must not remove a directory recursively."
        Assert-Equal @(Get-ChildItem -LiteralPath $jsonReportPath -Force).Count 0 "JSON export left a partial report inside its directory destination."

        $analysisLog = Get-Content -LiteralPath $analysisLogPath -Raw
        Assert-Contains $analysisLog "pre-existing analysis history" "Failed analysis overwrote prior analysis.log contents."
        Assert-Contains $analysisLog "Analysis failed" "Export failure was not written to analysis.log."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Invoke-TestCase "Replacement of existing alerts with header-only report" {
    $projectPath = New-IsolatedProject
    try {
        $outputPath = Join-Path $projectPath "output"
        New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
        $reportPath = Join-Path $outputPath "advanced_alerts.csv"
        $scriptPath = Join-Path $projectPath "scripts\analyze.ps1"
        $advancedPath = Join-Path $projectPath "input\advanced_security.log"
        $alertRun = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $advancedPath
        Assert-Equal $alertRun.ExitCode 0 "Alert-producing execution failed."
        Assert-Equal @(Import-Csv -LiteralPath $reportPath).Count 3 "Expected a real alert report before replacement."
        $jsonReportPath = Join-Path $outputPath "advanced_alerts.json"
        Assert-Equal @(ConvertFrom-Json -InputObject (Get-Content -LiteralPath $jsonReportPath -Raw)).Count 3 "Expected three JSON alerts before replacement."

        $quietLogPath = Join-Path $projectPath "input\quiet.log"
        Set-Content -LiteralPath $quietLogPath -Value "2026-12-02 09:00:00 INFO Login successful user=alice ip=192.0.2.10"

        $run = Invoke-Analyzer -ScriptPath $scriptPath -LogPath $quietLogPath
        Assert-Equal $run.ExitCode 0 "No-alert execution failed."

        $header = Get-Content -LiteralPath $reportPath -TotalCount 1
        $expectedHeader = '"RuleName","Severity","IPAddress","Username","FirstSeen","LastSeen","Evidence","UniqueAccountCount","LineNumber","ValidationError"'
        Assert-Equal $header $expectedHeader "Header-only report has an unexpected schema."
        Assert-Equal @(Get-Content -LiteralPath $reportPath).Count 1 "Header-only report contains stale or data rows."
        Assert-Equal @(Import-Csv -LiteralPath $reportPath).Count 0 "Header-only report should contain no alerts."
        Assert-Equal (Get-Content -LiteralPath $jsonReportPath -Raw).Trim() "[]" "JSON alert report should be replaced with an empty array."
        Assert-Equal @(ConvertFrom-Json -InputObject (Get-Content -LiteralPath $jsonReportPath -Raw)).Count 0 "Empty JSON report should contain no alerts."
    }
    finally {
        Remove-Item -LiteralPath $projectPath -Recurse -Force
    }
}

Write-Host "`nSummary: Passed $script:PassedTests; Failed $script:FailedTests; Total $script:TotalTests"
if ($script:FailedTests -gt 0) {
    exit 1
}
exit 0
