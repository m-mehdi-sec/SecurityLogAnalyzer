#Requires -Version 7.0

param(
    [string]$LogPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "input/security.log")
)

$projectRoot = Split-Path -Parent $PSScriptRoot
$outputDirectory = Join-Path $projectRoot "output"
$analysisLogPath = Join-Path $outputDirectory "analysis.log"
$failedLoginReportPath = Join-Path $outputDirectory "failed_logins.log"
$securityReportPath = Join-Path $outputDirectory "security_report.csv"
$advancedAlertReportPath = Join-Path $outputDirectory "advanced_alerts.csv"
$advancedAlertJsonReportPath = Join-Path $outputDirectory "advanced_alerts.json"
$detectionRulesPath = Join-Path $projectRoot "config\detection-rules.psd1"

function Read-SecurityLog {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Log file not found: $Path"
    }

    Get-Content -LiteralPath $Path -ErrorAction Stop
}

function Import-DetectionConfiguration {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Detection configuration error: file not found '$Path'."
    }

    try {
        $configuration = Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop
    }
    catch {
        throw "Detection configuration error: unable to load '$Path': $($_.Exception.Message)"
    }

    if ($configuration -isnot [System.Collections.IDictionary]) {
        throw "Detection configuration error: '$Path' must contain a settings hashtable."
    }

    $requiredSettings = @(
        "BasicFailedLoginThreshold",
        "AccountCompromiseMinFailures",
        "AccountCompromiseWindowMinutes",
        "PasswordSprayMinUniqueAccounts",
        "PasswordSprayWindowMinutes"
    )
    $validatedConfiguration = @{}
    $missingSettings = @()
    $invalidSettings = @()

    foreach ($setting in $requiredSettings) {
        if (-not $configuration.Contains($setting)) {
            $missingSettings += $setting
            continue
        }

        $value = $configuration[$setting]
        if ($value -isnot [int] -or $value -le 0) {
            $invalidSettings += $setting
            continue
        }

        $validatedConfiguration[$setting] = [int]$value
    }

    $configurationErrors = @()
    if ($missingSettings.Count -gt 0) {
        $configurationErrors += "missing required settings: $($missingSettings -join ', ')"
    }
    if ($invalidSettings.Count -gt 0) {
        $configurationErrors += "settings must be positive 32-bit integers: $($invalidSettings -join ', ')"
    }
    if ($configurationErrors.Count -gt 0) {
        throw "Detection configuration error in '$Path': $($configurationErrors -join '; ')."
    }

    $validatedConfiguration
}

function ConvertTo-LoginEvent {
    param(
        [string]$RawLine,
        [int]$LineNumber
    )

    $loginEventMatch = [regex]::Match(
        $RawLine,
        '^(?:(?:\S+(?:\s+\S+)?)[ \t]+)?(?:INFO|WARNING|ERROR)[ \t]+Login (?<eventType>failed|successful)(?=\s|$)',
        [Text.RegularExpressions.RegexOptions]::IgnoreCase
    )
    if (-not $loginEventMatch.Success) {
        return
    }

    if ($loginEventMatch.Groups['eventType'].Value -ieq "failed") {
        $eventType = "Login failed"
    }
    else {
        $eventType = "Login successful"
    }

    $timestampText = ""
    if ($RawLine -match '^(?<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?=\s|$)') {
        $timestampText = $Matches['timestamp']
    }

    $timestamp = [datetime]::MinValue
    $hasValidTimestamp = [datetime]::TryParseExact(
        $timestampText,
        "yyyy-MM-dd HH:mm:ss",
        [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::None,
        [ref]$timestamp
    )

    $username = $null
    if ($RawLine -match '(?:^|\s)user=(?<username>[^\s]*)') {
        $username = $Matches['username']
    }

    $ipAddress = $null
    if ($RawLine -match '(?:^|\s)ip=(?<ipAddress>[^\s]*)') {
        $ipAddress = $Matches['ipAddress']
    }

    $validationErrors = @()
    if (-not $hasValidTimestamp) {
        $validationErrors += "Timestamp is missing or invalid."
    }
    if ([string]::IsNullOrWhiteSpace($username)) {
        $validationErrors += "Username is missing or empty."
    }

    $octetPattern = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]?|0)'
    if ($ipAddress -notmatch "^(?:$octetPattern\.){3}$octetPattern$") {
        $validationErrors += "IP address is missing or is not a valid IPv4 address."
    }

    [PSCustomObject]@{
        Timestamp       = if ($hasValidTimestamp) { $timestamp } else { $null }
        EventType       = $eventType
        Username        = $username
        IPAddress       = $ipAddress
        LineNumber      = $LineNumber
        RawLine         = $RawLine
        IsValid         = ($validationErrors.Count -eq 0)
        ValidationError = if ($validationErrors.Count -gt 0) { $validationErrors -join " " } else { $null }
    }
}

function Write-AnalysisLog {
    param(
        [ValidateSet("INFO", "WARNING", "ERROR")]
        [string]$Level,
        [string]$Message
    )

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "$timestamp [$Level] $Message"

    try {
        Add-Content -LiteralPath $analysisLogPath -Value $logEntry -ErrorAction Stop
    }
    catch {
        throw "Unable to write analysis log '$analysisLogPath': $($_.Exception.Message)"
    }

    Write-Host $logEntry
}

function Show-SecurityLogAnalysis {
    param([string[]]$Lines)

    foreach ($line in $Lines) {
        $eventMessageMatch = [regex]::Match(
            $line,
            '^(?:(?:\S+(?:\s+\S+)?)[ \t]+)?(?:INFO|WARNING|ERROR)[ \t]+(?<message>Login failed|Unauthorized access|Permission denied|Connection refused|Login successful|File accessed)(?=\s|$)',
            [Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        if (-not $eventMessageMatch.Success) {
            $classification = "UNKNOWN"
        }
        elseif ($eventMessageMatch.Groups["message"].Value -in @("Login failed", "Unauthorized access", "Permission denied")) {
            $classification = "WARNING"
        }
        elseif ($eventMessageMatch.Groups["message"].Value -eq "Connection refused") {
            $classification = "ERROR"
        }
        elseif ($eventMessageMatch.Groups["message"].Value -in @("Login successful", "File accessed")) {
            $classification = "INFO"
        }
        else {
            $classification = "UNKNOWN"
        }

        Write-Host "[$classification] $line"
    }
}

function Get-FailedLoginIpAddresses {
    param([object[]]$Events)

    foreach ($event in $Events) {
        if ($event.IsValid -and $event.EventType -eq "Login failed") {
            $event.IPAddress
        }
    }
}

function Find-PossibleAccountCompromise {
    param(
        [object[]]$LoginEvents,
        [Parameter(Mandatory = $true)]
        [int]$MinimumFailures,
        [Parameter(Mandatory = $true)]
        [int]$WindowMinutes
    )

    $validLoginEvents = @(
        $LoginEvents | Where-Object {
            $_.IsValid -and $_.EventType -in @("Login failed", "Login successful")
        }
    )
    $alerts = @()

    foreach ($eventGroup in ($validLoginEvents | Group-Object -Property IPAddress, Username)) {
        $orderedEvents = @($eventGroup.Group | Sort-Object -Property Timestamp, LineNumber)
        $failedAttempts = @()

        foreach ($event in $orderedEvents) {
            if ($event.EventType -eq "Login failed") {
                $failedAttempts += $event
                continue
            }

            $qualifyingFailures = @(
                $failedAttempts | Where-Object {
                    $event.Timestamp -ge $_.Timestamp -and
                    ($event.Timestamp - $_.Timestamp).TotalMinutes -le $WindowMinutes
                }
            )
            if ($qualifyingFailures.Count -ge $MinimumFailures) {
                $alerts += [PSCustomObject][ordered]@{
                    RuleName  = "POSSIBLE_ACCOUNT_COMPROMISE"
                    Severity  = "WARNING"
                    IPAddress = $event.IPAddress
                    Username  = $event.Username
                    FirstSeen = $qualifyingFailures[0].Timestamp
                    LastSeen  = $event.Timestamp
                    Evidence  = @($qualifyingFailures) + @($event)
                }
            }

            $failedAttempts = @()
        }
    }

    $alerts
}

function Find-PossiblePasswordSpray {
    param(
        [object[]]$LoginEvents,
        [Parameter(Mandatory = $true)]
        [int]$MinimumUniqueAccounts,
        [Parameter(Mandatory = $true)]
        [int]$WindowMinutes
    )

    $failedLoginEvents = @(
        $LoginEvents | Where-Object { $_.IsValid -and $_.EventType -eq "Login failed" }
    )
    $alerts = @()

    foreach ($ipGroup in ($failedLoginEvents | Group-Object -Property IPAddress)) {
        $orderedEvents = @($ipGroup.Group | Sort-Object -Property Timestamp, LineNumber)
        $qualifyingWindows = [System.Collections.Generic.List[object]]::new()
        $leftIndex = 0

        for ($rightIndex = 0; $rightIndex -lt $orderedEvents.Count; $rightIndex++) {
            while (
                $leftIndex -lt $rightIndex -and
                ($orderedEvents[$rightIndex].Timestamp - $orderedEvents[$leftIndex].Timestamp).TotalMinutes -gt $WindowMinutes
            ) {
                $leftIndex++
            }

            $windowEvents = @($orderedEvents[$leftIndex..$rightIndex])
            if (@($windowEvents | Group-Object -Property Username).Count -ge $MinimumUniqueAccounts) {
                [void]$qualifyingWindows.Add($windowEvents)
            }
        }

        $eventChains = [System.Collections.ArrayList]::new()
        foreach ($windowEvents in $qualifyingWindows) {
            $windowLineNumbers = @($windowEvents | Select-Object -ExpandProperty LineNumber -Unique)
            $matchingChainIndexes = @()
            for ($chainIndex = 0; $chainIndex -lt $eventChains.Count; $chainIndex++) {
                foreach ($chainEvent in $eventChains[$chainIndex]) {
                    if ($windowLineNumbers -contains $chainEvent.LineNumber) {
                        $matchingChainIndexes += $chainIndex
                        break
                    }
                }
            }

            $mergedEventsByLineNumber = @{}
            foreach ($windowEvent in $windowEvents) {
                $mergedEventsByLineNumber[$windowEvent.LineNumber] = $windowEvent
            }
            foreach ($chainIndex in $matchingChainIndexes) {
                foreach ($chainEvent in $eventChains[$chainIndex]) {
                    $mergedEventsByLineNumber[$chainEvent.LineNumber] = $chainEvent
                }
            }
            for ($index = $matchingChainIndexes.Count - 1; $index -ge 0; $index--) {
                $eventChains.RemoveAt($matchingChainIndexes[$index])
            }

            $mergedEvents = @($mergedEventsByLineNumber.Values | Sort-Object -Property Timestamp, LineNumber)
            [void]$eventChains.Add($mergedEvents)
        }

        foreach ($eventChain in $eventChains) {
            $orderedChainEvents = @($eventChain | Sort-Object -Property Timestamp, LineNumber)
            $uniqueAccountCount = @($orderedChainEvents | Group-Object -Property Username).Count
            $alerts += [PSCustomObject][ordered]@{
                RuleName          = "POSSIBLE_PASSWORD_SPRAY"
                Severity          = "WARNING"
                IPAddress         = $orderedChainEvents[0].IPAddress
                Username          = ""
                UniqueAccountCount = $uniqueAccountCount
                FirstSeen         = $orderedChainEvents[0].Timestamp
                LastSeen          = $orderedChainEvents[-1].Timestamp
                Evidence          = $orderedChainEvents
            }
        }
    }

    $alerts
}

function Find-InvalidLogEntries {
    param([object[]]$LoginEvents)

    foreach ($event in $LoginEvents) {
        if ($null -ne $event -and -not $event.IsValid) {
            [PSCustomObject][ordered]@{
                RuleName       = "INVALID_LOG_ENTRY"
                Severity       = "WARNING"
                IPAddress      = $event.IPAddress
                Username       = $event.Username
                FirstSeen      = $event.Timestamp
                LastSeen       = $event.Timestamp
                LineNumber     = $event.LineNumber
                ValidationError = $event.ValidationError
                Evidence       = $event.RawLine
            }
        }
    }
}

function Export-FailedLoginEvents {
    param(
        [string[]]$Events,
        [string]$Path
    )

    Set-Content -LiteralPath $Path -Value $Events -ErrorAction Stop
}

function Export-SecurityReport {
    param(
        [object[]]$Results,
        [string]$Path
    )

    if ($Results.Count -eq 0) {
        Set-Content -LiteralPath $Path -Value "IPAddress,FailedLogins,Status" -ErrorAction Stop
    }
    else {
        $Results |
            Select-Object IPAddress, FailedLogins, Status |
            Export-Csv -LiteralPath $Path -ErrorAction Stop
    }
}

function Export-AdvancedAlerts {
    param(
        [object[]]$Alerts,
        [string]$Path
    )

    $exportParameters = @{
        LiteralPath = $Path
        Encoding    = "UTF8"
        ErrorAction = "Stop"
    }
    $exportRows = @(
        foreach ($alert in $Alerts) {
            $evidenceText = ""
            if ($alert.Evidence -is [string]) {
                $evidenceText = $alert.Evidence
            }
            elseif ($null -ne $alert.Evidence) {
                $rawLines = @(
                    foreach ($evidenceEvent in @($alert.Evidence)) {
                        if ($null -eq $evidenceEvent) {
                            continue
                        }
                        if ($evidenceEvent -is [string]) {
                            $evidenceEvent
                        }
                        elseif ($null -ne $evidenceEvent.PSObject.Properties["RawLine"]) {
                            $evidenceEvent.RawLine
                        }
                    }
                )
                $evidenceText = $rawLines -join " | "
            }

            $firstSeen = ""
            if ($alert.FirstSeen -is [datetime]) {
                $firstSeen = $alert.FirstSeen.ToString("yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)
            }
            $lastSeen = ""
            if ($alert.LastSeen -is [datetime]) {
                $lastSeen = $alert.LastSeen.ToString("yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)
            }

            [PSCustomObject][ordered]@{
                RuleName           = $alert.RuleName
                Severity           = $alert.Severity
                IPAddress          = $alert.IPAddress
                Username           = $alert.Username
                FirstSeen          = $firstSeen
                LastSeen           = $lastSeen
                Evidence           = $evidenceText
                UniqueAccountCount = $alert.UniqueAccountCount
                LineNumber         = $alert.LineNumber
                ValidationError    = $alert.ValidationError
            }
        }
    )

    if ($exportRows.Count -eq 0) {
        $headerRow = [PSCustomObject][ordered]@{
            RuleName           = ""
            Severity           = ""
            IPAddress          = ""
            Username           = ""
            FirstSeen          = ""
            LastSeen           = ""
            Evidence           = ""
            UniqueAccountCount = ""
            LineNumber         = ""
            ValidationError    = ""
        }
        $headerRow | Export-Csv @exportParameters
        $header = Get-Content -LiteralPath $Path -TotalCount 1 -ErrorAction Stop
        Set-Content -LiteralPath $Path -Value $header -Encoding UTF8 -ErrorAction Stop
    }
    else {
        $exportRows | Export-Csv @exportParameters
    }
}

function Export-AdvancedAlertsJson {
    param(
        [object[]]$Alerts,
        [string]$Path
    )

    $temporaryPath = Join-Path (Split-Path -Parent $Path) ("advanced-alerts-" + [guid]::NewGuid().ToString("N") + ".tmp")
    try {
        if (Test-Path -LiteralPath $Path -PathType Container -ErrorAction Stop) {
            throw "JSON report destination '$Path' is a directory."
        }

        $jsonAlerts = @(
            foreach ($alert in $Alerts) {
                $evidenceLines = @(
                    foreach ($evidenceItem in @($alert.Evidence)) {
                        if ($null -eq $evidenceItem) {
                            continue
                        }
                        if ($evidenceItem -is [string]) {
                            $evidenceItem
                        }
                        elseif ($null -ne $evidenceItem.PSObject.Properties["RawLine"]) {
                            $evidenceItem.RawLine
                        }
                    }
                )

                $firstSeen = $null
                if ($alert.FirstSeen -is [datetime]) {
                    $firstSeen = $alert.FirstSeen.ToString("yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)
                }
                $lastSeen = $null
                if ($alert.LastSeen -is [datetime]) {
                    $lastSeen = $alert.LastSeen.ToString("yyyy-MM-dd HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture)
                }
                $username = if ([string]::IsNullOrWhiteSpace($alert.Username)) { $null } else { $alert.Username }
                $ipAddress = if ([string]::IsNullOrWhiteSpace($alert.IPAddress)) { $null } else { $alert.IPAddress }
                $validationError = if ([string]::IsNullOrWhiteSpace($alert.ValidationError)) { $null } else { $alert.ValidationError }

                [PSCustomObject][ordered]@{
                    RuleName           = $alert.RuleName
                    Severity           = $alert.Severity
                    IPAddress          = $ipAddress
                    Username           = $username
                    FirstSeen          = $firstSeen
                    LastSeen           = $lastSeen
                    Evidence           = [object[]]$evidenceLines
                    UniqueAccountCount = if ($null -eq $alert.UniqueAccountCount) { $null } else { [int]$alert.UniqueAccountCount }
                    LineNumber         = if ($null -eq $alert.LineNumber) { $null } else { [int]$alert.LineNumber }
                    ValidationError    = $validationError
                }
            }
        )
        $jsonContent = ConvertTo-Json -InputObject ([object[]]$jsonAlerts) -Depth 6
        if ($jsonAlerts.Count -eq 0) {
            $jsonContent = "[]"
        }
        Set-Content -LiteralPath $temporaryPath -Value $jsonContent -Encoding UTF8 -ErrorAction Stop
        Move-Item -LiteralPath $temporaryPath -Destination $Path -Force -ErrorAction Stop
    }
    catch {
        $exportError = $_.Exception.Message
        $cleanupErrors = @()
        foreach ($cleanupPath in @($temporaryPath, $Path)) {
            if (Test-Path -LiteralPath $cleanupPath -PathType Leaf) {
                try {
                    Remove-Item -LiteralPath $cleanupPath -ErrorAction Stop
                }
                catch {
                    $cleanupErrors += $_.Exception.Message
                }
            }
        }

        $errorMessage = "Unable to export advanced alerts JSON to '$Path': $exportError"
        if ($cleanupErrors.Count -gt 0) {
            $errorMessage += "; unable to remove incomplete or stale JSON report: $($cleanupErrors -join '; ')"
        }
        throw $errorMessage
    }
}

try {
    if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $outputDirectory -Force -ErrorAction Stop | Out-Null
    }

    Write-AnalysisLog -Level INFO -Message "Analysis started."
    $detectionRules = Import-DetectionConfiguration -Path $detectionRulesPath
    $logLines = @(Read-SecurityLog -Path $LogPath)
    Write-AnalysisLog -Level INFO -Message "Security log loaded successfully."
    Write-AnalysisLog -Level INFO -Message "Processed $($logLines.Count) log lines."
    Show-SecurityLogAnalysis -Lines $logLines

    $loginEvents = @(
        for ($lineIndex = 0; $lineIndex -lt $logLines.Count; $lineIndex++) {
            ConvertTo-LoginEvent -RawLine $logLines[$lineIndex] -LineNumber ($lineIndex + 1)
        }
    )
    $validLoginEventCount = @($loginEvents | Where-Object { $_.IsValid }).Count
    $invalidLoginEventCount = @($loginEvents | Where-Object { -not $_.IsValid }).Count
    Write-AnalysisLog -Level INFO -Message "Login events: $validLoginEventCount valid, $invalidLoginEventCount invalid."

    $possibleAccountCompromiseAlerts = @(
        Find-PossibleAccountCompromise `
            -LoginEvents $loginEvents `
            -MinimumFailures $detectionRules.AccountCompromiseMinFailures `
            -WindowMinutes $detectionRules.AccountCompromiseWindowMinutes
    )
    foreach ($alert in $possibleAccountCompromiseAlerts) {
        Write-Host "[$($alert.Severity)] $($alert.RuleName) | Username: $($alert.Username) | IP: $($alert.IPAddress) | FirstSeen: $($alert.FirstSeen.ToString('yyyy-MM-dd HH:mm:ss')) | LastSeen: $($alert.LastSeen.ToString('yyyy-MM-dd HH:mm:ss'))"
        foreach ($evidenceEvent in $alert.Evidence) {
            Write-Host "  Evidence: $($evidenceEvent.RawLine)"
        }
    }

    $possiblePasswordSprayAlerts = @(
        Find-PossiblePasswordSpray `
            -LoginEvents $loginEvents `
            -MinimumUniqueAccounts $detectionRules.PasswordSprayMinUniqueAccounts `
            -WindowMinutes $detectionRules.PasswordSprayWindowMinutes
    )
    foreach ($alert in $possiblePasswordSprayAlerts) {
        Write-Host "[$($alert.Severity)] $($alert.RuleName) | IP: $($alert.IPAddress) | Unique accounts: $($alert.UniqueAccountCount) | FirstSeen: $($alert.FirstSeen.ToString('yyyy-MM-dd HH:mm:ss')) | LastSeen: $($alert.LastSeen.ToString('yyyy-MM-dd HH:mm:ss'))"
        foreach ($evidenceEvent in $alert.Evidence) {
            Write-Host "  Evidence: $($evidenceEvent.RawLine)"
        }
    }

    $invalidLogEntryAlerts = @(Find-InvalidLogEntries -LoginEvents $loginEvents)
    foreach ($alert in $invalidLogEntryAlerts) {
        $usernameDisplay = if ([string]::IsNullOrWhiteSpace($alert.Username)) { "<missing>" } else { $alert.Username }
        $ipAddressDisplay = if ([string]::IsNullOrWhiteSpace($alert.IPAddress)) { "<missing>" } else { $alert.IPAddress }
        $validationErrorDisplay = if ([string]::IsNullOrWhiteSpace($alert.ValidationError)) { "<missing>" } else { $alert.ValidationError }
        $evidenceDisplay = if ($null -eq $alert.Evidence) { "<missing>" } else { $alert.Evidence }
        Write-Host "[$($alert.Severity)] $($alert.RuleName) | LineNumber: $($alert.LineNumber) | Username: $usernameDisplay | IP: $ipAddressDisplay | ValidationError: $validationErrorDisplay"
        Write-Host "  Evidence: $evidenceDisplay"
    }

    $advancedAlerts = @(
        $possibleAccountCompromiseAlerts +
        $possiblePasswordSprayAlerts +
        $invalidLogEntryAlerts
    )
    Export-AdvancedAlerts -Alerts $advancedAlerts -Path $advancedAlertReportPath
    Write-AnalysisLog -Level INFO -Message "Exported advanced alerts to $advancedAlertReportPath."
    Write-AnalysisLog -Level INFO -Message "Total advanced alerts: $($advancedAlerts.Count)."
    Export-AdvancedAlertsJson -Alerts $advancedAlerts -Path $advancedAlertJsonReportPath
    Write-AnalysisLog -Level INFO -Message "Exported advanced alerts JSON to $advancedAlertJsonReportPath."

    $failedLoginEvents = @(
        $loginEvents |
            Where-Object { $_.EventType -eq "Login failed" } |
            Select-Object -ExpandProperty RawLine
    )
    $failedLoginIpAddresses = @(Get-FailedLoginIpAddresses -Events $loginEvents)

    Write-Host "Failed login IP addresses:"
    foreach ($ipAddress in $failedLoginIpAddresses) {
        Write-Host $ipAddress
    }

    Write-Host "Total failed login events: $($failedLoginEvents.Count)"
    Write-Host "Failed login attempts by IP:"
    $failedLoginIpGroups = @($failedLoginIpAddresses | Group-Object | Sort-Object Count -Descending)
    $failedLoginIpResults = @(
        foreach ($ipGroup in $failedLoginIpGroups) {
            $detectionStatus = if ($ipGroup.Count -ge $detectionRules.BasicFailedLoginThreshold) { "WARNING" } else { "INFO" }
            [PSCustomObject][ordered]@{
                IPAddress    = $ipGroup.Name
                FailedLogins = $ipGroup.Count
                Status       = $detectionStatus
            }
        }
    )

    foreach ($ipResult in $failedLoginIpResults) {
        Write-Host "$($ipResult.IPAddress) | Failed logins: $($ipResult.FailedLogins) | Status: $($ipResult.Status)"
        if ($ipResult.Status -eq "WARNING") {
            Write-AnalysisLog -Level WARNING -Message "Detected anomaly: IP $($ipResult.IPAddress) had $($ipResult.FailedLogins) failed login attempts."
        }
    }

    Export-FailedLoginEvents -Events $failedLoginEvents -Path $failedLoginReportPath
    Write-AnalysisLog -Level INFO -Message "Exported failed login events to $failedLoginReportPath."
    Export-SecurityReport -Results $failedLoginIpResults -Path $securityReportPath
    Write-AnalysisLog -Level INFO -Message "Exported security report to $securityReportPath."

    Write-AnalysisLog -Level INFO -Message "Analysis completed."
}
catch {
    $errorMessage = $_.Exception.Message
    $reportCleanupErrors = @()
    foreach ($reportPath in @($securityReportPath, $advancedAlertReportPath, $advancedAlertJsonReportPath, $failedLoginReportPath)) {
        try {
            if (Test-Path -LiteralPath $reportPath -PathType Leaf -ErrorAction Stop) {
                Remove-Item -LiteralPath $reportPath -ErrorAction Stop
            }
        }
        catch {
            $reportCleanupErrors += "'$reportPath': $($_.Exception.Message)"
        }
    }

    if ($reportCleanupErrors.Count -gt 0) {
        $errorMessage = "$errorMessage; unable to remove generated reports: $($reportCleanupErrors -join '; ')"
    }

    $loggingError = $null

    try {
        Write-AnalysisLog -Level ERROR -Message "Analysis failed: $errorMessage"
    }
    catch {
        $loggingError = $_.Exception.Message
    }

    Write-Error $errorMessage
    if ($loggingError) {
        Write-Error $loggingError
    }

    exit 1
}
