$projectRoot = Split-Path -Parent $PSScriptRoot
$logPath = Join-Path $projectRoot "input/security.log"
$outputDirectory = Join-Path $projectRoot "output"
$analysisLogPath = Join-Path $outputDirectory "analysis.log"
$failedLoginReportPath = Join-Path $outputDirectory "failed_logins.log"
$securityReportPath = Join-Path $outputDirectory "security_report.csv"

function Read-SecurityLog {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Log file not found: $Path"
    }

    Get-Content -LiteralPath $Path -ErrorAction Stop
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
        if ($line -match 'Login failed|Unauthorized access|Permission denied') {
            $classification = "WARNING"
        }
        elseif ($line -match 'Connection refused') {
            $classification = "ERROR"
        }
        elseif ($line -match 'Login successful|File accessed') {
            $classification = "INFO"
        }
        else {
            $classification = "UNKNOWN"
        }

        Write-Host "[$classification] $line"
    }
}

function Get-FailedLoginIpAddresses {
    param([string[]]$Lines)

    $octetPattern = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
    $ipPattern = "(?:^|\s)ip=(?<ip>$octetPattern(?:\.$octetPattern){3})(?=\s|$)"

    foreach ($line in $Lines) {
        if ($line -match 'Login failed' -and $line -match $ipPattern) {
            $Matches['ip']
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
        $exportParameters = @{
            LiteralPath = $Path
            ErrorAction = "Stop"
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $exportParameters.NoTypeInformation = $true
        }

        $Results |
            Select-Object IPAddress, FailedLogins, Status |
            Export-Csv @exportParameters
    }
}

try {
    if (-not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $outputDirectory -Force -ErrorAction Stop | Out-Null
    }

    Write-AnalysisLog -Level INFO -Message "Analysis started."
    $logLines = @(Read-SecurityLog -Path $logPath)
    Write-AnalysisLog -Level INFO -Message "Security log loaded successfully."
    Write-AnalysisLog -Level INFO -Message "Processed $($logLines.Count) log lines."
    Show-SecurityLogAnalysis -Lines $logLines

    $failedLoginEvents = @($logLines | Where-Object { $_ -match 'Login failed' })
    $failedLoginIpAddresses = @(Get-FailedLoginIpAddresses -Lines $logLines)

    Write-Host "Failed login IP addresses:"
    foreach ($ipAddress in $failedLoginIpAddresses) {
        Write-Host $ipAddress
    }

    Write-Host "Total failed login events: $($failedLoginEvents.Count)"
    Write-Host "Failed login attempts by IP:"
    $failedLoginIpGroups = @($failedLoginIpAddresses | Group-Object | Sort-Object Count -Descending)
    $failedLoginIpResults = @(
        foreach ($ipGroup in $failedLoginIpGroups) {
            $detectionStatus = if ($ipGroup.Count -ge 3) { "WARNING" } else { "INFO" }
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
    $reportCleanupError = $null

    if ($errorMessage -like "Log file not found:*") {
        try {
            foreach ($reportPath in @($failedLoginReportPath, $securityReportPath)) {
                if (Test-Path -LiteralPath $reportPath -PathType Leaf) {
                    Remove-Item -LiteralPath $reportPath -ErrorAction Stop
                }
            }
        }
        catch {
            $reportCleanupError = $_.Exception.Message
        }
    }

    if ($reportCleanupError) {
        $errorMessage = "$errorMessage; unable to remove stale reports: $reportCleanupError"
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
