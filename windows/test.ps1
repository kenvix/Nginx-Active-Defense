#requires -Version 7.3
#requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$Msi
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Diagnostics.Process]::GetCurrentProcess().PriorityClass = 'Idle'
$PSNativeCommandUseErrorActionPreference = $false

$serviceName = 'NginxActiveDefense'
$serviceAccount = 'NT AUTHORITY\NetworkService'
$healthUri = 'http://127.0.0.1:18080'
$resolvedMsi = (Resolve-Path -LiteralPath $Msi).Path
$msiexecPath = Join-Path -Path $env:WINDIR -ChildPath 'System32\msiexec.exe'
$runId = Get-Date -Format 'yyyyMMdd-HHmmss'
$installLog = Join-Path -Path $env:TEMP -ChildPath "NginxActiveDefense-install-$runId.log"
$uninstallLog = Join-Path -Path $env:TEMP -ChildPath "NginxActiveDefense-uninstall-$runId.log"

function Get-InstalledService {
    Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'" -ErrorAction Stop
}

function Wait-ForServiceState {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Running', 'Stopped')]
        [string]$State,
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds = 30
    )

    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    while ($stopwatch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $service = Get-InstalledService
        if ($null -ne $service -and $service.State -ieq $State) {
            return $service
        }
        Start-Sleep -Seconds 1
    }

    $service = Get-InstalledService
    $actualState = if ($null -eq $service) { 'absent' } else { $service.State }
    throw "Service '$serviceName' did not reach state '$State' within $TimeoutSeconds seconds. Current state: '$actualState'."
}

function Wait-ForServiceAbsent {
    param(
        [Parameter(Mandatory = $false)]
        [ValidateRange(1, 300)]
        [int]$TimeoutSeconds = 30
    )

    $stopwatch = [Diagnostics.Stopwatch]::StartNew()
    while ($stopwatch.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        if ($null -eq (Get-InstalledService)) {
            return
        }
        Start-Sleep -Seconds 1
    }

    throw "Service '$serviceName' is still present after uninstall."
}

function Assert-ServiceConfiguration {
    $service = Wait-ForServiceState -State 'Running'
    if ($service.StartMode -ine 'Auto') {
        throw "Service '$serviceName' has StartMode '$($service.StartMode)'; expected 'Auto'."
    }
    if ($service.StartName -ine $serviceAccount) {
        throw "Service '$serviceName' runs as '$($service.StartName)'; expected '$serviceAccount'."
    }
    return $service
}

function Assert-HealthEndpoint {
    $response = Invoke-WebRequest -Uri $healthUri -NoProxy -Method Get -TimeoutSec 10 -ErrorAction Stop
    if ([int]$response.StatusCode -ne 200) {
        throw "Health endpoint returned HTTP status $($response.StatusCode); expected 200."
    }

    $content = ([string]$response.Content).Trim()
    if ($content -cne 'nginx ready') {
        throw "Health endpoint returned '$content'; expected 'nginx ready'."
    }
}

if ($null -ne (Get-InstalledService)) {
    throw "Service '$serviceName' is already installed. Run this test on a fresh Windows VM."
}

$installAttempted = $false
$testFailure = $null
$cleanupFailure = $null

try {
    $installAttempted = $true
    $installArgs = "/i ""$resolvedMsi"" /qn /norestart /l*v ""$installLog"""
    $installExitCode = (Start-Process -FilePath $msiexecPath -ArgumentList $installArgs -WindowStyle Hidden -Wait -PassThru).ExitCode
    if ($installExitCode -notin @(0, 3010)) {
        throw "MSI installation failed with exit code $installExitCode. Log: $installLog"
    }

    $null = Assert-ServiceConfiguration
    Assert-HealthEndpoint

    Restart-Service -Name $serviceName -ErrorAction Stop
    $null = Assert-ServiceConfiguration
    Assert-HealthEndpoint
}
catch {
    $testFailure = $_
}
finally {
    if ($installAttempted) {
        try {
            $uninstallArgs = "/x ""$resolvedMsi"" /qn /norestart /l*v ""$uninstallLog"""
            $uninstallExitCode = (Start-Process -FilePath $msiexecPath -ArgumentList $uninstallArgs -WindowStyle Hidden -Wait -PassThru).ExitCode
            if ($uninstallExitCode -notin @(0, 1605, 1614, 3010)) {
                throw "MSI uninstall failed with exit code $uninstallExitCode. Log: $uninstallLog"
            }
            Wait-ForServiceAbsent
        }
        catch {
            $cleanupFailure = $_
        }
    }
}

if ($null -ne $testFailure -and $null -ne $cleanupFailure) {
    throw "Installer test failed: $($testFailure.Exception.Message) Cleanup also failed: $($cleanupFailure.Exception.Message)"
}
if ($null -ne $testFailure) {
    throw $testFailure
}
if ($null -ne $cleanupFailure) {
    throw $cleanupFailure
}

Write-Output "Installer test passed. MSI: $resolvedMsi"
Write-Output "Install log: $installLog"
Write-Output "Uninstall log: $uninstallLog"
