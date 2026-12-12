# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

$Script:ManagedAvailabilityServiceName = "MSExchangeHM", "MSExchangeHMRecovery"

function Get-IisServiceState {
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $state = @{}
    foreach ($service in Get-Service -Name "WAS", "W3SVC") {
        $state[$service.Name] = [string]$service.Status
    }

    return $state
}

function Get-IisServiceStateText {
    [CmdletBinding()]
    param()

    return ((Get-Service -Name "WAS", "W3SVC" | ForEach-Object { "{0}={1}" -f $_.Name, $_.Status }) -join ", ")
}

function Get-W3wpProcess {
    [CmdletBinding()]
    param()

    $processes = @(Get-CimInstance -ClassName Win32_Process -Filter "Name='w3wp.exe'" -ErrorAction Stop)
    foreach ($process in $processes) {
        [PSCustomObject]@{
            ProcessId = $process.ProcessId
            AppPool   = [regex]::Match([string]$process.CommandLine, '-ap\s+"([^"]+)"').Groups[1].Value
            Started   = $process.CreationDate
        }
    }
}

<#
.DESCRIPTION
    Stops IIS and waits until W3SVC is stopped and no w3wp.exe process is left. Throws after the timeout.
#>
function Invoke-IisStop {
    [CmdletBinding()]
    param(
        [int]$TimeoutSeconds = 180
    )

    Write-Host "Stopping IIS. Before: $(Get-IisServiceStateText)"
    foreach ($worker in Get-W3wpProcess) {
        Write-Verbose ("Running worker: PID {0}, pool {1}, started {2}" -f $worker.ProcessId, $worker.AppPool, $worker.Started)
    }

    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $output = & iisreset.exe /stop 2>&1 | Out-String
    Write-Verbose ("iisreset /stop output: {0}" -f ($output.Trim() -replace '\s+', ' '))
    while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        if ((Get-Service -Name "W3SVC").Status -eq "Stopped" -and
            @(Get-W3wpProcess).Count -eq 0) {
            Write-Host ("IIS stopped after {0:N1} s. {1}; no w3wp.exe running." -f $timer.Elapsed.TotalSeconds, (Get-IisServiceStateText)) -ForegroundColor Green
            return
        }

        Start-Sleep -Seconds 2
    }

    throw "IIS did not stop within $TimeoutSeconds seconds ($(Get-IisServiceStateText); w3wp count $(@(Get-W3wpProcess).Count))."
}

function Invoke-IisStart {
    [CmdletBinding()]
    param()

    Write-Host "Starting IIS..."
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $output = & iisreset.exe /start 2>&1 | Out-String
    Write-Verbose ("iisreset /start output: {0}" -f ($output.Trim() -replace '\s+', ' '))
    foreach ($serviceName in "WAS", "W3SVC") {
        if ((Get-Service -Name $serviceName).Status -ne "Running") {
            Write-Verbose "$serviceName is not running; starting it."
            Start-Service -Name $serviceName
        }
    }

    Write-Host ("IIS started after {0:N1} s. {1}" -f $timer.Elapsed.TotalSeconds, (Get-IisServiceStateText)) -ForegroundColor Green
}

<#
.DESCRIPTION
    Returns $true if WAS and W3SVC are running.
#>
function Test-IisRunning {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $state = Get-IisServiceState
    return ($state["WAS"] -eq "Running" -and $state["W3SVC"] -eq "Running")
}

<#
.DESCRIPTION
    Returns the names of the Managed Availability services that are running.
#>
function Get-ManagedAvailabilityRunningService {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Get-Service -Name $Script:ManagedAvailabilityServiceName -ErrorAction SilentlyContinue |
        Where-Object { $_.Status -eq "Running" } |
        ForEach-Object { $_.Name }
}

<#
.DESCRIPTION
    Stops the Managed Availability services so that their recovery actions do not start IIS or recycle application
    pools while the keys are changed. A service that does not stop in time is reported and the change continues:
    a worker process started meanwhile is detected by Confirm-NoStaleW3wpProcess, which restarts IIS again.
#>
function Suspend-ManagedAvailability {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [string[]]$Name = @(),

        [int]$TimeoutSeconds = 120
    )

    foreach ($serviceName in $Name) {
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            if ($service.Status -ne "Stopped") {
                if ($service.Status -ne "StopPending") {
                    $service.Stop()
                }

                $service.WaitForStatus("Stopped", [TimeSpan]::FromSeconds($TimeoutSeconds))
            }

            Write-Host ("Managed Availability service {0} stopped after {1:N1} s." -f $serviceName, $timer.Elapsed.TotalSeconds)
        } catch {
            Write-Warning "$serviceName did not stop ($($_.Exception.GetType().Name)). Continuing; a worker process started meanwhile is detected after IIS starts."
        }
    }
}

<#
.DESCRIPTION
    Starts the given Managed Availability services if they are not running. Returns a message for each service that
    is not running afterwards.
#>
function Resume-ManagedAvailability {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()]
        [string[]]$Name = @(),

        [int]$TimeoutSeconds = 120
    )

    foreach ($serviceName in $Name) {
        try {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            if ($service.Status -eq "Running") {
                Write-Verbose "Managed Availability service $serviceName is running."
                continue
            }

            # A service that did not finish stopping cannot be started yet.
            if ($service.Status -eq "StopPending") {
                $service.WaitForStatus("Stopped", [TimeSpan]::FromSeconds($TimeoutSeconds))
                $service.Refresh()
            }

            if ($service.Status -ne "StartPending") {
                $service.Start()
            }

            $service.WaitForStatus("Running", [TimeSpan]::FromSeconds($TimeoutSeconds))
            Write-Host "Managed Availability service $serviceName is running again."
        } catch {
            "$serviceName could not be started again ($($_.Exception.GetType().Name)). Start it with: Start-Service $serviceName"
        }
    }
}

<#
.DESCRIPTION
    Warns about Managed Availability services that are set to start automatically but are not running, for example
    because a previous run of this script was interrupted.
#>
function Write-ManagedAvailabilityState {
    [CmdletBinding()]
    param()

    foreach ($service in @(Get-Service -Name $Script:ManagedAvailabilityServiceName -ErrorAction SilentlyContinue)) {
        if ($service.Status -ne "Running" -and [string]$service.StartType -eq "Automatic") {
            Write-Warning "$($service.Name) is set to start automatically but is $($service.Status). If a run of this script was interrupted, start it with: Start-Service $($service.Name)"
        }
    }
}

<#
.DESCRIPTION
    Stops Managed Availability and IIS, runs the script block and always brings IIS and Managed Availability back
    to the state they had before, also if stopping IIS timed out, the script block failed or IIS could not be
    started. Throws if the script block failed or a service that was running before is not running afterwards.
#>
function Invoke-WithIisStopped {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ScriptBlock]$ScriptBlock
    )

    # Recorded before anything is stopped, so that cleanup restores every service that was running.
    $initialState = Get-IisServiceState
    $managedAvailability = @(Get-ManagedAvailabilityRunningService)
    $failure = $null
    $problems = New-Object System.Collections.Generic.List[string]
    try {
        Suspend-ManagedAvailability -Name $managedAvailability
        Invoke-IisStop
        & $ScriptBlock
    } catch {
        $failure = $_
    } finally {
        try {
            $startRequired = $false
            foreach ($serviceName in "WAS", "W3SVC") {
                if ($initialState[$serviceName] -eq "Running" -and
                    (Get-Service -Name $serviceName).Status -ne "Running") {
                    $startRequired = $true
                }
            }

            if ($startRequired) {
                try {
                    Invoke-IisStart
                } catch {
                    foreach ($serviceName in "WAS", "W3SVC") {
                        if ($initialState[$serviceName] -eq "Running") {
                            try {
                                Start-Service -Name $serviceName -ErrorAction Stop
                            } catch {
                                Write-Verbose "Start-Service $serviceName failed: $($_.Exception.GetType().Name)"
                            }
                        }
                    }
                }
            }

            foreach ($serviceName in "WAS", "W3SVC") {
                if ($initialState[$serviceName] -eq "Running" -and
                    (Get-Service -Name $serviceName).Status -ne "Running") {
                    $problems.Add("$serviceName could not be started again. Start IIS with: iisreset /start")
                }
            }
        } catch {
            $problems.Add("The state of IIS could not be checked ($($_.Exception.GetType().Name)). Make sure IIS is running: iisreset /start")
        } finally {
            foreach ($message in @(Resume-ManagedAvailability -Name $managedAvailability)) {
                $problems.Add($message)
            }
        }
    }

    foreach ($message in $problems) {
        Write-Host $message -ForegroundColor Red
    }

    if ($null -ne $failure) {
        throw $failure
    }

    if ($problems.Count -gt 0) {
        throw "Services that were running before could not be started again ($(Get-IisServiceStateText))."
    }
}
<#
.DESCRIPTION
    Requests health check pages on the local server so that the Exchange applications start and load their keys.
#>
function Invoke-IisWarmUp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Path
    )

    Write-Host "Opening Exchange health check pages..."
    $curl = Get-Command -Name curl.exe -ErrorAction SilentlyContinue
    $failed = 0
    foreach ($item in $Path) {
        $url = "https://localhost$item"
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            if ($null -ne $curl) {
                $code = & $curl.Source -sk -m 90 -o NUL -w "%{http_code}" $url
            } else {
                $code = [string](Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 90).StatusCode
            }
        } catch {
            $code = "error: $($_.Exception.GetType().Name)"
        }

        if ($code -ne "200") {
            $failed++
            Write-Warning ("{0} returned {1} ({2:N1} s)" -f $item, $code, $timer.Elapsed.TotalSeconds)
        } else {
            Write-Verbose ("{0} returned 200 ({1:N1} s)" -f $item, $timer.Elapsed.TotalSeconds)
        }
    }

    if ($failed -eq 0) {
        Write-Host "All $($Path.Count) health check pages returned 200." -ForegroundColor Green
    }
}

<#
.DESCRIPTION
    A worker process that started before the keys were changed, for example because Managed Availability
    started IIS during the outage, can still hold the old keys in memory. If there is one, IIS is restarted again.
#>
function Confirm-NoStaleW3wpProcess {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [DateTime]$ChangedAt,

        [Parameter(Mandatory = $true)]
        [string[]]$WarmUpPath
    )

    $stale = @(Get-W3wpProcess | Where-Object { $_.Started -lt $ChangedAt })
    if ($stale.Count -eq 0) {
        Write-Verbose "All worker processes started after the keys were changed."
        return
    }

    Write-Warning ("{0} worker process(es) started before the keys were changed ({1}). Restarting IIS again." -f $stale.Count, (($stale | ForEach-Object { if ($_.AppPool) { $_.AppPool } else { "PID $($_.ProcessId)" } }) -join ", "))
    Invoke-WithIisStopped -ScriptBlock { }
    Invoke-IisWarmUp -Path $WarmUpPath
}

function Invoke-AppPoolRecycle {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Name
    )

    Import-Module WebAdministration -Verbose:$false
    $recycled = 0
    foreach ($pool in $Name) {
        if ((Get-WebAppPoolState -Name $pool).Value -eq "Started") {
            Restart-WebAppPool -Name $pool
            $recycled++
        }
    }

    Write-Verbose "Recycled $recycled application pool(s)."
}
