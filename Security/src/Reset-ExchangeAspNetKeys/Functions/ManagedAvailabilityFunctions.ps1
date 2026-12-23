# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\ErrorTextFunctions.ps1

$Script:ManagedAvailabilityServiceName = "MSExchangeHM", "MSExchangeHMRecovery"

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
            Write-Warning "$serviceName did not stop ($(Get-SafeErrorText -ErrorRecord $_)). Continuing; a worker process started meanwhile is detected after IIS starts."
        }
    }
}

<#
.DESCRIPTION
    Starts the given Managed Availability services if they are not running. MSExchangeHM can stay in StartPending for
    several minutes on a busy server and then start by itself, so a service that is still starting at the end is only
    a warning. A service that stays stopped is started again up to MaxStartAttempts times. Returns a message for each
    service that is stopped afterwards.
#>
function Resume-ManagedAvailability {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()]
        [string[]]$Name = @(),

        [int]$TimeoutSeconds = 600,

        [int]$PollSeconds = 2,

        [int]$RetryDelaySeconds = 10,

        [int]$MaxStartAttempts = 3
    )

    foreach ($serviceName in $Name) {
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $attempts = 0
        $nextStart = [TimeSpan]::Zero
        $nextNote = [TimeSpan]::FromSeconds(30)
        $lastError = $null
        $status = "unknown"
        try {
            $service = Get-Service -Name $serviceName -ErrorAction Stop
            while ($true) {
                $service.Refresh()
                $status = [string]$service.Status
                if ($status -eq "Running" -or $timer.Elapsed.TotalSeconds -ge $TimeoutSeconds) {
                    break
                }

                # A service that is still stopping cannot be started yet; it is started once it is stopped.
                if ($status -eq "Stopped") {
                    if ($attempts -ge $MaxStartAttempts) {
                        break
                    }

                    if ($timer.Elapsed -ge $nextStart) {
                        $attempts++
                        try {
                            $service.Start()
                        } catch {
                            $lastError = Get-SafeErrorText -ErrorRecord $_
                            # Logging can fail (for example a full debug log disk); that must not end the start attempts.
                            try {
                                Write-Verbose "Starting $serviceName failed (attempt $attempts): $lastError"
                            } catch {
                                $null = $_.Exception
                            }
                        }

                        $nextStart = $timer.Elapsed + [TimeSpan]::FromSeconds($RetryDelaySeconds)
                    }
                } elseif ($status -eq "StartPending" -and $timer.Elapsed -ge $nextNote) {
                    $nextNote = $timer.Elapsed + [TimeSpan]::FromSeconds(30)
                    try {
                        Write-Host ("Managed Availability service {0} is still starting ({1:N0} s)..." -f $serviceName, $timer.Elapsed.TotalSeconds)
                    } catch {
                        $null = $_.Exception
                    }
                }

                Start-Sleep -Seconds $PollSeconds
            }
        } catch {
            $lastError = Get-SafeErrorText -ErrorRecord $_
        }

        if ($status -ne "Running" -and $status -ne "StartPending") {
            $detail = if ($null -ne $lastError) { $lastError } else { "state $status" }
            "$serviceName could not be started again ($detail). Start it with: Start-Service $serviceName"
        }

        # Output can fail (for example a full disk for the debug log); that must not skip the next service.
        try {
            if ($status -eq "Running") {
                if ($attempts -eq 0) {
                    Write-Verbose "Managed Availability service $serviceName is running."
                } else {
                    Write-Host ("Managed Availability service {0} is running again after {1:N1} s." -f $serviceName, $timer.Elapsed.TotalSeconds)
                }
            } elseif ($status -eq "StartPending") {
                Write-Warning ("Managed Availability service {0} is still starting after {1:N0} s. It usually finishes by itself; check it later with: Get-Service {0}" -f $serviceName, $timer.Elapsed.TotalSeconds)
            }
        } catch {
            # Writing anything here could fail the same way.
            $null = $_.Exception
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
