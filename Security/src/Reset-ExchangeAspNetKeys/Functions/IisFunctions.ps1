# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\ManagedAvailabilityFunctions.ps1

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

<#
.DESCRIPTION
    Like Get-IisServiceStateText, but never throws, for use in error messages.
#>
function Get-IisServiceStateTextSafe {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    try {
        return (Get-IisServiceStateText)
    } catch {
        return "state unknown"
    }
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
    $output = & IISReset.exe /stop 2>&1 | Out-String
    Write-Verbose ("IISReset /stop output: {0}" -f ($output.Trim() -replace '\s+', ' '))
    while ($timer.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        if ((Get-Service -Name "W3SVC").Status -eq "Stopped" -and
            @(Get-W3wpProcess).Count -eq 0) {
            Write-Host ("IIS stopped after {0:N1} s. {1}; no w3wp.exe running." -f $timer.Elapsed.TotalSeconds, (Get-IisServiceStateText)) -ForegroundColor Green
            return
        }

        Start-Sleep -Seconds 2
    }

    throw "IIS did not stop within $TimeoutSeconds seconds ($(Get-IisServiceStateTextSafe); w3wp count $(@(Get-W3wpProcess).Count))."
}

function Invoke-IisStart {
    [CmdletBinding()]
    param()

    Write-Host "Starting IIS..."
    $timer = [System.Diagnostics.Stopwatch]::StartNew()
    $output = & IISReset.exe /start 2>&1 | Out-String
    Write-Verbose ("IISReset /start output: {0}" -f ($output.Trim() -replace '\s+', ' '))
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
    $failedServices = New-Object System.Collections.Generic.List[string]
    try {
        Suspend-ManagedAvailability -Name $managedAvailability
        Invoke-IisStop
        & $ScriptBlock
    } catch {
        $failure = $_
    } finally {
        try {
            # A service whose state cannot be read counts as stopped, so that IIS is started in any case.
            $startRequired = $false
            foreach ($serviceName in "WAS", "W3SVC") {
                if ($initialState[$serviceName] -eq "Running") {
                    $status = $null
                    try {
                        $status = [string](Get-Service -Name $serviceName -ErrorAction Stop).Status
                    } catch {
                        # Logging can fail (for example a full debug log disk); that must not skip starting IIS.
                        try {
                            Write-Verbose "The state of $serviceName could not be read: $($_.Exception.GetType().Name)"
                        } catch {
                            $null = $_.Exception
                        }
                    }

                    if ($status -ne "Running") {
                        $startRequired = $true
                    }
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
                                try {
                                    Write-Verbose "Start-Service $serviceName failed: $($_.Exception.GetType().Name)"
                                } catch {
                                    $null = $_.Exception
                                }
                            }
                        }
                    }
                }
            }

            foreach ($serviceName in "WAS", "W3SVC") {
                if ($initialState[$serviceName] -eq "Running" -and
                    (Get-Service -Name $serviceName).Status -ne "Running") {
                    $problems.Add("$serviceName could not be started again. Start IIS with: IISReset /start")
                    $failedServices.Add($serviceName)
                }
            }
        } catch {
            $problems.Add("The state of IIS could not be checked ($(Get-SafeErrorText -ErrorRecord $_)). Make sure IIS is running: IISReset /start")
            $failedServices.Add("IIS")
        } finally {
            foreach ($message in @(Resume-ManagedAvailability -Name $managedAvailability)) {
                $problems.Add($message)
                $failedServices.Add($message.Split(" ")[0])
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
        throw "Services that were running before could not be started again: $($failedServices -join ', '). IIS: $(Get-IisServiceStateTextSafe)."
    }
}
<#
.DESCRIPTION
    Adds a type that requests a page on the local server and returns the HTTP status code. Used when curl.exe is not
    available (Windows Server 2016 and earlier). All settings belong to this request only: certificate errors are
    accepted only because it goes to a loopback address (the Exchange certificate is not issued to "localhost"), it
    does not follow redirects or use a proxy, and TLS 1.2 is added when the process limits the protocols without it.
    The type name carries a version: a type cannot be replaced in a running session.
#>
function Add-LoopbackRequestType {
    [CmdletBinding()]
    param()

    if ($null -ne ("CssExchange.AspNetKeys.LoopbackRequestV2" -as [type])) {
        return
    }

    # In PowerShell 7 the default references already include HttpClient; naming one would replace them.
    $referencedAssemblies = @()
    if ($PSVersionTable.PSEdition -ne "Core") {
        $referencedAssemblies = @("System.Net.Http")
    }

    Add-Type -ReferencedAssemblies $referencedAssemblies -TypeDefinition @"
using System;
using System.Net.Http;
using System.Security.Authentication;

namespace CssExchange.AspNetKeys
{
    public static class LoopbackRequestV2
    {
        // protocols: the SecurityProtocol setting of the process on .NET Framework; 0 lets Windows choose.
        public static int GetStatusCode(string url, int timeoutMilliseconds, int protocols)
        {
            Uri uri = new Uri(url);
            if (!uri.IsLoopback)
            {
                throw new ArgumentException("Only loopback addresses are allowed.");
            }

            HttpClientHandler handler = new HttpClientHandler();
            handler.AllowAutoRedirect = false;
            handler.UseProxy = false;
            handler.ServerCertificateCustomValidationCallback = delegate { return true; };
            if (protocols != 0)
            {
                // TLS 1.0, 1.1, 1.2 and 1.3 only: the handler refuses SSL 2.0 and 3.0, which Windows PowerShell 5.1
                // includes by default.
                const int TlsVersions = 0xC0 | 0x300 | 0xC00 | 0x3000;
                handler.SslProtocols = (SslProtocols)((protocols & TlsVersions) | (int)SslProtocols.Tls12);
            }

            using (HttpClient client = new HttpClient(handler))
            {
                client.Timeout = TimeSpan.FromMilliseconds(timeoutMilliseconds);
                using (HttpResponseMessage response = client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult())
                {
                    return (int)response.StatusCode;
                }
            }
        }
    }
}
"@
}

<#
.DESCRIPTION
    True if the health check pages can be requested after the change: curl.exe exists, or the built-in request type
    compiles. Called before the first change, so that a missing .NET feature cannot stop a run after the keys are gone.
#>
function Test-IisWarmUpAvailable {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($null -ne (Get-Command -Name curl.exe -ErrorAction SilentlyContinue)) {
        return $true
    }

    try {
        Add-LoopbackRequestType -ErrorAction Stop
        return $true
    } catch {
        Write-Verbose "The built-in web request could not be prepared: $($_.Exception.GetType().Name)"
        return $false
    }
}

<#
.DESCRIPTION
    Requests one page on the local server. Returns the HTTP status code as text, or a description of why no response
    was received. Retry is $true if the connection was refused or reset, which happens while an application pool is
    still starting after IIS started.
#>
function Get-IisWarmUpStatus {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url,

        [object]$Curl,

        [int]$Protocols
    )

    $retry = $false
    try {
        if ($null -ne $Curl) {
            # -q (first) ignores a curl configuration file; no proxy for the local server.
            # cspell:ignore noproxy
            $code = & $Curl.Source -q -sk --noproxy "*" -m 90 -o NUL -w "%{http_code}" $Url
            # 000 means that no HTTP response was received; the curl exit code says why.
            $curlExit = $LASTEXITCODE
            if ($code -eq "000" -and $curlExit -ne 0) {
                $reason = @{ 6 = "host not resolved"; 7 = "could not connect"; 28 = "timed out"; 35 = "TLS handshake failed"; 52 = "empty reply"; 56 = "connection reset" }[$curlExit]
                $code = "000 (curl exit code $curlExit$(if ($reason) { ": $reason" }))"
                $retry = $curlExit -in 7, 52, 56
            }
        } else {
            $code = [string][CssExchange.AspNetKeys.LoopbackRequestV2]::GetStatusCode($Url, 90000, $Protocols)
        }
    } catch {
        $baseException = $_.Exception.GetBaseException()
        $code = "error: $($baseException.GetType().Name)"
        $retry = $baseException -is [System.Net.Sockets.SocketException] -or $baseException -is [System.IO.IOException]
    }

    return [PSCustomObject]@{ Code = [string]$code; Retry = $retry }
}

<#
.DESCRIPTION
    Returns $true if the server is in maintenance mode: a requester (for example Maintenance, or Functional during
    setup) has set the ServerWideOffline component to Inactive. Read from the local copy of the component states in
    the registry, so that the Exchange Management Shell is not needed. Each value is "<version>:<state>:<time>",
    and state 0 means Inactive.
#>
function Test-ExchangeServerWideOffline {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $states = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\ServerComponentStates\ServerWideOffline" -ErrorAction SilentlyContinue
    if ($null -eq $states) {
        return $false
    }

    foreach ($value in @($states.PSObject.Properties | Where-Object { $_.Name -notlike "PS*" })) {
        $parts = ([string]$value.Value).Split(":")
        if ($parts.Count -ge 2 -and $parts[1] -eq "0") {
            Write-Verbose "ServerWideOffline is Inactive (requester $($value.Name))."
            return $true
        }
    }

    return $false
}

<#
.DESCRIPTION
    Requests health check pages on the local server so that the Exchange applications start and load their keys.
    In maintenance mode (ServerWideOffline Inactive) Exchange resets the connection for health check pages on
    purpose, so the application itself is requested instead, and any HTTP answer below 500 counts. The same fallback
    is used when a health check page is reset outside maintenance mode. A request whose connection is refused or reset
    is repeated, because application pools can take minutes to start on a busy server. RetrySeconds limits the time
    for repeated requests in one call, for all pages together.
#>
function Invoke-IisWarmUp {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$Path,

        [int]$RetrySeconds = 120,

        [int]$RetryDelaySeconds = 5
    )

    $offline = Test-ExchangeServerWideOffline
    if ($offline) {
        Write-Host "This server is in maintenance mode (ServerWideOffline is Inactive). Exchange refuses its health check pages then, so the Exchange applications are opened directly."
    } else {
        Write-Host "Opening Exchange health check pages..."
    }

    $curl = Get-Command -Name curl.exe -ErrorAction SilentlyContinue
    $protocols = 0
    if ($null -eq $curl) {
        Add-LoopbackRequestType
        # PowerShell 7 (.NET) does not apply this setting to HttpClient.
        if ($PSVersionTable.PSEdition -ne "Core") {
            $protocols = [int][System.Net.ServicePointManager]::SecurityProtocol
        }
    }

    $failed = 0
    $openedApplication = $false
    $retryTimer = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($item in $Path) {
        # For example /owa/healthcheck.htm -> /owa/; an authentication answer (401) or redirect (302) also shows that
        # the application started.
        $applicationUrl = "https://localhost" + ($item -replace "healthcheck\.htm$", "")
        $url = if ($offline) { $applicationUrl } else { "https://localhost$item" }
        $timer = [System.Diagnostics.Stopwatch]::StartNew()
        $attempts = 0
        $answered = $false
        while ($true) {
            $attempts++
            $result = Get-IisWarmUpStatus -Url $url -Curl $curl -Protocols $protocols
            if ($offline -and $result.Code -match "^[1-4]\d\d$") {
                $answered = $true
            } elseif (-not $offline -and $result.Code -eq "200") {
                $answered = $true
            } elseif (-not $offline -and $result.Retry) {
                $applicationResult = Get-IisWarmUpStatus -Url $applicationUrl -Curl $curl -Protocols $protocols
                if ($applicationResult.Code -match "^[1-4]\d\d$") {
                    Write-Verbose ("{0} was reset, but the application answered {1}." -f $item, $applicationResult.Code)
                    $result = $applicationResult
                    $answered = $true
                }
            }

            if ($answered -or -not $result.Retry -or $retryTimer.Elapsed.TotalSeconds -ge $RetrySeconds) {
                break
            }

            Write-Verbose ("{0} returned {1}; trying again ({2:N0} s)" -f $item, $result.Code, $timer.Elapsed.TotalSeconds)
            Start-Sleep -Seconds $RetryDelaySeconds
        }

        $code = $result.Code
        if ($attempts -gt 1) {
            $code = "$code after $attempts attempts"
        }

        if (-not $answered) {
            $failed++
            Write-Warning ("{0} returned {1} ({2:N1} s)" -f $item, $code, $timer.Elapsed.TotalSeconds)
        } else {
            if ($result.Code -ne "200") {
                $openedApplication = $true
            }

            Write-Verbose ("{0} answered {1} ({2:N1} s)" -f $item, $code, $timer.Elapsed.TotalSeconds)
        }
    }

    if ($failed -eq 0) {
        if ($openedApplication) {
            Write-Host "All $($Path.Count) Exchange applications answered." -ForegroundColor Green
        } else {
            Write-Host "All $($Path.Count) health check pages returned 200." -ForegroundColor Green
        }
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
