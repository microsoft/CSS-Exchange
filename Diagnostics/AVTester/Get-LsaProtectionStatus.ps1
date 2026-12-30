# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# The registry only shows how LSA protection is configured. Event 12 confirms that it is active since the last restart.
function Get-LsaProtectionStatus {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $runAsPPL = (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue).RunAsPPL
    $startEvent = $null

    try {
        $startEvent = Get-WinEvent -MaxEvents 1 -ErrorAction Stop -FilterHashtable @{
            LogName      = "System"
            ProviderName = "Microsoft-Windows-Wininit"
            Id           = 12
            StartTime    = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
        }
    } catch {
        Write-Verbose "LSA protection event was not found: $_"
    }

    if ($null -ne $startEvent) {
        return "LSA protection is active. LSASS loads only modules with a Microsoft signature, so an unexpected third-party module is unlikely."
    }

    if ($runAsPPL -gt 0) {
        return "LSA protection is configured (RunAsPPL=$runAsPPL), but not confirmed as active. The server may need a restart, or the startup event is no longer in the System log."
    }

    return "LSA protection is not enabled in the registry (RunAsPPL is 0 or not set)."
}
