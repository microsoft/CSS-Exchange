# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.SYNOPSIS
    Replaces the ASP.NET keys used by the Exchange Server web applications on the local server.
.DESCRIPTION
    Exchange Server web applications (Outlook on the web, EWS, ActiveSync, Autodiscover, OAB, MAPI, RPC,
    PowerShell and the front-end proxies) run as LocalSystem and use machineKey AutoGenerate,IsolateApps.
    ASP.NET derives each application's key from one machine-wide key that it stores in the LSA secret
    'L$ASP.NETAutoGenKeysV44.0.30319.0'. Depending on the Exchange version and update, some Exchange web applications use ASP.NET Data Protection keys
    instead, which are stored as files in the system profile.

    If these keys may have been exposed, this script replaces them:
      1. Lists how every IIS application stores its keys and stops without changes if something is unexpected,
         for example explicit keys in web.config or non-Exchange applications that share the Data Protection key
         folder.
      2. Optionally (-BackupOldKeys) saves the old keys in a new folder that only SYSTEM and Administrators can read.
      3. Stops Managed Availability and IIS, deletes the machine-wide key and the Data Protection key files, and
         starts IIS and Managed Availability again, also if a step fails.
      4. Opens the Exchange health check pages, restarts IIS again if a worker process started before the keys
         were deleted, recycles the application pools and verifies that a new machine-wide key was created and
         stays the same.

    No keys are written to web.config. Run the script on every Exchange Mailbox server, one server at a time,
    with the server taken out of client traffic. Users may need to sign in again.

    Exit codes: 0 = done and verified, 1 = failed (also when a run is interrupted after it started to change
    anything), 2 = done but the new Data Protection key is not created yet (not an error: the old keys are
    deleted; confirm later with -Check), 3 = stopped before any change (also -WhatIf, after a script update and
    on a server without the Mailbox role), 4 = -Check found no record of a reset on this server. A run stopped
    with Ctrl+C may end with an exit code set by Windows instead. Run -Check afterwards: it returns 1 for a recorded reset that
    did not complete. A run stopped before the start record was written has not changed active keys or
    IIS (a backup may already exist); -Check then reports the previous record or none. A restore is recorded before
    it changes anything; -Check then returns 1 until the keys are reset again.
.PARAMETER Scope
    Which keys to replace: All (default), MachineKey (the machine-wide auto-generated key) or DataProtection
    (the ASP.NET Data Protection key files).
.PARAMETER BackupOldKeys
    Saves a backup of the existing keys before resetting them, so that -RestoreFromBackup can bring them back.
    This is not a backup-only operation: IIS is restarted and the selected keys are replaced. The machine-wide key
    is protected with DPAPI (machine scope). Off by default. Delete the backup folder once you no longer need it.

.PARAMETER BackupPath
    Parent folder for backups. Default: <SystemDrive>\ExchangeAspNetKeys\Backup
.PARAMETER StatePath
    Folder for the record of the last reset, used by -Check and written by a restore. Use a local folder on each
    server. Default: <SystemDrive>\ExchangeAspNetKeys\State
.PARAMETER Check
    Reports how the keys are stored and whether the last reset completed. Makes no changes and never updates the
    script (a newer version is only reported). Exit code 4 means that no reset is recorded on this server.
.PARAMETER RestoreFromBackup
    Backup folder created with -BackupOldKeys. Restores the old keys and restarts IIS. The old keys become
    valid again; use this only to roll back.
.PARAMETER ScriptUpdateOnly
    This optional parameter allows you to only update the script without performing any other actions.
.PARAMETER SkipVersionCheck
    This optional parameter allows you to skip the automatic version check and script update.
.EXAMPLE
    PS C:\> .\Reset-ExchangeAspNetKeys.ps1 -Check
    Shows how the keys are stored and whether the last reset completed.
.EXAMPLE
    PS C:\> .\Reset-ExchangeAspNetKeys.ps1
    Replaces the machine-wide key and the Data Protection keys in one IIS outage.
.EXAMPLE
    PS C:\> .\Reset-ExchangeAspNetKeys.ps1 -BackupOldKeys
    Replaces the selected keys and keeps a backup of the old keys.
.EXAMPLE
    PS C:\> .\Reset-ExchangeAspNetKeys.ps1 -RestoreFromBackup "C:\ExchangeAspNetKeys\Backup\ExchangeAspNetKeys-EX01-20261211-112136"
    Restores the old keys from a backup.
#>

[CmdletBinding(DefaultParameterSetName = "Reset", SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $false, ParameterSetName = "Reset")]
    [ValidateSet("All", "MachineKey", "DataProtection")]
    [string]$Scope = "All",

    [Parameter(Mandatory = $false, ParameterSetName = "Reset")]
    [switch]$BackupOldKeys,

    [Parameter(Mandatory = $false, ParameterSetName = "Reset")]
    [string]$BackupPath = (Join-Path $env:SystemDrive "ExchangeAspNetKeys\Backup"),

    [Parameter(Mandatory = $false, ParameterSetName = "Reset")]
    [Parameter(Mandatory = $false, ParameterSetName = "Check")]
    [Parameter(Mandatory = $false, ParameterSetName = "Restore")]
    [string]$StatePath = (Join-Path $env:SystemDrive "ExchangeAspNetKeys\State"),

    [Parameter(Mandatory = $true, ParameterSetName = "Check")]
    [switch]$Check,

    [Parameter(Mandatory = $true, ParameterSetName = "Restore")]
    [string]$RestoreFromBackup,

    [Parameter(Mandatory = $true, ParameterSetName = "ScriptUpdateOnly")]
    [switch]$ScriptUpdateOnly,

    [switch]$SkipVersionCheck
)

begin {
    . $PSScriptRoot\Functions\AspNetKeyActionFunctions.ps1
    . $PSScriptRoot\Functions\Test-AspNetKeyAdministrator.ps1
    . $PSScriptRoot\..\..\..\Shared\Get-ExSetupFileVersionInfo.ps1
    . $PSScriptRoot\..\..\..\Shared\GenericScriptStartLogging.ps1
    . $PSScriptRoot\..\..\..\Shared\ScriptUpdateFunctions\Test-ScriptVersion.ps1

    if (-not (Test-AspNetKeyAdministrator)) {
        Write-Host "The script needs to be executed in elevated mode. Start the PowerShell as an administrator." -ForegroundColor Yellow
        exit 1
    }

    # The inventory uses System.Web from the .NET Framework, which PowerShell 7 does not load.
    if (-not [System.Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -eq "Core") {
        Write-Host "Run this script in 64-bit Windows PowerShell (not PowerShell 7)." -ForegroundColor Yellow
        exit 1
    }

    # The debug log lists the configuration and key fingerprints (no key material); only SYSTEM and Administrators may read it.
    try {
        Protect-RestrictedFile -Path $Script:DebugLogger.FullPath
    } catch {
        Write-Verbose "Could not restrict access to the debug log yet: $($_.Exception.GetType().Name)"
    }

    $BuildVersion = ""
    Write-Host ("$($script:MyInvocation.MyCommand.Name) script version $($BuildVersion)") -ForegroundColor Green

    # Not GenericScriptUpdate.ps1: after an update it exits with code 0, which automation would read as "keys replaced".
    if ($ScriptUpdateOnly) {
        switch (Test-ScriptVersion -AutoUpdate -Confirm:$false) {
            ($true) { Write-Host "Script was successfully updated." -ForegroundColor Green; exit 0 }
            ($false) { Write-Host "No update of the script performed." -ForegroundColor Yellow; exit 0 }
            default { Write-Host "Unable to perform ScriptUpdateOnly operation." -ForegroundColor Red; exit 1 }
        }
    }

    # -Check only reports a newer version; it never replaces the script.
    if ((-not $SkipVersionCheck) -and
        (Test-ScriptVersion -AutoUpdate:($PSCmdlet.ParameterSetName -ne "Check") -Confirm:$false)) {
        Write-Host "The script was updated. Nothing was changed. Run it again." -ForegroundColor Yellow
        exit 3
    }

    # .NET resolves relative paths against the process folder, PowerShell against the current location.
    $BackupPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BackupPath)
    $StatePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($StatePath)
    if (-not [string]::IsNullOrEmpty($RestoreFromBackup)) {
        $RestoreFromBackup = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RestoreFromBackup)
    }

    $warmUpPath = @(
        "/owa/healthcheck.htm",
        "/ecp/healthcheck.htm",
        "/ews/healthcheck.htm",
        "/Microsoft-Server-ActiveSync/healthcheck.htm",
        "/autodiscover/healthcheck.htm",
        "/oab/healthcheck.htm",
        "/mapi/healthcheck.htm",
        "/rpc/healthcheck.htm",
        "/powershell/healthcheck.htm"
    )
} end {
    # 3 = stopped before any change. Show-Disclaimer exits directly when the confirmation is declined.
    $exitCode = 3
    # Set by the reset and restore functions just before the first change; an interrupted run is then a failure, not 3.
    $Script:AspNetKeyChangeStarted = $false
    $completed = $false
    # Only one key reset at a time on this server.
    $mutex = New-Object System.Threading.Mutex($false, "Global\ExchangeAspNetKeyReset")
    $haveMutex = $false
    try {
        try {
            $haveMutex = $mutex.WaitOne(0)
        } catch [System.Threading.AbandonedMutexException] {
            $haveMutex = $true
        }

        if (-not $haveMutex) {
            Write-Host "Another run of this script is in progress on this server. Try again when it has finished." -ForegroundColor Red
            $exitCode = 1
            return
        }

        # The debug log lists the configuration and key fingerprints (no key material); only SYSTEM and Administrators may read it.
        Protect-RestrictedFile -Path $Script:DebugLogger.FullPath

        $setup = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup" -ErrorAction SilentlyContinue
        if ($null -eq $setup) {
            throw "Exchange Server is not installed on this computer."
        }

        $roles = @(Get-ChildItem -Path "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15" -ErrorAction SilentlyContinue |
                Where-Object { $_.PSChildName -like "*Role" } |
                ForEach-Object { $_.PSChildName })
        if ($roles -notcontains "MailboxRole") {
            # Management tools and Edge Transport servers have no Exchange web applications: stopped before any change.
            Write-Host "This is not an Exchange Mailbox server. There is nothing to do. Nothing was changed." -ForegroundColor Yellow
            return
        }

        $exchangeBuild = (Get-ExSetupFileVersionInfo).FileVersion
        Write-Host "Server: $env:COMPUTERNAME; Exchange build: $exchangeBuild"
        if ([string]::IsNullOrEmpty($exchangeBuild)) {
            Write-Warning "Could not read the Exchange build from ExSetup.exe. This script is written and tested for Exchange Server Subscription Edition only."
        } elseif (-not (Test-ExchangeServerSeBuild -Build $exchangeBuild)) {
            Write-Warning "This script is written and tested for Exchange Server Subscription Edition only. It is not tested on Exchange build $exchangeBuild. Exchange 2016 and Exchange 2019 are out of support."
        }
        Add-AspNetLsaSecretType
        $inventory = @(Get-AspNetKeyInventory -ExchangeInstallPath $setup.MsiInstallPath)
        Write-AspNetKeyInventory -Inventory $inventory

        switch ($PSCmdlet.ParameterSetName) {
            "Check" {
                $exitCode = Invoke-AspNetKeyCheck -Inventory $inventory -StatePath $StatePath
            }
            "Restore" {
                $exitCode = Invoke-AspNetKeyRestore -Path $RestoreFromBackup -Inventory $inventory -StatePath $StatePath -WarmUpPath $warmUpPath
            }
            default {
                $params = @{
                    Inventory     = $inventory
                    Scope         = $Scope
                    BackupOldKeys = $BackupOldKeys
                    BackupPath    = $BackupPath
                    StatePath     = $StatePath
                    ExchangeBuild = $exchangeBuild
                    ScriptVersion = $BuildVersion
                    WarmUpPath    = $warmUpPath
                }
                $exitCode = Invoke-AspNetKeyReset @params
            }
        }

        $completed = $true
    } catch {
        $message = Get-ErrorMessageText -ErrorRecord $_
        if (-not $Script:AspNetKeyChangeStarted -and $message -notlike "*Nothing was*") {
            $message += " Nothing was changed."
        }

        Write-Host $message -ForegroundColor Red
        Write-Verbose $_.ScriptStackTrace
        $exitCode = 1
    } finally {
        if (-not $completed -and $Script:AspNetKeyChangeStarted -and $exitCode -ne 1) {
            Write-Host "The run was interrupted after keys may have been changed. Make sure IIS and Managed Availability are running, then run the reset (or restore) again." -ForegroundColor Red
            $exitCode = 1
        }

        if ($haveMutex) {
            $mutex.ReleaseMutex()
        }

        $mutex.Dispose()
        Write-Host "Finished with exit code $exitCode. Debug log (only administrators can read it; open it from an elevated session): $($Script:DebugLogger.FullPath)"
        if ($exitCode -eq 1) {
            Write-Host "If you think the script itself caused this failure, please email ExToolsFeedback@microsoft.com and include the debug log." -ForegroundColor Yellow
        } else {
            Write-Host "Do you have feedback regarding the script? Please email ExToolsFeedback@microsoft.com."
        }
        try {
            # The logger may have moved to a new file.
            Protect-RestrictedFile -Path $Script:DebugLogger.FullPath
        } catch {
            Write-Host "Could not restrict access to the debug log '$($Script:DebugLogger.FullPath)'." -ForegroundColor Yellow
        }

        exit $exitCode
    }
}
