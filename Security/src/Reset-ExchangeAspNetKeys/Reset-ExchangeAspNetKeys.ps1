# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.SYNOPSIS
    Replaces the ASP.NET keys used by the Exchange Server web applications on the local server.
.DESCRIPTION
    Exchange Server web applications (Outlook on the web, EWS, ActiveSync, Autodiscover, OAB, MAPI, RPC,
    PowerShell and the front-end proxies) run as LocalSystem and use machineKey AutoGenerate,IsolateApps.
    ASP.NET derives each application's key from one machine-wide key that it stores in the LSA secret
    'L$ASP.NETAutoGenKeysV44.0.30319.0'. This key never changes by itself, not even with Exchange updates.
    Depending on the Exchange version and update, some Exchange web applications use ASP.NET Data Protection keys
    instead, which are stored as files in the system profile.

    If these keys may have been exposed, this script replaces them:
      1. Lists how every IIS application stores its keys and stops without changes if something is unexpected,
         for example explicit keys in web.config (see -ResetExplicitKeys) or non-Exchange applications that
         share the Data Protection key folder.
      2. Optionally (-BackupOldKeys) saves the old keys in a new folder that only SYSTEM and Administrators can read.
      3. Stops Managed Availability and IIS, deletes the machine-wide key and the Data Protection key files, and
         starts IIS and Managed Availability again, also if a step fails.
      4. Opens the Exchange health check pages, restarts IIS again if a worker process started before the keys
         were deleted, recycles the application pools and verifies that a new machine-wide key was created and
         stays the same.

    No keys are written to web.config. Run the script on every Exchange Mailbox server, one server at a time,
    with the server taken out of client traffic. Users may need to sign in again.

    Exit codes: 0 = done and verified, 1 = failed (also when a run is interrupted after it started to change
    anything), 2 = done but a new key is not created yet (confirm later with -Check), 3 = stopped before any change
    (also after a script update), 4 = -Check found no record of a reset on this server. A run stopped with Ctrl+C
    may end with an exit code set by Windows instead. Run -Check afterwards: it returns 1 for a recorded reset that
    did not complete. A run stopped before the start record was written has not changed active keys, web.config or
    IIS (a backup may already exist); -Check then reports the previous record or none. An interrupted restore is
    not recorded; run it again.
.PARAMETER Scope
    Which keys to replace: All (default), MachineKey (the machine-wide auto-generated key) or DataProtection
    (the ASP.NET Data Protection key files).
.PARAMETER BackupOldKeys
    Saves the old keys so that -RestoreFromBackup can bring them back. The machine-wide key is protected with
    DPAPI (machine scope). Off by default. Delete the backup folder once you no longer need it.
.PARAMETER ResetExplicitKeys
    Sets explicit validationKey/decryptionKey values in the web.config files of Exchange applications back to
    AutoGenerate,IsolateApps, so that those applications also use the new machine-wide key. A copy of every changed
    web.config is always saved in a new folder under -BackupPath. These copies contain the old explicit keys; delete
    the folder once Exchange works. -RestoreFromBackup does not undo this change.
.PARAMETER BackupPath
    Parent folder for backups. Default: <SystemDrive>\ExchangeAspNetKeys\Backup
.PARAMETER StatePath
    Folder for the record of the last reset, used by -Check. Default: <SystemDrive>\ExchangeAspNetKeys\State
.PARAMETER Check
    Reports how the keys are stored and whether the last reset completed. Makes no changes and never updates the
    script (a newer version is only reported). Exit code 4 means that no reset is recorded on this server.
.PARAMETER RestoreFromBackup
    Backup folder created with -BackupOldKeys. Restores the old keys and restarts IIS. The old keys become
    valid again; use this only to roll back. web.config files changed by -ResetExplicitKeys are not restored;
    copies are kept in the backup folder.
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
    PS C:\> .\Reset-ExchangeAspNetKeys.ps1 -BackupOldKeys -ResetExplicitKeys
    Also resets explicit keys in web.config and keeps a backup of the old keys.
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
    [switch]$ResetExplicitKeys,

    [Parameter(Mandatory = $false, ParameterSetName = "Reset")]
    [string]$BackupPath = (Join-Path $env:SystemDrive "ExchangeAspNetKeys\Backup"),

    [Parameter(Mandatory = $false, ParameterSetName = "Reset")]
    [Parameter(Mandatory = $false, ParameterSetName = "Check")]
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
    . $PSScriptRoot\Functions\Invoke-AspNetKeyAction.ps1
    . $PSScriptRoot\..\..\..\Shared\Confirm-Administrator.ps1
    . $PSScriptRoot\..\..\..\Shared\Get-ExSetupFileVersionInfo.ps1
    . $PSScriptRoot\..\..\..\Shared\GenericScriptStartLogging.ps1
    . $PSScriptRoot\..\..\..\Shared\ScriptUpdateFunctions\Test-ScriptVersion.ps1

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

    if (-not (Confirm-Administrator)) {
        Write-Host "The script needs to be executed in elevated mode. Start the PowerShell as an administrator." -ForegroundColor Yellow
        exit 1
    }

    if (-not [System.Environment]::Is64BitProcess) {
        Write-Host "Run this script in 64-bit Windows PowerShell." -ForegroundColor Yellow
        exit 1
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
            throw "This is not an Exchange Mailbox server. There is nothing to do."
        }

        $exchangeBuild = (Get-ExSetupFileVersionInfo).FileVersion
        Write-Host "Server: $env:COMPUTERNAME; Exchange build: $exchangeBuild"
        Add-AspNetLsaSecretType
        $inventory = @(Get-AspNetKeyInventory -ExchangeInstallPath $setup.MsiInstallPath)
        Write-AspNetKeyInventory -Inventory $inventory

        switch ($PSCmdlet.ParameterSetName) {
            "Check" {
                $exitCode = Invoke-AspNetKeyCheck -Inventory $inventory -StatePath $StatePath
            }
            "Restore" {
                $exitCode = Invoke-AspNetKeyRestore -Path $RestoreFromBackup -WarmUpPath $warmUpPath
            }
            default {
                $params = @{
                    Inventory         = $inventory
                    Scope             = $Scope
                    BackupOldKeys     = $BackupOldKeys
                    ResetExplicitKeys = $ResetExplicitKeys
                    BackupPath        = $BackupPath
                    StatePath         = $StatePath
                    ExchangeBuild     = $exchangeBuild
                    ScriptVersion     = $BuildVersion
                    WarmUpPath        = $warmUpPath
                }
                $exitCode = Invoke-AspNetKeyReset @params
            }
        }

        $completed = $true
    } catch {
        Write-Host (Get-ErrorMessageText -ErrorRecord $_) -ForegroundColor Red
        Write-Verbose $_.ScriptStackTrace
        $exitCode = 1
    } finally {
        if (-not $completed -and $Script:AspNetKeyChangeStarted -and $exitCode -ne 1) {
            Write-Host "The run was interrupted after keys or web.config files may have been changed. Make sure IIS and Managed Availability are running, then run the reset (or restore) again." -ForegroundColor Red
            $exitCode = 1
        }

        if ($haveMutex) {
            $mutex.ReleaseMutex()
        }

        $mutex.Dispose()
        Write-Host "Finished with exit code $exitCode. Debug log: $($Script:DebugLogger.FullPath)"
        try {
            # The logger may have moved to a new file.
            Protect-RestrictedFile -Path $Script:DebugLogger.FullPath
        } catch {
            Write-Host "Could not restrict access to the debug log '$($Script:DebugLogger.FullPath)'." -ForegroundColor Yellow
        }

        exit $exitCode
    }
}
