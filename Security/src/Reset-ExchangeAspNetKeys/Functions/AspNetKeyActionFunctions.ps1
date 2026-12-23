# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\AspNetKeyInventoryFunctions.ps1
. $PSScriptRoot\AspNetLsaKeyFunctions.ps1
. $PSScriptRoot\DataProtectionKeyFunctions.ps1
. $PSScriptRoot\IisFunctions.ps1
. $PSScriptRoot\RestrictedAccessFunctions.ps1
. $PSScriptRoot\..\..\..\..\Shared\Show-Disclaimer.ps1

$Script:StateFileName = "ExchangeAspNetKeys-LastReset.json"
# Only administrators can change values under HKLM\SOFTWARE.
$Script:OperationRegistryPath = "HKLM:\SOFTWARE\Microsoft\CSS-Exchange\Reset-ExchangeAspNetKeys"

<#
.DESCRIPTION
    The id of the last reset or restore on this server. Every record names its run; -Check uses only the record of
    the last run, whatever -StatePath it was written to.
#>
function Get-AspNetKeyOperationId {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $value = Get-ItemProperty -Path $Script:OperationRegistryPath -Name "LastOperationId" -ErrorAction SilentlyContinue
    if ($null -ne $value) {
        return [string]$value.LastOperationId
    }
}

function Save-AspNetKeyOperationId {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id
    )

    if (-not (Test-Path -Path $Script:OperationRegistryPath)) {
        New-Item -Path $Script:OperationRegistryPath -Force -WhatIf:$false | Out-Null
    }

    Set-ItemProperty -Path $Script:OperationRegistryPath -Name "LastOperationId" -Value $Id -WhatIf:$false
}

<#
.DESCRIPTION
    Combines exit codes: 1 (failed) wins over 3 (stopped, nothing changed), 3 over 2 (pending), 2 over 4 (-Check: no
    reset recorded), 4 over 0.
#>
function Get-CombinedExitCode {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [int[]]$ExitCode
    )

    foreach ($code in 1, 3, 2, 4) {
        if ($ExitCode -contains $code) {
            return $code
        }
    }

    return 0
}

<#
.DESCRIPTION
    True for Exchange Server Subscription Edition (15.2.2562 or later), the only version the script is tested on.
    Exchange 2016 (15.1) and Exchange 2019 (15.2 before 2562) are not blocked; the caller only warns.
#>
function Test-ExchangeServerSeBuild {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [string]$Build
    )

    $version = $null
    if (-not [System.Version]::TryParse($Build, [ref]$version)) {
        return $false
    }

    return $version -ge [System.Version]"15.2.2562"
}

<#
.DESCRIPTION
    Returns the names of the Exchange server roles registered on this server (for example MailboxRole). A registry
    read error is terminating, so it is reported as a failure instead of an empty role list.
#>
function Get-ExchangeServerRole {
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [string]$Path = "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15"
    )

    @(Get-ChildItem -Path $Path -ErrorAction Stop |
            Where-Object { $_.PSChildName -like "*Role" } |
            ForEach-Object { $_.PSChildName })
}

function Save-AspNetKeyJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [object]$InputObject
    )

    # Written to a new file in the same restricted folder, then swapped in one step, so that the previous content stays
    # readable until the new content is complete. The file is always created new (never an existing file or link).
    # File.Replace keeps the permissions of the file it replaces, so an existing file must already be restricted.
    if (Test-Path -LiteralPath $Path) {
        $existing = Get-Item -LiteralPath $Path -Force
        if (($existing.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or
            -not (Test-RestrictedAccess -Path $Path -AllowInherited)) {
            throw "The file '$Path' is a link or can be changed by accounts other than SYSTEM and Administrators, so it was not replaced. Delete it or use another -StatePath, then run the script again."
        }
    }

    $temporary = "{0}.{1}.new" -f $Path, [guid]::NewGuid().ToString("N")
    $json = $InputObject | ConvertTo-Json -Depth 5
    try {
        $stream = [System.IO.File]::Open($temporary, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $bytes = (New-Object System.Text.UTF8Encoding($true)).GetPreamble() + [System.Text.Encoding]::UTF8.GetBytes($json)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally {
            $stream.Dispose()
        }

        if (Test-Path -LiteralPath $Path) {
            [System.IO.File]::Replace($temporary, $Path, [NullString]::Value)
        } else {
            Move-Item -LiteralPath $temporary -Destination $Path -WhatIf:$false
        }
    } catch {
        Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue -WhatIf:$false
        throw
    }
}

<#
.DESCRIPTION
    Returns $true if a record of a reset has the fields that -Check needs for its scope.
#>
function Test-AspNetKeyResetRecord {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [object]$Record
    )

    if ($null -eq $Record) {
        return $false
    }

    $names = @($Record.PSObject.Properties | ForEach-Object { $_.Name })
    $date = [DateTime]::MinValue
    if ([string]$Record.Scope -notin "All", "MachineKey", "DataProtection" -or
        -not [DateTime]::TryParse([string]$Record.ResetUtc, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$date)) {
        return $false
    }

    # Builds before 26.12.12.1002 wrote InProgress (the inverse of Completed).
    if ($names -notcontains "Completed" -and $names -contains "InProgress" -and $Record.InProgress -is [bool]) {
        $Record | Add-Member -NotePropertyName Completed -NotePropertyValue (-not $Record.InProgress)
        $names += "Completed"
    }

    if ($names -notcontains "Completed" -or $Record.Completed -isnot [bool]) {
        return $false
    }

    # Optional; earlier builds did not write them.
    $operationId = [guid]::Empty
    if (($names -contains "ComputerName" -and $Record.ComputerName -isnot [string]) -or
        ($names -contains "Restored" -and $Record.Restored -isnot [bool]) -or
        ($names -contains "OperationId" -and -not [guid]::TryParse([string]$Record.OperationId, [ref]$operationId))) {
        return $false
    }

    if ($Record.Scope -in "All", "MachineKey") {
        # Written by Get-AspNetLsaKeyFingerprint, or null if there was no key before the reset.
        if ($names -notcontains "OldFingerprint" -or
            ($null -ne $Record.OldFingerprint -and [string]$Record.OldFingerprint -notmatch '^[0-9A-F]{16} \(\d+ bytes\)$')) {
            return $false
        }
    }

    if ($Record.Scope -in "All", "DataProtection") {
        if ($names -notcontains "OldDataProtectionKeyIds") {
            return $false
        }

        $id = [guid]::Empty
        foreach ($value in @($Record.OldDataProtectionKeyIds | Where-Object { $null -ne $_ })) {
            if (-not [guid]::TryParse([string]$value, [ref]$id)) {
                return $false
            }
        }
    }

    return $true
}
function Wait-AspNetLsaKey {
    [CmdletBinding()]
    param(
        [int]$TimeoutSeconds = 90
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $fingerprint = Get-AspNetLsaKeyFingerprint
        if ($null -ne $fingerprint) {
            return $fingerprint
        }

        Start-Sleep -Seconds 3
    }

    return $null
}

function Invoke-AspNetKeyCheck {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Inventory,

        [Parameter(Mandatory = $true)]
        [string]$StatePath
    )

    $codes = New-Object System.Collections.Generic.List[int]
    $current = Get-AspNetLsaKeyFingerprint
    if ($null -ne $current) {
        Write-Host "Machine-wide ASP.NET key: present, fingerprint $current"
    } else {
        Write-Host "Machine-wide ASP.NET key: not present (ASP.NET creates it on first use)."
    }

    Write-DataProtectionKeyFileInformation
    Write-ManagedAvailabilityState

    $recordedScope = $null
    $state = $null
    $stateFile = Join-Path $StatePath $Script:StateFileName
    if ((Test-Path -LiteralPath $stateFile) -and
        -not ((Test-TrustedParentFolder -Path $stateFile) -and (Test-RestrictedAccess -Path $StatePath) -and
            (Test-RestrictedAccess -Path $stateFile -AllowInherited))) {
        Write-Host "The record of the last reset '$stateFile' can be changed by accounts other than SYSTEM and Administrators. It was not used." -ForegroundColor Red
        $codes.Add(1)
    } elseif (Test-Path -LiteralPath $stateFile) {
        $state = $null
        try {
            $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        } catch {
            Write-Verbose "The record of the last reset could not be read: $(Get-SafeErrorText -ErrorRecord $_)"
        }

        $fields = if ($null -ne $state) { @($state.PSObject.Properties | ForEach-Object { $_.Name }) } else { @() }
        if ($fields -contains "ComputerName" -and [string]$state.ComputerName -ne $env:COMPUTERNAME) {
            Write-Host "The record of the last reset '$stateFile' was written on another server. Nothing was verified. Use a -StatePath on this server and run the reset again." -ForegroundColor Red
            $codes.Add(1)
            $state = $null
        } elseif (-not (Test-AspNetKeyResetRecord -Record $state)) {
            if ($null -ne $state -and $fields -notcontains "Completed" -and $fields -notcontains "InProgress") {
                # For example a record written by a test build up to 26.12.11.2310, which did not record completion.
                Write-Host "The record of the last reset '$stateFile' does not say whether the reset completed. Nothing was verified. Run the reset again to create a new record." -ForegroundColor Red
            } else {
                Write-Host "The record of the last reset '$stateFile' is not valid. Nothing was verified. Run the reset again to create a new record." -ForegroundColor Red
            }

            $codes.Add(1)
            $state = $null
        } elseif ($fields -notcontains "OperationId") {
            # Written by an earlier build; it may come from another server or another -StatePath.
            Write-Host "The record of the last reset '$stateFile' was written by an earlier build and cannot be matched to the last run on this server. Nothing was verified. Run the reset again to create a new record." -ForegroundColor Red
            $codes.Add(1)
            $state = $null
        } elseif ([string]$state.OperationId -ne (Get-AspNetKeyOperationId)) {
            Write-Host "The record '$stateFile' is not the record of the last reset or restore on this server. Nothing was verified. Run -Check with the -StatePath of the last run, or run the reset again." -ForegroundColor Red
            $codes.Add(1)
            $state = $null
        } elseif ($state.Restored -eq $true) {
            Write-Host "A restore of old keys from a backup was started on $($state.ResetUtc) UTC. The old keys may be valid again; run the reset again to replace them." -ForegroundColor Red
            $codes.Add(1)
            $recordedScope = [string]$state.Scope
            $state = $null
        } elseif (-not $state.Completed) {
            Write-Host "The last reset (started $($state.ResetUtc) UTC, scope $($state.Scope)) did not complete successfully. Run the reset again." -ForegroundColor Red
            $codes.Add(1)
            $recordedScope = [string]$state.Scope
            $state = $null
        } else {
            $recordedScope = [string]$state.Scope
        }
    } elseif (-not [string]::IsNullOrEmpty((Get-AspNetKeyOperationId))) {
        # For example a reset with a custom -StatePath, checked with the default one.
        Write-Host "A reset or restore was recorded on this server, but its record is not in '$stateFile'. Nothing was verified. Run -Check with the -StatePath of that run, or run the reset again." -ForegroundColor Red
        $codes.Add(1)
    } else {
        Write-Warning "No reset is recorded on this server ('$stateFile' does not exist). Nothing was verified."
        $codes.Add(4)
    }

    if ($null -ne $state) {
        if ($state.Scope -in "All", "MachineKey") {
            if ($null -eq $current) {
                Write-Host "Last reset $($state.ResetUtc) UTC: there is no machine-wide key, so the key created by the reset cannot be verified (it was deleted afterwards, or the reset did not record it). Run the reset again." -ForegroundColor Red
                $codes.Add(1)
            } elseif ($current -eq $state.OldFingerprint) {
                Write-Host "Last reset $($state.ResetUtc) UTC: the current machine-wide key is the OLD key again." -ForegroundColor Red
                $codes.Add(1)
            } elseif ([string]::IsNullOrEmpty([string]$state.NewFingerprint)) {
                Write-Host "Last reset $($state.ResetUtc) UTC: the new machine-wide key was not created during the reset, so the current key ($current) cannot be confirmed as the one created after it. Run the reset again." -ForegroundColor Red
                $codes.Add(1)
            } elseif ($current -ne $state.NewFingerprint) {
                Write-Host "Last reset $($state.ResetUtc) UTC: the machine-wide key is not the key this reset created (now $current, created $($state.NewFingerprint)). It was replaced afterwards, possibly with an older key. Run the reset again." -ForegroundColor Red
                $codes.Add(1)
            } else {
                Write-Host "Last reset $($state.ResetUtc) UTC: machine-wide key verified (differs from the replaced key)." -ForegroundColor Green
            }
        }

        if ($state.Scope -in "All", "DataProtection") {
            # Two minutes allow for a small clock correction between the reset and the creation of the key.
            $keyState = Get-DataProtectionKeyResetState -OldId @($state.OldDataProtectionKeyIds) -NotBefore ([DateTimeOffset]::Parse([string]$state.ResetUtc, [Globalization.CultureInfo]::InvariantCulture))
            if ($keyState.Unreadable.Count -gt 0) {
                Write-Host "Last reset $($state.ResetUtc) UTC: the Data Protection key folder contains files that cannot be read ($(($keyState.Unreadable | ForEach-Object { $_.Name }) -join ', ')). Data Protection cannot load its keys while they are there." -ForegroundColor Red
                $codes.Add(1)
            } elseif ($keyState.Old.Count -gt 0) {
                Write-Host "Last reset $($state.ResetUtc) UTC: an OLD Data Protection key is present again (key id $(($keyState.Old | ForEach-Object { $_.Id }) -join ', '))." -ForegroundColor Red
                $codes.Add(1)
            } elseif ($keyState.New.Count -gt 0) {
                Write-Host "Last reset $($state.ResetUtc) UTC: a new, complete Data Protection key record was created (key id $(($keyState.New | ForEach-Object { $_.Id }) -join ', ')); its structure was checked, decryption is not tested." -ForegroundColor Green
            } else {
                Write-Warning "Last reset $($state.ResetUtc) UTC: no new Data Protection key yet (pending). This is not an error: the old keys are deleted. The new key is created the first time an application on this server needs one, for example when an administrator whose mailbox is on this server signs in to EAC."
                $codes.Add(2)
            }
        }
    }

    # Conditions that would stop a reset count only for the scope of the recorded reset. Without a record they are only
    # reported as warnings above.
    if ($recordedScope -in "All", "MachineKey") {
        if (@($Inventory | Where-Object { (Test-AspNetKeyOtherIdentityEntry -Item $_) -or (Test-AspNetKeyExplicitEntry -Item $_) }).Count -gt 0) {
            $codes.Add(3)
        }
    }

    foreach ($message in @(Get-DataProtectionBlocker -Inventory $Inventory)) {
        if ($recordedScope -in "All", "DataProtection") {
            Write-Host $message -ForegroundColor Red
            $codes.Add(3)
        } else {
            Write-Warning $message
        }
    }

    Write-Host "Check mode: no changes made."
    return (Get-CombinedExitCode -ExitCode $codes)
}

function Invoke-AspNetKeyReset {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Inventory,

        [Parameter(Mandatory = $true)]
        [ValidateSet("All", "MachineKey", "DataProtection")]
        [string]$Scope,

        [bool]$BackupOldKeys,

        [Parameter(Mandatory = $true)]
        [string]$BackupPath,

        [Parameter(Mandatory = $true)]
        [string]$StatePath,

        [string]$ExchangeBuild,

        [string]$ScriptVersion,

        [Parameter(Mandatory = $true)]
        [string[]]$WarmUpPath
    )

    $ErrorActionPreference = "Stop"
    $includeMachineKey = $Scope -in "All", "MachineKey"
    $includeDataProtection = $Scope -in "All", "DataProtection"

    # On a server where no Exchange application is configured for Data Protection (for example older Exchange
    # versions), no new key would ever be created and verified, so the Data Protection key files are left alone.
    if ($includeDataProtection -and @($Inventory | Where-Object { $_.Category -eq "DataProtection" }).Count -eq 0) {
        $otherDataProtection = @($Inventory | Where-Object { $_.Category -eq "OtherDataProtection" })
        $exchangeOther = @($otherDataProtection | Where-Object { $_.IsExchange -eq $true })
        if ($exchangeOther.Count -gt 0) {
            Write-Host ("These Exchange applications use Data Protection in a configuration that this script does not support (data protector type, identity or 32-bit pool): {0}. Restore their supported configuration (LocalSystem in a 64-bit pool, Exchange data protector), then run the script again. Nothing was changed." -f (($exchangeOther | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")) -ForegroundColor Red
            return 3
        }

        if ($otherDataProtection.Count -gt 0) {
            Write-Host ("No Exchange application on this server uses Data Protection, but these applications do: {0}. This script does not handle their keys. Use -Scope MachineKey to replace the machine-wide key. Nothing was changed." -f (($otherDataProtection | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")) -ForegroundColor Red
            return 3
        }

        if (-not $includeMachineKey) {
            Write-Host "No Exchange application on this server uses Data Protection. There is nothing to replace. Nothing was changed." -ForegroundColor Yellow
            return 3
        }

        Write-Host "No Exchange application on this server uses Data Protection. Only the machine-wide key is replaced." -ForegroundColor Yellow
        $includeDataProtection = $false
        $Scope = "MachineKey"
    }

    Write-ManagedAvailabilityState

    # Checks that stop the reset before anything is changed.
    if (-not (Test-IisRunning)) {
        Write-Host "IIS is not running ($(Get-IisServiceStateText)). Start it first so that the new keys can be verified. Nothing was changed." -ForegroundColor Red
        return 3
    }

    $explicit = @($Inventory | Where-Object { Test-AspNetKeyExplicitEntry -Item $_ })
    $folderIssue = @(foreach ($folder in @($StatePath) + @(if ($BackupOldKeys) { $BackupPath })) { Get-UntrustedFolderMessage -Path $folder })
    if ($folderIssue.Count -gt 0) {
        Write-Host (($folderIssue -join " ") + " Nothing was changed.") -ForegroundColor Red
        return 3
    }

    $otherIdentity = @($Inventory | Where-Object { Test-AspNetKeyOtherIdentityEntry -Item $_ })
    if ($includeMachineKey -and $otherIdentity.Count -gt 0) {
        Write-Host ("These Exchange applications do not run as LocalSystem in a 64-bit pool, so their auto-generated keys are stored separately and would not be replaced: {0}. Check their supported application pool and identity; if the separate identity is intentional, their keys must be replaced separately. Nothing was changed." -f (($otherIdentity | ForEach-Object { "$($_.Site)$($_.Application) (identity $($_.Identity))" }) -join ", ")) -ForegroundColor Red
        return 3
    }

    # Exchange does not configure explicit keys. The script does not change web.config; such keys are fixed manually.
    if ($includeMachineKey -and $explicit.Count -gt 0) {
        Write-Host ("{0} application(s) have explicit keys in web.config, which this script does not replace: {1}. Set validationKey and decryptionKey of these applications back to AutoGenerate,IsolateApps (the Exchange default), for example in IIS Manager (Machine Key), then run the script again. Nothing was changed." -f $explicit.Count, (($explicit | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")) -ForegroundColor Red
        return 3
    }

    if ($includeDataProtection) {
        $blockers = @(Get-DataProtectionBlocker -Inventory $Inventory)
        if ($blockers.Count -gt 0) {
            foreach ($message in $blockers) {
                Write-Host $message -ForegroundColor Red
            }

            Write-Host "Nothing was changed." -ForegroundColor Red
            return 3
        }
    }

    if (-not (Test-IisWarmUpAvailable)) {
        Write-Host "curl.exe was not found, and the built-in web request used instead could not be prepared (it needs .NET Framework 4.7.2 or later). The health check pages could not be opened after the change. Nothing was changed." -ForegroundColor Red
        return 3
    }

    $params = @{
        Message   = "Display warning about replacing the ASP.NET keys"
        Target    = "IIS will be stopped and started on this server, and the old ASP.NET keys ($Scope) will be deleted." +
        "`r`nUsers may need to sign in again." +
        "`r`nTake the server out of client traffic before you continue." +
        "`r`nDo you want to proceed?"
        Operation = "Replacing the ASP.NET keys of the Exchange web applications"
    }
    Show-Disclaimer @params
    if ($WhatIfPreference) {
        Write-Host "What if: the ASP.NET keys ($Scope) would be replaced and IIS restarted. Nothing was changed."
        return 3
    }

    $before = $null
    if ($includeMachineKey) {
        $before = Get-AspNetLsaKeyFingerprint
    }

    $backupDirectory = $null
    $manifest = $null
    if ($BackupOldKeys) {
        Initialize-RestrictedDirectory -Path $BackupPath
        $backupDirectory = Join-Path $BackupPath ("ExchangeAspNetKeys-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format "yyyyMMdd-HHmmss"))
        Add-RestrictedDirectory -Path $backupDirectory
        $manifest = [ordered]@{
            FormatVersion       = 1
            ScriptVersion       = $ScriptVersion
            ComputerName        = $env:COMPUTERNAME
            CreatedUtc          = (Get-Date).ToUniversalTime().ToString("o")
            ExchangeBuild       = $ExchangeBuild
            Scope               = $Scope
            # Set to $true only when every requested store has been saved; restore refuses an incomplete backup.
            Complete            = $false
            MachineKey          = $null
            DataProtectionFiles = @()
        }

        if ($includeMachineKey) {
            $manifest.MachineKey = Export-AspNetLsaKey
            if ($null -ne $manifest.MachineKey) {
                Write-Host "Backed up the current machine-wide key (fingerprint $($manifest.MachineKey.Fingerprint))." -ForegroundColor Green
            }
        }

        Save-AspNetKeyJson -Path (Join-Path $backupDirectory "manifest.json") -InputObject $manifest
    }

    # Recorded (Completed = $false) before the first change, so that -Check reports an interrupted or failed reset instead of the previous one.
    $oldDataProtectionKeyIds = @()
    if ($includeDataProtection) {
        $oldDataProtectionKeyIds = @(Get-DataProtectionKeyFile | ForEach-Object { (Get-DataProtectionKeyRecord -File $_).Id } | Where-Object { $null -ne $_ })
    }

    Initialize-RestrictedDirectory -Path $StatePath
    $operationId = [guid]::NewGuid().ToString()
    Save-AspNetKeyOperationId -Id $operationId
    Save-AspNetKeyJson -Path (Join-Path $StatePath $Script:StateFileName) -InputObject ([PSCustomObject]@{
            ResetUtc                = (Get-Date).ToUniversalTime().ToString("o")
            OperationId             = $operationId
            ComputerName            = $env:COMPUTERNAME
            Scope                   = $Scope
            Completed               = $false
            OldFingerprint          = $before
            NewFingerprint          = $null
            OldDataProtectionKeyIds = $oldDataProtectionKeyIds
        })
    # From here on an interrupted run counts as a failure (exit 1), matching what -Check reports for this record.
    $Script:AspNetKeyChangeStarted = $true

    $Script:KeyResetChangedAt = $null
    $Script:KeyResetOldDataProtectionKeys = @()
    try {
        Invoke-WithIisStopped -ScriptBlock {
            # The key was read (and saved) while IIS was running; an application could have created it since.
            if ($includeMachineKey) {
                $current = Get-AspNetLsaKeyFingerprint
                $saved = if ($null -ne $manifest -and $null -ne $manifest.MachineKey) { $manifest.MachineKey.Fingerprint } else { $null }
                if ($current -ne $before -or ($BackupOldKeys -and $saved -ne $current)) {
                    throw "The machine-wide key changed while IIS was stopping (before: $(if ($null -ne $before) { $before } else { "none" }), now: $(if ($null -ne $current) { $current } else { "none" })). No key was deleted. Run the script again."
                }
            }

            # Both backups, including the complete manifest, are finished before either store is changed.
            $files = @()
            if ($includeDataProtection) {
                $files = @(Get-DataProtectionKeyFile)
                # A file could have been added since the checks before the confirmation.
                $notKeys = @($files | ForEach-Object { Get-DataProtectionKeyRecord -File $_ } |
                        Where-Object { $_.Type -in "unreadable", "other" -or ($_.Type -eq "key" -and -not $_.Usable -and $_.Reason -ne "expired") })
                if ($notKeys.Count -gt 0 -or @(Get-DataProtectionUnexpectedFile).Count -gt 0) {
                    throw "Files that are not complete Data Protection keys appeared in the key folder after the checks ($((@($notKeys | ForEach-Object { $_.Name }) + @(Get-DataProtectionUnexpectedFile | ForEach-Object { $_.Name })) -join ', ')). No key was deleted. Check them, then run the script again."
                }

                # Restore refuses a key ring with a key id in more than one file, so such a backup could not be used.
                if ($BackupOldKeys) {
                    $duplicateIds = @($files | ForEach-Object { Get-DataProtectionKeyRecord -File $_ } |
                            Where-Object { $_.Type -eq "key" -and $null -ne $_.Id } | Group-Object -Property Id | Where-Object { $_.Count -gt 1 })
                    if ($duplicateIds.Count -gt 0) {
                        throw "The key folder contains the same Data Protection key id in more than one file ($(($duplicateIds | ForEach-Object { $_.Name }) -join ', ')), so the backup could not be restored. No key was deleted. Remove the duplicate file, then run the script again."
                    }
                }

                $Script:KeyResetOldDataProtectionKeys = @(@($oldDataProtectionKeyIds) + @($files | ForEach-Object { (Get-DataProtectionKeyRecord -File $_).Id } | Where-Object { $null -ne $_ }) | Sort-Object -Unique)
                if ($BackupOldKeys -and $files.Count -gt 0) {
                    $dataProtectionBackup = Join-Path $backupDirectory "DataProtection-Keys"
                    New-Item -Path $dataProtectionBackup -ItemType Directory -WhatIf:$false | Out-Null
                    $entries = foreach ($file in $files) {
                        $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
                        $copy = Join-Path $dataProtectionBackup $file.Name
                        Copy-Item -LiteralPath $file.FullName -Destination $copy -WhatIf:$false
                        if ((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -ne $hash) {
                            throw "Backup copy of '$($file.Name)' does not match. No Data Protection key was deleted."
                        }

                        [PSCustomObject]@{ Name = $file.Name; Sha256 = $hash; Length = $file.Length }
                    }

                    $manifest.DataProtectionFiles = @($entries)
                    Save-AspNetKeyJson -Path (Join-Path $backupDirectory "manifest.json") -InputObject $manifest
                    Write-Host "Backed up $($files.Count) Data Protection key file(s)." -ForegroundColor Green
                }
            }

            if ($BackupOldKeys) {
                $manifest.Complete = $true
                Save-AspNetKeyJson -Path (Join-Path $backupDirectory "manifest.json") -InputObject $manifest
            }

            if ($includeMachineKey) {
                Clear-AspNetLsaKey
                Write-Host "Old machine-wide key deleted." -ForegroundColor Green
            }

            if ($includeDataProtection) {
                foreach ($file in $files) {
                    Remove-Item -LiteralPath $file.FullName -Force -WhatIf:$false
                }

                if (@(Get-DataProtectionKeyFile).Count -gt 0 -or @(Get-DataProtectionUnexpectedFile).Count -gt 0) {
                    throw "Data Protection key files are still present after deletion."
                }

                Write-Host "Deleted $($files.Count) Data Protection key file(s)." -ForegroundColor Green
            }

            # Any worker process that started before this point may hold an old key; see Confirm-NoStaleW3wpProcess.
            $Script:KeyResetChangedAt = Get-Date
        }
    } catch {
        Write-Host "Reset failed: $(Get-ErrorMessageText -ErrorRecord $_)" -ForegroundColor Red
        if ($null -ne $backupDirectory) {
            Write-Warning "The backup folder '$backupDirectory' contains the OLD keys. Delete it once it is no longer needed."
        }

        return 1
    }

    Invoke-IisWarmUp -Path $WarmUpPath
    Confirm-NoStaleW3wpProcess -ChangedAt $Script:KeyResetChangedAt -WarmUpPath $WarmUpPath
    $codes = New-Object System.Collections.Generic.List[int]
    $after = $null
    if ($includeMachineKey) {
        $after = Wait-AspNetLsaKey
        if ($null -eq $after) {
            Write-Host "No new machine-wide key was created during the run, so it could not be verified. Make sure the Exchange web applications respond (see any warnings above), then run the reset again." -ForegroundColor Red
            $codes.Add(1)
        } elseif ($after -eq $before) {
            Write-Host "The machine-wide key did not change (fingerprint $after)." -ForegroundColor Red
            $codes.Add(1)
        } else {
            $pools = @($Inventory | Where-Object { $_.Category -eq "MachineKeyLsa" } | ForEach-Object { $_.Pool } | Sort-Object -Unique)
            if ($pools.Count -gt 0) {
                Invoke-AppPoolRecycle -Name $pools
            }

            Invoke-IisWarmUp -Path $WarmUpPath
            $stable = Get-AspNetLsaKeyFingerprint
            if ($stable -ne $after) {
                Write-Host "The machine-wide key changed again after the application pool recycle ($after -> $stable)." -ForegroundColor Red
                $codes.Add(1)
            } else {
                Write-Host "New machine-wide key created and stable after an application pool recycle. Fingerprint: $after (old: $(if ($null -ne $before) { $before } else { "none" }))." -ForegroundColor Green
            }
        }
    }

    if ($includeDataProtection) {
        $keyState = Get-DataProtectionKeyResetState -OldId $Script:KeyResetOldDataProtectionKeys -NotBefore ([DateTimeOffset]$Script:KeyResetChangedAt)
        if ($keyState.Unreadable.Count -gt 0) {
            Write-Host "The Data Protection key folder contains files that cannot be read ($(($keyState.Unreadable | ForEach-Object { $_.Name }) -join ', ')). Data Protection cannot load its keys while they are there." -ForegroundColor Red
            $codes.Add(1)
        } elseif ($keyState.Old.Count -gt 0) {
            Write-Host "An OLD Data Protection key is present again (key id $(($keyState.Old | ForEach-Object { $_.Id }) -join ', '))." -ForegroundColor Red
            $codes.Add(1)
        } elseif ($keyState.New.Count -gt 0) {
            Write-Host "New, complete Data Protection key record created (key id $(($keyState.New | ForEach-Object { $_.Id }) -join ', ')); its structure was checked, decryption is not tested." -ForegroundColor Green
        } else {
            Write-Warning "Old Data Protection keys deleted. A new Data Protection key is created the first time an Exchange application needs one, for example when an administrator whose mailbox is on this server signs in to EAC. This is not an error; run this script with -Check later to confirm."
            $codes.Add(2)
        }
    }

    # Completed is $true only if every check passed or is pending; after a failure -Check keeps reporting it.
    Save-AspNetKeyJson -Path (Join-Path $StatePath $Script:StateFileName) -InputObject ([PSCustomObject]@{
            ResetUtc                = $Script:KeyResetChangedAt.ToUniversalTime().ToString("o")
            OperationId             = $operationId
            ComputerName            = $env:COMPUTERNAME
            Scope                   = $Scope
            Completed               = -not ($codes -contains 1)
            OldFingerprint          = $before
            NewFingerprint          = $after
            OldDataProtectionKeyIds = $Script:KeyResetOldDataProtectionKeys
        })

    if ($null -ne $backupDirectory) {
        Write-Warning "The backup folder '$backupDirectory' contains the OLD keys. After you confirm Exchange works, delete it."
    }

    return (Get-CombinedExitCode -ExitCode $codes)
}

function Invoke-AspNetKeyRestore {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [AllowEmptyCollection()]
        [object[]]$Inventory = @(),

        [Parameter(Mandatory = $true)]
        [string]$StatePath,

        [Parameter(Mandatory = $true)]
        [string[]]$WarmUpPath
    )

    $ErrorActionPreference = "Stop"
    $manifestPath = Join-Path $Path "manifest.json"
    if (-not (Test-Path -LiteralPath $manifestPath)) {
        throw "'$manifestPath' was not found. Specify a backup folder created with -BackupOldKeys."
    }

    # A backup that others could have changed could hold keys that an attacker knows.
    if (-not (Test-TrustedFolderTree -Path $Path)) {
        throw "The backup folder '$Path' or a file in it can be changed by accounts other than SYSTEM and Administrators, or has another owner. Nothing was restored."
    }

    if (-not (Test-IisRunning)) {
        Write-Host "IIS is not running ($(Get-IisServiceStateText)). Start it first. Nothing was restored." -ForegroundColor Red
        return 3
    }

    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if (@($manifest.PSObject.Properties.Name) -notcontains "Complete") {
        throw "This backup was created by an earlier build of this script and does not record whether every key was saved. Nothing was restored."
    }

    if ($manifest.Complete -isnot [bool] -or -not $manifest.Complete) {
        throw "This backup is incomplete: the reset stopped before every key was saved. Nothing was restored."
    }

    if ($manifest.ComputerName -ne $env:COMPUTERNAME) {
        throw "This backup was created on another server. It can only be restored on the server where it was created."
    }

    # Only values that pass a check are shown.
    $created = [DateTime]::MinValue
    $createdText = if ([DateTime]::TryParse([string]$manifest.CreatedUtc, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind, [ref]$created)) { $created.ToUniversalTime().ToString("u") } else { "unknown" }
    $scopeText = if ([string]$manifest.Scope -in "All", "MachineKey", "DataProtection") { $manifest.Scope } else { "unknown" }
    $buildText = if ([string]$manifest.ExchangeBuild -match '^\d+(\.\d+){3}$') { $manifest.ExchangeBuild } else { "unknown" }
    Write-Host "Backup: created $createdText on this server, scope $scopeText, Exchange build $buildText"

    $machineKey = $manifest.MachineKey
    if ($null -ne $machineKey) {
        if ($machineKey.SecretName -ne $Script:AspNetLsaSecretName) {
            throw "The backup manifest has an unexpected value in MachineKey.SecretName. Nothing was restored."
        }

        if ((Get-AspNetLsaBackupFingerprint -Data $machineKey.Data) -ne $machineKey.Fingerprint) {
            throw "The machine-wide key in the backup is damaged or does not match its fingerprint. Nothing was restored."
        }
    }

    $dataProtectionFiles = @($manifest.DataProtectionFiles | Where-Object { $null -ne $_ })
    $dataProtectionBackup = Join-Path $Path "DataProtection-Keys"
    foreach ($entry in $dataProtectionFiles) {
        if (-not (Test-DataProtectionKeyFileName -Name ([string]$entry.Name))) {
            throw "The backup manifest has an unexpected value in DataProtectionFiles.Name. Nothing was restored."
        }

        $source = Join-Path $dataProtectionBackup $entry.Name
        if (-not (Test-Path -LiteralPath $source) -or
            (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $entry.Sha256) {
            throw "Backup file '$($entry.Name)' is missing or does not match its recorded hash. Nothing was restored."
        }
    }

    # A matching hash only shows that a file did not change since the backup. The files must also form a key ring
    # that Data Protection can load.
    $backupRecords = @(foreach ($entry in $dataProtectionFiles) {
            Get-DataProtectionKeyRecord -File (Get-Item -LiteralPath (Join-Path $dataProtectionBackup $entry.Name))
        })
    # Complete expired keys are kept: Data Protection still needs them to read data protected earlier.
    $badRecords = @($backupRecords | Where-Object { $_.Type -in "unreadable", "other" -or ($_.Type -eq "key" -and -not $_.Usable -and $_.Reason -ne "expired") })
    if ($badRecords.Count -gt 0) {
        throw "These backup files are not complete Data Protection keys or revocations that can be read: $(($badRecords | ForEach-Object { "$($_.Name) ($($_.Reason))" }) -join ', '). Nothing was restored."
    }

    $duplicateIds = @($backupRecords | Where-Object { $_.Type -eq "key" -and $null -ne $_.Id } | Group-Object -Property Id | Where-Object { $_.Count -gt 1 })
    if ($duplicateIds.Count -gt 0) {
        throw "The backup contains the same Data Protection key id in more than one file ($(($duplicateIds | ForEach-Object { $_.Name }) -join ', ')). Data Protection cannot load such a key ring. Nothing was restored."
    }

    if ($null -eq $machineKey -and $dataProtectionFiles.Count -eq 0) {
        throw "The backup contains no keys. Nothing was restored."
    }

    # The same conditions as for a reset: the active key folder is replaced, and only key files are moved aside.
    if ($dataProtectionFiles.Count -gt 0) {
        $blockers = @(Get-DataProtectionBlocker -Inventory $Inventory)
        if ($blockers.Count -gt 0) {
            foreach ($message in $blockers) {
                Write-Host $message -ForegroundColor Red
            }

            Write-Host "Nothing was restored." -ForegroundColor Red
            return 3
        }
    }

    $stateIssue = Get-UntrustedFolderMessage -Path $StatePath
    if ($null -ne $stateIssue) {
        Write-Host "$stateIssue Nothing was restored." -ForegroundColor Red
        return 3
    }

    if (-not (Test-IisWarmUpAvailable)) {
        Write-Host "curl.exe was not found, and the built-in web request used instead could not be prepared (it needs .NET Framework 4.7.2 or later). The health check pages could not be opened after the change. Nothing was restored." -ForegroundColor Red
        return 3
    }

    $params = @{
        Message   = "Display warning about restoring old ASP.NET keys"
        Target    = "IIS will be stopped and started on this server, and the OLD ASP.NET keys from the backup will be restored." +
        "`r`nIf the old keys were exposed, they become valid again. Use this only to roll back." +
        "`r`nDo you want to proceed?"
        Operation = "Restoring old ASP.NET keys"
    }
    Show-Disclaimer @params
    if ($WhatIfPreference) {
        Write-Host "What if: the keys from '$Path' would be restored and IIS restarted. Nothing was changed."
        return 3
    }

    # Recorded before the first change, so that -Check never reports restored (old) keys as replaced.
    Initialize-RestrictedDirectory -Path $StatePath
    $operationId = [guid]::NewGuid().ToString()
    Save-AspNetKeyOperationId -Id $operationId
    Save-AspNetKeyJson -Path (Join-Path $StatePath $Script:StateFileName) -InputObject ([PSCustomObject]@{
            ResetUtc                = (Get-Date).ToUniversalTime().ToString("o")
            OperationId             = $operationId
            ComputerName            = $env:COMPUTERNAME
            Scope                   = if ($scopeText -eq "unknown") { "All" } else { $scopeText }
            Completed               = $false
            Restored                = $true
            OldFingerprint          = $null
            NewFingerprint          = $null
            OldDataProtectionKeyIds = @()
        })
    $Script:KeyRestoreChangedAt = $null
    $Script:AspNetKeyChangeStarted = $true
    try {
        Invoke-WithIisStopped -ScriptBlock {
            # The Data Protection step can be rolled back, so it runs first; the machine-wide key follows only if it succeeded.
            if ($dataProtectionFiles.Count -gt 0) {
                if (-not (Test-Path -LiteralPath $Script:DataProtectionKeyFolder)) {
                    New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory -Force -WhatIf:$false | Out-Null
                }

                $aside = Join-Path $Path ("replaced-{0}-{1}" -f (Get-Date -Format "yyyyMMdd-HHmmss"), [guid]::NewGuid().ToString("N").Substring(0, 8))
                $moved = New-Object System.Collections.Generic.List[string]
                $placed = New-Object System.Collections.Generic.List[string]
                # Puts the folder back as it was and returns what could not be put back; the caller reports it.
                $rollBack = {
                    $notRolledBack = New-Object System.Collections.Generic.List[string]
                    foreach ($name in $placed) {
                        $target = Join-Path $Script:DataProtectionKeyFolder $name
                        try {
                            if (Test-Path -LiteralPath $target) {
                                Remove-Item -LiteralPath $target -Force -ErrorAction Stop -WhatIf:$false
                            }
                        } catch {
                            $notRolledBack.Add("restored file '$target' is still active")
                        }
                    }

                    foreach ($name in $moved) {
                        try {
                            Move-Item -LiteralPath (Join-Path $aside $name) -Destination (Join-Path $Script:DataProtectionKeyFolder $name) -ErrorAction Stop -WhatIf:$false
                        } catch {
                            $notRolledBack.Add("replaced file '$name' is still in '$aside'")
                        }
                    }

                    return , $notRolledBack
                }
                $rollBackText = {
                    param($Left, $What)
                    if ($Left.Count -eq 0) {
                        "$What, and the Data Protection keys were put back as they were before the restore"
                    } else {
                        "$What, and the Data Protection key folder could NOT be put back completely ($($Left -join '; ')). Fix the key folder before you use Exchange"
                    }
                }
                # A file could have been added since the checks before the confirmation.
                $current = @(Get-DataProtectionKeyFile)
                $notKeys = @($current | ForEach-Object { Get-DataProtectionKeyRecord -File $_ } |
                        Where-Object { $_.Type -in "unreadable", "other" -or ($_.Type -eq "key" -and -not $_.Usable -and $_.Reason -ne "expired") })
                $unexpected = @(Get-DataProtectionUnexpectedFile)
                if ($notKeys.Count -gt 0 -or $unexpected.Count -gt 0) {
                    throw "Files that are not complete Data Protection keys appeared in the key folder after the checks ($((@($notKeys | ForEach-Object { $_.Name }) + @($unexpected | ForEach-Object { $_.Name })) -join ', ')). Nothing was restored. Check them, then run the script again."
                }

                try {
                    if ($current.Count -gt 0) {
                        New-Item -Path $aside -ItemType Directory -WhatIf:$false | Out-Null
                    }

                    foreach ($file in $current) {
                        Move-Item -LiteralPath $file.FullName -Destination (Join-Path $aside $file.Name) -WhatIf:$false
                        $moved.Add($file.Name)
                    }

                    foreach ($entry in $dataProtectionFiles) {
                        $target = Join-Path $Script:DataProtectionKeyFolder $entry.Name
                        # Registered first: a copy that fails can still leave a partial file behind.
                        $placed.Add($entry.Name)
                        Copy-Item -LiteralPath (Join-Path $dataProtectionBackup $entry.Name) -Destination $target -WhatIf:$false
                        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry.Sha256) {
                            throw "Restored file '$($entry.Name)' does not match its recorded hash."
                        }
                    }
                    Write-Host "Restored $($dataProtectionFiles.Count) Data Protection key file(s)." -ForegroundColor Green
                } catch {
                    $reason = Get-ErrorMessageText -ErrorRecord $_
                    $left = & $rollBack
                    throw "$(& $rollBackText $left "Restoring the Data Protection keys failed"): $reason"
                }
            }

            if ($null -ne $machineKey) {
                try {
                    $restored = Import-AspNetLsaKey -Data $machineKey.Data
                } catch {
                    # Both stores or neither: the Data Protection files restored above are replaced again.
                    if ($dataProtectionFiles.Count -gt 0) {
                        $reason = Get-ErrorMessageText -ErrorRecord $_
                        $left = & $rollBack
                        throw "$(& $rollBackText $left "Restoring the machine-wide key failed"): $reason"
                    }

                    throw
                }

                Write-Host "Machine-wide key restored (fingerprint $restored)." -ForegroundColor Green
            }

            $Script:KeyRestoreChangedAt = Get-Date
        }
    } catch {
        Write-Host "Restore failed: $(Get-ErrorMessageText -ErrorRecord $_)" -ForegroundColor Red
        return 1
    }

    Invoke-IisWarmUp -Path $WarmUpPath
    Confirm-NoStaleW3wpProcess -ChangedAt $Script:KeyRestoreChangedAt -WarmUpPath $WarmUpPath
    if ($null -ne $machineKey -and (Get-AspNetLsaKeyFingerprint) -ne $machineKey.Fingerprint) {
        Write-Host "The restored machine-wide key could not be verified." -ForegroundColor Red
        return 1
    }

    Write-Warning "The OLD keys are valid again. Replace them as soon as the problem is solved; until then -Check returns 1."
    return 0
}
