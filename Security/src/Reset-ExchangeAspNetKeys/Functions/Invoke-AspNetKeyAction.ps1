# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\AspNetKeyInventoryFunctions.ps1
. $PSScriptRoot\AspNetLsaKeyFunctions.ps1
. $PSScriptRoot\DataProtectionKeyFunctions.ps1
. $PSScriptRoot\IisFunctions.ps1
. $PSScriptRoot\Invoke-ExplicitMachineKeyReset.ps1
. $PSScriptRoot\RestrictedAccessFunctions.ps1
. $PSScriptRoot\..\..\..\..\Shared\Show-Disclaimer.ps1

$Script:StateFileName = "ExchangeAspNetKeys-LastReset.json"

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

function Save-AspNetKeyJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [object]$InputObject
    )

    # Written to a new file in the same restricted folder, then swapped in one step, so that the previous content stays
    # readable until the new content is complete.
    $temporary = "$Path.new"
    $InputObject | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $temporary -Encoding UTF8 -WhatIf:$false
    if (Test-Path -LiteralPath $Path) {
        [System.IO.File]::Replace($temporary, $Path, [NullString]::Value)
        if (-not (Test-RestrictedAccess -Path $Path -AllowInherited)) {
            Protect-RestrictedFile -Path $Path
        }
    } else {
        Move-Item -LiteralPath $temporary -Destination $Path -WhatIf:$false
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
    if (Test-DataProtectionRegistryKeyStore) {
        $codes.Add(1)
    }

    $recordedScope = $null
    $state = $null
    $stateFile = Join-Path $StatePath $Script:StateFileName
    if ((Test-Path -LiteralPath $stateFile) -and
        -not ((Test-RestrictedAccess -Path $StatePath) -and (Test-RestrictedAccess -Path $stateFile -AllowInherited))) {
        Write-Host "The record of the last reset '$stateFile' can be changed by accounts other than SYSTEM and Administrators. It was not used." -ForegroundColor Red
        $codes.Add(1)
    } elseif (Test-Path -LiteralPath $stateFile) {
        $state = $null
        try {
            $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        } catch {
            Write-Verbose "The record of the last reset could not be read: $(Get-SafeErrorText $_)"
        }

        if (-not (Test-AspNetKeyResetRecord -Record $state)) {
            Write-Host "The record of the last reset '$stateFile' is not valid. Nothing was verified." -ForegroundColor Red
            $codes.Add(1)
            $state = $null
        } elseif (-not $state.Completed) {
            Write-Host "The last reset (started $($state.ResetUtc) UTC, scope $($state.Scope)) did not complete successfully. Run the reset again." -ForegroundColor Red
            $codes.Add(1)
            $recordedScope = [string]$state.Scope
            $state = $null
        } else {
            $recordedScope = [string]$state.Scope
        }
    } else {
        Write-Warning "No reset is recorded on this server ('$stateFile' does not exist). Nothing was verified."
        $codes.Add(4)
    }

    if ($null -ne $state) {
        if ($state.Scope -in "All", "MachineKey") {
            if ($null -eq $current) {
                Write-Warning "Last reset $($state.ResetUtc) UTC: the new machine-wide key has not been created yet (pending)."
                $codes.Add(2)
            } elseif ($current -eq $state.OldFingerprint) {
                Write-Host "Last reset $($state.ResetUtc) UTC: the current machine-wide key is the OLD key again." -ForegroundColor Red
                $codes.Add(1)
            } else {
                Write-Host "Last reset $($state.ResetUtc) UTC: machine-wide key verified (differs from the replaced key)." -ForegroundColor Green
            }
        }

        if ($state.Scope -in "All", "DataProtection") {
            $keyState = Get-DataProtectionKeyResetState -OldId @($state.OldDataProtectionKeyIds)
            if ($keyState.Unreadable.Count -gt 0) {
                Write-Host "Last reset $($state.ResetUtc) UTC: the Data Protection key folder contains files that cannot be read ($(($keyState.Unreadable | ForEach-Object { $_.Name }) -join ', ')). Data Protection cannot load its keys while they are there." -ForegroundColor Red
                $codes.Add(1)
            } elseif ($keyState.Old.Count -gt 0) {
                Write-Host "Last reset $($state.ResetUtc) UTC: an OLD Data Protection key is present again (key id $(($keyState.Old | ForEach-Object { $_.Id }) -join ', '))." -ForegroundColor Red
                $codes.Add(1)
            } elseif ($keyState.New.Count -gt 0) {
                Write-Host "Last reset $($state.ResetUtc) UTC: a new, complete Data Protection key record was created (key id $(($keyState.New | ForEach-Object { $_.Id }) -join ', ')); its structure was checked, decryption is not tested." -ForegroundColor Green
            } else {
                Write-Warning "Last reset $($state.ResetUtc) UTC: no new Data Protection key yet (pending). It is created the first time an application on this server needs one."
                $codes.Add(2)
            }
        }
    }

    # Conditions that would stop a reset count only for the scope of the recorded reset. Without a record they are only
    # reported as warnings above.
    if ($recordedScope -in "All", "MachineKey") {
        if (@($Inventory | Where-Object { $_.Category -eq "Explicit" }).Count -gt 0) {
            $codes.Add(3)
        }
    }

    if ($recordedScope -in "All", "DataProtection") {
        if (@(Get-DataProtectionUnexpectedFile).Count -gt 0 -or
            @($Inventory | Where-Object { $_.Category -eq "OtherDataProtection" }).Count -gt 0) {
            $codes.Add(3)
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

        [bool]$ResetExplicitKeys,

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

    Write-ManagedAvailabilityState

    # Checks that stop the reset before anything is changed.
    if (-not (Test-IisRunning)) {
        Write-Host "IIS is not running ($(Get-IisServiceStateText)). Start it first so that the new keys can be verified. Nothing was changed." -ForegroundColor Red
        return 3
    }

    $explicit = @($Inventory | Where-Object { $_.Category -eq "Explicit" })
    $copyWebConfig = $includeMachineKey -and $explicit.Count -gt 0 -and $ResetExplicitKeys
    $folderIssue = @(foreach ($folder in @($StatePath) + @(if ($BackupOldKeys -or $copyWebConfig) { $BackupPath })) { Get-UntrustedFolderMessage -Path $folder })
    if ($folderIssue.Count -gt 0) {
        Write-Host (($folderIssue -join " ") + " Nothing was changed.") -ForegroundColor Red
        return 3
    }

    if ($includeMachineKey -and $explicit.Count -gt 0 -and -not $ResetExplicitKeys) {
        Write-Host ("{0} application(s) have explicit keys in web.config and would keep them: {1}. Run again with -ResetExplicitKeys. Nothing was changed." -f $explicit.Count, (($explicit | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")) -ForegroundColor Red
        return 3
    }

    if ($includeDataProtection) {
        if (Test-DataProtectionRegistryKeyStore) {
            Write-Host "Nothing was changed." -ForegroundColor Red
            return 3
        }

        $otherDataProtection = @($Inventory | Where-Object { $_.Category -eq "OtherDataProtection" -and $_.Identity -eq "LocalSystem" })
        if ($otherDataProtection.Count -gt 0) {
            Write-Host ("Non-Exchange applications, or applications with an unexpected data protector type, also use Data Protection and may share the key folder: {0}. Check with their owner first, or use -Scope MachineKey. Nothing was changed." -f (($otherDataProtection | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")) -ForegroundColor Red
            return 3
        }

        $unexpectedFiles = @(Get-DataProtectionUnexpectedFile)
        if ($unexpectedFiles.Count -gt 0) {
            Write-Host ("The Data Protection key folder contains XML files that are not named like key files, but are read as keys: {0}. Check them and move them out of '{1}'. Nothing was changed." -f (($unexpectedFiles | ForEach-Object { $_.Name }) -join ", "), $Script:DataProtectionKeyFolder) -ForegroundColor Red
            return 3
        }

        $customStartup = @($Inventory | Where-Object { $_.Category -eq "DataProtection" -and $null -ne $_.StartupType })
        if ($customStartup.Count -gt 0) {
            Write-Host ("Applications with a custom aspnet:dataProtectionStartupType may keep their keys elsewhere: {0}. Nothing was changed." -f (($customStartup | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")) -ForegroundColor Red
            return 3
        }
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
        return 0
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
            MachineKey          = $null
            DataProtectionFiles = @()
            WebConfigFiles      = @()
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
    Save-AspNetKeyJson -Path (Join-Path $StatePath $Script:StateFileName) -InputObject ([PSCustomObject]@{
            ResetUtc                = (Get-Date).ToUniversalTime().ToString("o")
            Scope                   = $Scope
            Completed               = $false
            OldFingerprint          = $before
            NewFingerprint          = $null
            OldDataProtectionKeyIds = $oldDataProtectionKeyIds
        })
    # From here on an interrupted run counts as a failure (exit 1), matching what -Check reports for this record.
    $Script:AspNetKeyChangeStarted = $true

    if ($includeMachineKey -and $explicit.Count -gt 0) {
        # A copy of every web.config is kept, also without -BackupOldKeys. -RestoreFromBackup does not undo this change.
        if ($null -eq $backupDirectory) {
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
                MachineKey          = $null
                DataProtectionFiles = @()
                WebConfigFiles      = @()
            }
        }

        $Script:AspNetKeyChangeStarted = $true
        $copies = @(Invoke-ExplicitMachineKeyReset -Application $explicit -BackupDirectory $backupDirectory)
        $manifest.WebConfigFiles = $copies
        Save-AspNetKeyJson -Path (Join-Path $backupDirectory "manifest.json") -InputObject $manifest
        Write-Host "Copies of the changed web.config files, which contain the old explicit keys: '$backupDirectory'. -RestoreFromBackup does not put them back." -ForegroundColor Yellow

        $Inventory = @(Get-AspNetKeyInventory)
        if (@($Inventory | Where-Object { $_.Category -eq "Explicit" }).Count -gt 0) {
            Write-Host "Explicit keys are still present after setting them to AutoGenerate. The keys were not replaced." -ForegroundColor Red
            Write-Warning "The backup folder '$backupDirectory' contains the OLD keys. Delete it once it is no longer needed."
            return 1
        }

        Write-Host "Set the explicit keys of $($explicit.Count) application(s) to AutoGenerate,IsolateApps." -ForegroundColor Green
    }

    $Script:KeyResetChangedAt = $null
    $Script:KeyResetOldDataProtectionKeys = @()
    $Script:AspNetKeyChangeStarted = $true
    try {
        Invoke-WithIisStopped -ScriptBlock {
            if ($includeMachineKey) {
                Clear-AspNetLsaKey
                Write-Host "Old machine-wide key deleted." -ForegroundColor Green
            }

            if ($includeDataProtection) {
                $files = @(Get-DataProtectionKeyFile)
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
            Write-Warning "No new machine-wide key yet. ASP.NET creates it on the next request. Run this script with -Check later to confirm."
            $codes.Add(2)
        } elseif ($after -eq $before) {
            Write-Host "The machine-wide key did not change (fingerprint $after)." -ForegroundColor Red
            $codes.Add(1)
        } else {
            $pools = @($Inventory | Where-Object { $_.Category -eq "MachineKeyLsa" } | ForEach-Object { $_.Pool } | Sort-Object -Unique)
            Invoke-AppPoolRecycle -Name $pools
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
        $keyState = Get-DataProtectionKeyResetState -OldId $Script:KeyResetOldDataProtectionKeys
        if ($keyState.Unreadable.Count -gt 0) {
            Write-Host "The Data Protection key folder contains files that cannot be read ($(($keyState.Unreadable | ForEach-Object { $_.Name }) -join ', ')). Data Protection cannot load its keys while they are there." -ForegroundColor Red
            $codes.Add(1)
        } elseif ($keyState.Old.Count -gt 0) {
            Write-Host "An OLD Data Protection key is present again (key id $(($keyState.Old | ForEach-Object { $_.Id }) -join ', '))." -ForegroundColor Red
            $codes.Add(1)
        } elseif ($keyState.New.Count -gt 0) {
            Write-Host "New, complete Data Protection key record created (key id $(($keyState.New | ForEach-Object { $_.Id }) -join ', ')); its structure was checked, decryption is not tested." -ForegroundColor Green
        } else {
            Write-Warning "Old Data Protection keys deleted. A new Data Protection key is created the first time an Exchange application needs one. Run this script with -Check later to confirm."
            $codes.Add(2)
        }
    }

    # Completed is $true only if every check passed or is pending; after a failure -Check keeps reporting it.
    Save-AspNetKeyJson -Path (Join-Path $StatePath $Script:StateFileName) -InputObject ([PSCustomObject]@{
            ResetUtc                = $Script:KeyResetChangedAt.ToUniversalTime().ToString("o")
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

    if ($null -eq $machineKey -and $dataProtectionFiles.Count -eq 0) {
        throw "The backup contains no keys. Nothing was restored."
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
        return 0
    }

    $Script:KeyRestoreChangedAt = $null
    $Script:AspNetKeyChangeStarted = $true
    try {
        Invoke-WithIisStopped -ScriptBlock {
            if ($null -ne $machineKey) {
                $restored = Import-AspNetLsaKey -Data $machineKey.Data
                Write-Host "Machine-wide key restored (fingerprint $restored)." -ForegroundColor Green
            }

            if ($dataProtectionFiles.Count -gt 0) {
                if (-not (Test-Path -LiteralPath $Script:DataProtectionKeyFolder)) {
                    New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory -Force -WhatIf:$false | Out-Null
                }

                $aside = Join-Path $Path ("replaced-{0}" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
                $moved = New-Object System.Collections.Generic.List[string]
                $placed = New-Object System.Collections.Generic.List[string]
                try {
                    $current = @(Get-DataProtectionKeyFile)
                    if ($current.Count -gt 0) {
                        New-Item -Path $aside -ItemType Directory -WhatIf:$false | Out-Null
                    }

                    foreach ($file in $current) {
                        Move-Item -LiteralPath $file.FullName -Destination (Join-Path $aside $file.Name) -WhatIf:$false
                        $moved.Add($file.Name)
                    }

                    foreach ($entry in $dataProtectionFiles) {
                        $target = Join-Path $Script:DataProtectionKeyFolder $entry.Name
                        Copy-Item -LiteralPath (Join-Path $dataProtectionBackup $entry.Name) -Destination $target -WhatIf:$false
                        $placed.Add($entry.Name)
                        if ((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry.Sha256) {
                            throw "Restored file '$($entry.Name)' does not match its recorded hash."
                        }
                    }
                } catch {
                    foreach ($name in $placed) {
                        Remove-Item -LiteralPath (Join-Path $Script:DataProtectionKeyFolder $name) -Force -ErrorAction SilentlyContinue -WhatIf:$false
                    }

                    foreach ($name in $moved) {
                        Move-Item -LiteralPath (Join-Path $aside $name) -Destination (Join-Path $Script:DataProtectionKeyFolder $name) -WhatIf:$false
                    }

                    throw "Restoring the Data Protection keys failed and the replaced keys were put back: $(Get-ErrorMessageText -ErrorRecord $_)"
                }

                Write-Host "Restored $($dataProtectionFiles.Count) Data Protection key file(s)." -ForegroundColor Green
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

    Write-Warning "The OLD keys are valid again. Replace them as soon as the problem is solved."
    return 0
}
