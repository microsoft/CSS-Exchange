# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\Get-SafeErrorText.ps1

<#
.DESCRIPTION
    Returns how an application's ASP.NET keys are stored:
    MachineKeyLsa       - Exchange application or application in an Exchange pool; AutoGenerate, LocalSystem, 64-bit:
                          derived from the machine-wide LSA key
    DataProtection      - Exchange application or application in an Exchange pool using the ASP.NET Data Protection
                          compatibility data protector
    Explicit            - Exchange application (Exchange Back End site or Exchange installation folder) with explicit
                          validationKey/decryptionKey; only these are changed by -ResetExplicitKeys
    OtherMachineKeyLsa  - non-Exchange application that also derives its key from the machine-wide LSA key
    OtherIdentity       - AutoGenerate with another identity or in a 32-bit pool (separate key store)
    OtherExplicit       - non-Exchange application with explicit keys
    OtherDataProtection - non-Exchange application, or a data protector type that this script does not know
#>
function Get-AspNetKeyCategory {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [bool]$IsExchangeApplication,
        [bool]$IsInExchangePool,
        [AllowEmptyString()]
        [string]$DataProtectorType,
        [bool]$IsAutoGenerate,
        [string]$Identity,
        [bool]$Is32Bit
    )

    if (-not [string]::IsNullOrWhiteSpace($DataProtectorType)) {
        $known = $DataProtectorType -match '^\s*Microsoft\.AspNetCore\.DataProtection\.SystemWeb\.CompatibilityDataProtector\s*,\s*Microsoft\.AspNetCore\.DataProtection\.SystemWeb\s*(,|$)'
        if (($IsExchangeApplication -or $IsInExchangePool) -and $known) { return "DataProtection" } else { return "OtherDataProtection" }
    }

    if (-not $IsAutoGenerate) {
        if ($IsExchangeApplication) { return "Explicit" } else { return "OtherExplicit" }
    }

    if ($Identity -eq "LocalSystem" -and -not $Is32Bit) {
        if ($IsExchangeApplication -or $IsInExchangePool) { return "MachineKeyLsa" } else { return "OtherMachineKeyLsa" }
    }

    return "OtherIdentity"
}

<#
.DESCRIPTION
    Returns $true for applications that belong to Exchange: every application of the Exchange Back End site and
    applications whose files are in the Exchange installation folder.
#>
function Test-ExchangeApplication {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [string]$SiteName,
        [string]$PhysicalPath,
        [string]$ExchangeInstallPath
    )

    if ($SiteName -eq "Exchange Back End") {
        return $true
    }

    if ([string]::IsNullOrEmpty($PhysicalPath) -or [string]::IsNullOrEmpty($ExchangeInstallPath)) {
        return $false
    }

    $root = [System.IO.Path]::GetFullPath($ExchangeInstallPath).TrimEnd("\") + "\"
    return ([System.IO.Path]::GetFullPath($PhysicalPath).TrimEnd("\") + "\").StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)
}
<#
.DESCRIPTION
    Reads the effective machineKey configuration (including settings inside <location> elements and inherited
    settings) of every IIS application. Throws if any configuration cannot be read.
#>
function Get-AspNetKeyInventory {
    [CmdletBinding()]
    param(
        [string]$ExchangeInstallPath = $env:ExchangeInstallPath
    )

    Add-Type -AssemblyName System.Web
    Add-Type -Path (Join-Path $env:windir "System32\inetsrv\Microsoft.Web.Administration.dll")
    $serverManager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        foreach ($site in $serverManager.Sites) {
            foreach ($application in $site.Applications) {
                $pool = $serverManager.ApplicationPools[$application.ApplicationPoolName]
                try {
                    $configuration = [System.Web.Configuration.WebConfigurationManager]::OpenWebConfiguration($application.Path, $site.Name)
                    $section = $configuration.GetSection("system.web/machineKey")
                } catch {
                    throw "Could not read the effective machineKey of '$($site.Name)$($application.Path)' ($(Get-SafeErrorText $_)). Nothing was changed."
                }

                $identity = if ($null -ne $pool) { [string]$pool.ProcessModel.IdentityType } else { "unknown" }
                $physicalPath = [System.Environment]::ExpandEnvironmentVariables([string]$application.VirtualDirectories["/"].PhysicalPath)
                $params = @{
                    IsExchangeApplication = Test-ExchangeApplication -SiteName $site.Name -PhysicalPath $physicalPath -ExchangeInstallPath $ExchangeInstallPath
                    IsInExchangePool      = $application.ApplicationPoolName -like "MSExchange*"
                    DataProtectorType     = [string]$section.DataProtectorType
                    IsAutoGenerate        = ($section.ValidationKey -like "AutoGenerate*") -and ($section.DecryptionKey -like "AutoGenerate*")
                    Identity              = $identity
                    Is32Bit               = ($null -ne $pool) -and [bool]$pool.Enable32BitAppOnWin64
                }

                [PSCustomObject]@{
                    Site            = $site.Name
                    Application     = $application.Path
                    Pool            = $application.ApplicationPoolName
                    Identity        = $identity
                    LoadUserProfile = ($null -ne $pool) -and [bool]$pool.ProcessModel.LoadUserProfile
                    PhysicalPath    = $physicalPath
                    Category        = Get-AspNetKeyCategory @params
                    StartupType     = $configuration.AppSettings.Settings["aspnet:dataProtectionStartupType"]
                }
            }
        }
    } finally {
        $serverManager.Dispose()
    }
}

function Write-AspNetKeyInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Inventory
    )

    $description = @{
        MachineKeyLsa       = "AutoGenerate, LocalSystem (machine-wide LSA key)"
        DataProtection      = "ASP.NET Data Protection"
        Explicit            = "EXPLICIT key in configuration (see -ResetExplicitKeys)"
        OtherMachineKeyLsa  = "not an Exchange application; also uses the machine-wide LSA key, which is replaced too"
        OtherIdentity       = "AutoGenerate, other identity or 32-bit pool (separate key; not changed)"
        OtherExplicit       = "not an Exchange application; explicit key (not changed)"
        OtherDataProtection = "not an Exchange application or unknown data protector type; ASP.NET Data Protection"
    }

    foreach ($item in $Inventory) {
        $line = "{0}{1} | pool={2} | identity={3} | {4}" -f $item.Site, $item.Application, $item.Pool, $item.Identity, $description[$item.Category]
        if ($item.Category -in "Explicit", "OtherMachineKeyLsa", "OtherExplicit", "OtherDataProtection") {
            Write-Warning $line
        } else {
            Write-Verbose $line
        }

        if ($item.Category -eq "DataProtection" -and $item.Identity -eq "LocalSystem" -and -not $item.LoadUserProfile) {
            Write-Verbose "$($item.Site)$($item.Application) (pool $($item.Pool)) runs without a user profile. LocalSystem processes still use the Data Protection key folder in the system profile; the registry key store is checked separately."
        }
    }

    $count = { param($Category) @($Inventory | Where-Object { $_.Category -like $Category }).Count }
    Write-Host ("Applications: machine-wide LSA key {0}; Data Protection {1}; explicit keys {2}; other {3}" -f (& $count "MachineKeyLsa"), (& $count "DataProtection"), (& $count "Explicit"), (& $count "Other*"))
}
