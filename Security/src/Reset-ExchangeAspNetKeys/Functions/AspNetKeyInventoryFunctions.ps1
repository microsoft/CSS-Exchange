# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\ErrorTextFunctions.ps1

<#
.DESCRIPTION
    Returns how an application's ASP.NET keys are stored:
    MachineKeyLsa       - Exchange application or application in an Exchange pool; AutoGenerate, LocalSystem, 64-bit:
                          derived from the machine-wide LSA key
    DataProtection      - Exchange application running as LocalSystem with the ASP.NET Data Protection compatibility
                          data protector (key folder in the system profile)
    Explicit            - Exchange application with explicit validationKey/decryptionKey; stops a reset of the
                          machine-wide key
    OtherMachineKeyLsa  - non-Exchange application that also derives its key from the machine-wide LSA key
    OtherIdentity       - AutoGenerate with another identity or in a 32-bit pool (separate key store); for Exchange only
                          the root of the Exchange Back End site, which runs in DefaultAppPool by default
    ExchangeOtherIdentity - other Exchange application with AutoGenerate under another identity or in a 32-bit pool:
                          its separate key is not replaced, so a machine-wide key reset stops
    OtherExplicit       - non-Exchange application with explicit keys
    OtherDataProtection - Data Protection in a non-Exchange application, with a data protector type that this script
                          does not know, or not as 64-bit LocalSystem (another key folder)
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
        [bool]$Is32Bit,
        [string]$SiteName,
        [string]$ApplicationPath
    )

    if (-not [string]::IsNullOrWhiteSpace($DataProtectorType)) {
        $known = $DataProtectorType -match '^\s*Microsoft\.AspNetCore\.DataProtection\.SystemWeb\.CompatibilityDataProtector\s*,\s*Microsoft\.AspNetCore\.DataProtection\.SystemWeb\s*(,|$)'
        # The pool does not make an application Exchange's here: only the system profile key folder is replaced.
        # A 32-bit worker reads the system profile through the WOW64 file system redirection.
        if ($IsExchangeApplication -and $known -and $Identity -eq "LocalSystem" -and -not $Is32Bit) { return "DataProtection" } else { return "OtherDataProtection" }
    }

    if (-not $IsAutoGenerate) {
        if ($IsExchangeApplication) { return "Explicit" } else { return "OtherExplicit" }
    }

    if ($Identity -eq "LocalSystem" -and -not $Is32Bit) {
        if ($IsExchangeApplication -or $IsInExchangePool) { return "MachineKeyLsa" } else { return "OtherMachineKeyLsa" }
    }

    if ($IsExchangeApplication -and -not ($SiteName -eq "Exchange Back End" -and $ApplicationPath -eq "/")) {
        return "ExchangeOtherIdentity"
    }

    return "OtherIdentity"
}

<#
.DESCRIPTION
    Returns $true for applications that belong to Exchange: applications whose files are in the Exchange installation
    folder, and the RPC proxy applications of the Exchange Back End site, which use the Windows RpcProxy folder.
#>
function Test-ExchangeApplication {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [string]$SiteName,
        [string]$PhysicalPath,
        [string]$ExchangeInstallPath
    )

    if ([string]::IsNullOrEmpty($PhysicalPath)) {
        return $false
    }

    $fullPath = [System.IO.Path]::GetFullPath($PhysicalPath).TrimEnd("\")
    if ($SiteName -eq "Exchange Back End" -and
        $fullPath -eq [System.IO.Path]::GetFullPath((Join-Path $env:windir "System32\RpcProxy")).TrimEnd("\")) {
        return $true
    }

    if ([string]::IsNullOrEmpty($ExchangeInstallPath)) {
        return $false
    }

    $root = [System.IO.Path]::GetFullPath($ExchangeInstallPath).TrimEnd("\") + "\"
    return ($fullPath + "\").StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)
}

<#
.DESCRIPTION
    Reads the effective machineKey configuration (including settings inside <location> elements and inherited
    settings) of every IIS application. Throws if any configuration cannot be read.
#>
function Get-AspNetKeyInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ExchangeInstallPath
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
                    throw "Could not read the effective machineKey of '$($site.Name)$($application.Path)' ($(Get-SafeErrorText -ErrorRecord $_))."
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
                    SiteName              = $site.Name
                    ApplicationPath       = $application.Path
                }

                [PSCustomObject]@{
                    Site            = $site.Name
                    Application     = $application.Path
                    Pool            = $application.ApplicationPoolName
                    Identity        = $identity
                    Is32Bit         = $params.Is32Bit
                    LoadUserProfile = ($null -ne $pool) -and [bool]$pool.ProcessModel.LoadUserProfile
                    PhysicalPath    = $physicalPath
                    IsExchange      = $params.IsExchangeApplication
                    HasExplicitKeys = -not $params.IsAutoGenerate
                    Category        = Get-AspNetKeyCategory @params
                    StartupType     = $configuration.AppSettings.Settings["aspnet:dataProtectionStartupType"]
                }
            }
        }
    } finally {
        $serverManager.Dispose()
    }
}

<#
.DESCRIPTION
    Returns $true for an Exchange application with explicit keys: category Explicit, or a Data Protection application
    that also has explicit machine keys (System.Web still uses them, for example for cached output).
#>
function Test-AspNetKeyExplicitEntry {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [object]$Item
    )

    return ($Item.Category -eq "Explicit") -or
    ($Item.Category -in "DataProtection", "OtherDataProtection" -and $Item.IsExchange -ne $false -and $Item.HasExplicitKeys -eq $true)
}

<#
.DESCRIPTION
    Returns $true for an Exchange application whose auto-generated key is stored separately (another identity or a
    32-bit pool), also when it is listed as OtherDataProtection. The Exchange Back End root is the exception.
#>
function Test-AspNetKeyOtherIdentityEntry {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [object]$Item
    )

    return ($Item.Category -eq "ExchangeOtherIdentity") -or
    ($Item.Category -eq "OtherDataProtection" -and $Item.IsExchange -eq $true -and ($Item.Identity -ne "LocalSystem" -or $Item.Is32Bit) -and
    -not ($Item.Site -eq "Exchange Back End" -and $Item.Application -eq "/"))
}

function Write-AspNetKeyInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Inventory
    )

    $description = @{
        MachineKeyLsa         = "AutoGenerate, LocalSystem (machine-wide LSA key)"
        DataProtection        = "ASP.NET Data Protection"
        Explicit              = "EXPLICIT key in configuration (not replaced by this script)"
        OtherMachineKeyLsa    = "not an Exchange application; also uses the machine-wide LSA key, which is replaced too"
        OtherIdentity         = "AutoGenerate, other identity or 32-bit pool (separate key; not changed)"
        ExchangeOtherIdentity = "Exchange application with AutoGenerate under another identity or in a 32-bit pool (separate key that this script does not replace)"
        OtherExplicit         = "not an Exchange application; explicit key (not changed)"
        OtherDataProtection   = "ASP.NET Data Protection, but not an Exchange application, an unknown data protector type or not LocalSystem"
    }

    foreach ($item in $Inventory) {
        $line = "{0}{1} | pool={2} | identity={3} | {4}" -f $item.Site, $item.Application, $item.Pool, $item.Identity, $description[$item.Category]
        if (Test-AspNetKeyExplicitEntry -Item $item) {
            $line += "; EXPLICIT keys in configuration (not replaced by this script)"
        }

        if ($item.Category -in "Explicit", "ExchangeOtherIdentity", "OtherMachineKeyLsa", "OtherExplicit", "OtherDataProtection" -or (Test-AspNetKeyExplicitEntry -Item $item)) {
            Write-Warning $line
        } else {
            Write-Verbose $line
        }

        if ($item.Category -eq "DataProtection" -and $item.Identity -eq "LocalSystem" -and -not $item.LoadUserProfile) {
            Write-Verbose "$($item.Site)$($item.Application) (pool $($item.Pool)) runs without a user profile. LocalSystem processes still use the Data Protection key folder in the system profile; the registry key store is checked separately."
        }
    }

    $count = { param($Category) @($Inventory | Where-Object { $_.Category -like $Category }).Count }
    $explicitCount = @($Inventory | Where-Object { Test-AspNetKeyExplicitEntry -Item $_ }).Count
    Write-Host ("Applications: machine-wide LSA key {0}; Data Protection {1}; explicit keys {2}; other {3}" -f (& $count "MachineKeyLsa"), (& $count "DataProtection"), $explicitCount, ((& $count "Other*") + (& $count "ExchangeOtherIdentity")))
}
