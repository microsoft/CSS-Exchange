# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\ScriptBlockFunctions\RemotePipelineHandlerFunctions.ps1

<#
.DESCRIPTION
    These set of functions are what we use to collect and determine what Visual C++ Redistributable version is installed on the server.
    It is responsible for collecting the information and determine the version from the local server.
.NOTES
    You MUST execute the Get-VisualCRedistributableInstalledVersion code on the server you want to collect information for.
    This can be done remotely via Invoke-Command/Invoke-ScriptBlockHandler.
    The other functions may be executed on the primary script server.
#>
function Get-VisualCRedistributableInstalledVersion {
    [CmdletBinding()]
    param(
        [ScriptBlock]$CatchActionFunction
    )
    begin {
        Write-Verbose "Calling: $($MyInvocation.MyCommand)"
        $softwareList = New-Object 'System.Collections.Generic.List[object]'
    }
    process {

        $installedSoftware = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"

        foreach ($software in $installedSoftware) {

            if ($software.PSObject.Properties.Name -contains "DisplayName" -and $software.DisplayName -like "Microsoft Visual C++ *") {
                Write-Verbose "Microsoft Visual C++ Found: $($software.DisplayName)"
                $softwareList.Add([PSCustomObject]@{
                        DisplayName       = $software.DisplayName
                        DisplayVersion    = $software.DisplayVersion
                        InstallDate       = $software.InstallDate
                        VersionIdentifier = $software.Version
                    })
            }
        }
    }
    end {
        Write-Verbose "Exiting: $($MyInvocation.MyCommand)"
        return $softwareList
    }
}

function Get-VisualCRedistributableInfo {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [ValidateSet(14, 2012, 2013)]
        [int]
        $Year
    )

    if ($Year -eq 14) {
        return [PSCustomObject]@{
            VersionNumber = [version]"14.52.37025.0"
            DownloadUrl   = "https://aka.ms/vc14/vc_redist.x64.exe"
            DisplayName   = "Microsoft Visual C++ *"
        }
    } elseif ($Year -eq 2012) {
        return [PSCustomObject]@{
            VersionNumber = 184610406
            DownloadUrl   = "https://www.microsoft.com/en-us/download/details.aspx?id=30679"
            DisplayName   = "Microsoft Visual C++ 2012*"
        }
    } else {
        return [PSCustomObject]@{
            VersionNumber = 201367256
            DownloadUrl   = "https://support.microsoft.com/en-us/topic/update-for-visual-c-2013-redistributable-package-d8ccd6a5-4e26-c290-517b-8da6cfdf4f10"
            DisplayName   = "Microsoft Visual C++ 2013*"
        }
    }
}

function Test-VisualCRedistributableInstalled {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateSet(14, 2012, 2013)]
        [int]
        $Year,

        [Parameter(Mandatory = $true, Position = 1)]
        [object]
        $Installed
    )

    if ($Year -eq 14) {
        return ($null -ne (Get-VisualCRedistributableLatest -Year $Year -Installed $Installed))
    }

    $desired = Get-VisualCRedistributableInfo $Year

    return ($null -ne ($Installed | Where-Object { $_.DisplayName -like $desired.DisplayName }))
}

function Test-VisualCRedistributableUpToDate {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateSet(14, 2012, 2013)]
        [int]
        $Year,

        [Parameter(Mandatory = $true, Position = 1)]
        [object]
        $Installed
    )

    $desired = Get-VisualCRedistributableInfo $Year

    if ($Year -eq 14) {
        $latest = Get-VisualCRedistributableLatest -Year $Year -Installed $Installed
        if ($null -eq $latest) {
            return $false
        }

        $installedVersion = [version]$latest.DisplayVersion
        $installedVersion = [version]::new($installedVersion.Major, $installedVersion.Minor,
            [Math]::Max(0, $installedVersion.Build), [Math]::Max(0, $installedVersion.Revision))
        return ($installedVersion -ge $desired.VersionNumber)
    }

    return ($null -ne ($Installed | Where-Object {
                $_.DisplayName -like $desired.DisplayName -and $_.VersionIdentifier -eq $desired.VersionNumber
            }))
}

function Get-VisualCRedistributableLatest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateSet(14, 2012, 2013)]
        [int]
        $Year,

        [Parameter(Mandatory = $true, Position = 1)]
        [object]
        $Installed
    )

    $desired = Get-VisualCRedistributableInfo $Year

    if ($Year -eq 14) {
        return $Installed |
            Where-Object {
                $installedVersion = $null
                $_.DisplayName -like $desired.DisplayName -and
                $_.DisplayName -like "*x64*" -and
                [version]::TryParse($_.DisplayVersion, [ref]$installedVersion) -and
                $installedVersion.Major -eq 14
            } |
            Sort-Object -Property { [version]$_.DisplayVersion } -Descending |
            Select-Object -First 1
    }

    return $Installed |
        Sort-Object VersionIdentifier -Descending |
        Where-Object { $_.DisplayName -like $desired.DisplayName } |
        Select-Object -First 1
}
