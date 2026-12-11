# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\..\..\..\..\Shared\Get-NETFrameworkVersion.ps1
. $PSScriptRoot\..\..\..\..\Shared\VisualCRedistributableVersionFunctions.ps1
. $PSScriptRoot\..\..\..\..\Shared\CompareExchangeBuildLevel.ps1
. $PSScriptRoot\..\..\..\Shared\SetupLogReviewerFunctions.ps1
. $PSScriptRoot\..\New-TestResult.ps1
function Test-PrerequisiteInstalled {
    $netVersion = Get-NETFrameworkVersion
    $params = @{
        TestName      = ".NET Framework"
        Details       = ".NET $($netVersion.FriendlyName)"
        ReferenceInfo = "https://aka.ms/SA-NetDownload"
    }

    if ($netVersion.MinimumValue -lt 528040) {
        New-TestResult @params -Result "Failed"
    }

    $params = @{
        TestName      = "IIS URL Rewrite"
        Details       = "Not Installed"
        ReferenceInfo = "https://aka.ms/SA-IISRewrite"
    }

    try {
        $results = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\IIS Extensions\URL Rewrite\" -Name Version -ErrorAction Stop
        $params.Details = "Installed Version $($results.Version)"
        New-TestResult @params -Result "Passed"
    } catch {
        New-TestResult @params -Result "Failed"
    }

    $installed = @(Get-VisualCRedistributableInstalledVersion)
    $years = @(2012, 2013)
    $currentBuild = $null
    $setupProperties = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup" -ErrorAction SilentlyContinue

    if (-not [string]::IsNullOrEmpty($setupProperties.OwaVersion)) {
        $currentBuild = Get-ExchangeBuildVersionInformation -FileVersion $setupProperties.OwaVersion
    }

    $setupLog = "$env:SystemDrive\ExchangeSetupLogs\ExchangeSetup.log"
    if (Test-Path -Path $setupLog) {
        try {
            $logReviewer = Get-SetupLogReviewer -SetupLog $setupLog
            $setupBuild = Get-ExchangeBuildVersionInformation -FileVersion $logReviewer.SetupBuildNumber
            if ($null -eq $currentBuild -or $setupBuild.BuildVersion -gt $currentBuild.BuildVersion) {
                $currentBuild = $setupBuild
            }
        } catch {
            Write-Verbose "Unable to determine the target Exchange build from the setup log: $_"
        }
    }

    $isExSeCU1OrGreater = $null -ne $currentBuild -and
    (Test-ExchangeBuildGreaterOrEqualThanBuild -CurrentExchangeBuild $currentBuild -Version "ExchangeSE" -CU "CU1")

    if (-not $isExSeCU1OrGreater) {
        $params = @{
            TestName      = "UCMA Installed"
            Details       = "Not Installed"
            ReferenceInfo = "https://aka.ms/SA-ServerPrerequisites"
        }

        try {
            $results = Get-ItemProperty -Path "HKLM:SOFTWARE\Microsoft\UCMA\{902F4F35-D5DC-4363-8671-D5EF0D26C21D}" -Name Version -ErrorAction Stop
            $params.Details = "Installed Version: $($results.Version)"
            New-TestResult @params -Result "Passed"
        } catch {
            New-TestResult @params -Result "Failed"
        }
    }

    if ($isExSeCU1OrGreater) {
        foreach ($year in $years) {
            if (Test-VisualCRedistributableInstalled -Year $year -Installed $installed) {
                $params = @{
                    TestName      = "Microsoft Visual C++ $year"
                    Details       = "No longer required by Exchange SE CU1 or later. Removal is recommended, but not required. Other applications may still require this package."
                    ReferenceInfo = "https://aka.ms/HC-LatestVC"
                }
                New-TestResult @params -Result "Warning"
            }
        }
        $years = @(14)
    }

    foreach ($year in $years) {
        $info = Get-VisualCRedistributableInfo -Year $year
        $params = @{
            TestName      = $info.DisplayName.Replace("*", "")
            Details       = "Visual C++ $year Redistributable"
            ReferenceInfo = $info.DownloadUrl
        }

        if ($year -eq 14) {
            $latest = Get-VisualCRedistributableLatest -Year $year -Installed $installed
            $params.TestName = "Microsoft Visual C++ v14 x64"
            $params.Details = "Not installed. Requires version $($info.VersionNumber) or later."
            if ($null -ne $latest) {
                $params.Details = "Installed version $($latest.DisplayVersion). Requires version $($info.VersionNumber) or later."
            }
        }

        if (-not (Test-VisualCRedistributableUpToDate -Year $year -Installed $installed)) {
            New-TestResult @params -Result "Failed"
        } else {
            New-TestResult @params -Result "Passed"
        }
    }
}
