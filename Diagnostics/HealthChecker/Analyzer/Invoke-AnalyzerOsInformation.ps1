# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\Add-AnalyzedResultInformation.ps1
. $PSScriptRoot\Get-DisplayResultsGroupingKey.ps1
. $PSScriptRoot\..\..\..\Shared\ScriptBlockFunctions\RemotePipelineHandlerFunctions.ps1
. $PSScriptRoot\..\..\..\Shared\CompareExchangeBuildLevel.ps1
. $PSScriptRoot\..\..\..\Shared\VisualCRedistributableVersionFunctions.ps1
. $PSScriptRoot\..\..\..\Shared\Get-NETFrameworkVersion.ps1
function Invoke-AnalyzerOsInformation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ref]$AnalyzeResults,

        [Parameter(Mandatory = $true)]
        [object]$HealthServerObject,

        [Parameter(Mandatory = $true)]
        [int]$Order
    )

    $stopWatch = [System.Diagnostics.Stopwatch]::StartNew()
    Write-Verbose "Calling: $($MyInvocation.MyCommand)"
    $exchangeInformation = $HealthServerObject.ExchangeInformation
    $osInformation = $HealthServerObject.OSInformation
    $hardwareInformation = $HealthServerObject.HardwareInformation

    $baseParams = @{
        AnalyzedInformation = $AnalyzeResults
        DisplayGroupingKey  = (Get-DisplayResultsGroupingKey -Name "Operating System Information"  -DisplayOrder $Order)
    }

    $params = $baseParams + @{
        Name                  = "Product Name"
        Details               = $osInformation.BuildInformation.FriendlyName
        AddHtmlOverviewValues = $true
        HtmlName              = "Product Name"
    }
    Add-AnalyzedResultInformation @params

    $detailsValue = "$($osInformation.RegistryValues.ReleaseID)"
    $detailsValue += " (OS Build: $($osInformation.RegistryValues.CurrentBuild).$($osInformation.RegistryValues.CurrentVersionUbr))"

    $params = $baseParams + @{
        Name    = "Version"
        Details = $detailsValue
    }
    Add-AnalyzedResultInformation @params

    $upTime = "{0} day(s) {1} hour(s) {2} minute(s) {3} second(s)" -f $osInformation.ServerBootUp.Days,
    $osInformation.ServerBootUp.Hours,
    $osInformation.ServerBootUp.Minutes,
    $osInformation.ServerBootUp.Seconds

    $params = $baseParams + @{
        Name                = "System Up Time"
        Details             = $upTime
        DisplayTestingValue = $osInformation.ServerBootUp
    }
    Add-AnalyzedResultInformation @params

    $params = $baseParams + @{
        Name                  = "Time Zone"
        Details               = $osInformation.TimeZone.CurrentTimeZone
        AddHtmlOverviewValues = $true
    }
    Add-AnalyzedResultInformation @params

    $writeValue = $false
    $warning = @("Windows can not properly detect any DST rule changes in your time zone. Set 'Adjust for daylight saving time automatically to on'")

    if ($osInformation.TimeZone.DstIssueDetected) {
        $writeType = "Red"
    } elseif ($osInformation.TimeZone.DynamicDaylightTimeDisabled -ne 0) {
        $writeType = "Yellow"
    } else {
        $warning = [string]::Empty
        $writeValue = $true
        $writeType = "Grey"
    }

    $params = $baseParams + @{
        Name             = "Dynamic Daylight Time Enabled"
        Details          = $writeValue
        DisplayWriteType = $writeType
    }
    Add-AnalyzedResultInformation @params

    if ($warning -ne [string]::Empty) {
        $params = $baseParams + @{
            Details                = $warning
            DisplayWriteType       = "Yellow"
            DisplayCustomTabNumber = 2
            AddHtmlDetailRow       = $false
        }
        Add-AnalyzedResultInformation @params
    }

    if ([string]::IsNullOrEmpty($osInformation.TimeZone.TimeZoneKeyName)) {
        $params = $baseParams + @{
            Name             = "Time Zone Key Name"
            Details          = "Empty --- Warning Need to switch your current time zone to a different value, then switch it back to have this value populated again."
            DisplayWriteType = "Yellow"
        }
        Add-AnalyzedResultInformation @params
    }

    # .NET Supported Levels
    $currentExchangeBuild = $exchangeInformation.BuildInformation.VersionInformation
    $exSE = "ExchangeSE"
    $ex2019 = "Exchange2019"
    $ex2016 = "Exchange2016"
    $ex2013 = "Exchange2013"
    $osVersion = $osInformation.BuildInformation.MajorVersion
    $recommendedNetVersion = $null
    $netVersionDictionary = GetNetVersionDictionary

    Write-Verbose "Checking $($exchangeInformation.BuildInformation.MajorVersion) .NET Framework Support Versions"
    $isEx13CU3OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2013 -CU "CU4" | Invoke-RemotePipelineHandler -Result ([ref]$isEx13CU3OrLess)
    $isEx13CU12OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2013 -CU "CU13" | Invoke-RemotePipelineHandler -Result ([ref]$isEx13CU12OrLess)
    $isEx16CU1OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2016 -CU "CU2" | Invoke-RemotePipelineHandler -Result ([ref]$isEx16CU1OrLess)
    $isEx13CU14OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2013 -CU "CU15" | Invoke-RemotePipelineHandler -Result ([ref]$isEx13CU14OrLess)
    $isEx16CU2 = $null
    Test-ExchangeBuildEqualBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2016 -CU "CU2" | Invoke-RemotePipelineHandler -Result ([ref]$isEx16CU2)
    $isEx16CU3 = $null
    Test-ExchangeBuildEqualBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2016 -CU "CU3" | Invoke-RemotePipelineHandler -Result ([ref]$isEx16CU3)
    $isEx13CU18OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2013 -CU "CU19" | Invoke-RemotePipelineHandler -Result ([ref]$isEx13CU18OrLess)
    $isEx16CU7OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2016 -CU "CU8" | Invoke-RemotePipelineHandler -Result ([ref]$isEx16CU7OrLess)
    $isEx13CU20OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2013 -CU "CU21" | Invoke-RemotePipelineHandler -Result ([ref]$isEx13CU20OrLess)
    $isEx16CU10OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2016 -CU "CU11" | Invoke-RemotePipelineHandler -Result ([ref]$isEx16CU10OrLess)
    $isEx16CU12OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2016 -CU "CU13" | Invoke-RemotePipelineHandler -Result ([ref]$isEx16CU12OrLess)
    $isEx19CU1OrLess = $null
    Test-ExchangeBuildLessThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2019 -CU "CU2" | Invoke-RemotePipelineHandler -Result ([ref]$isEx19CU1OrLess)
    $isEx19CU14OrGreater = $null
    Test-ExchangeBuildGreaterOrEqualThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $ex2019 -CU "CU14" | Invoke-RemotePipelineHandler -Result ([ref]$isEx19CU14OrGreater)
    $isExSeRTMOrGreater = $null
    Test-ExchangeBuildGreaterOrEqualThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $exSE -CU "RTM" | Invoke-RemotePipelineHandler -Result ([ref]$isExSeRTMOrGreater)

    if ($isEx13CU3OrLess) {
        $recommendedNetVersion = $netVersionDictionary["Net4d5"]
    } elseif ($isEx13CU12OrLess -or $isEx16CU1OrLess) {
        $recommendedNetVersion = $netVersionDictionary["Net4d5d2wFix"]
    } elseif ($isEx13CU14OrLess -or $isEx16CU2 -or
        ($isEx16CU3 -and $osVersion -ne "Windows2016")) {
        $recommendedNetVersion = $netVersionDictionary["Net4d6d1wFix"]
    } elseif ($isEx13CU18OrLess -or $isEx16CU7OrLess) {
        $recommendedNetVersion = $netVersionDictionary["Net4d6d2"]
    } elseif ($isEx13CU20OrLess -or $isEx16CU10OrLess) {
        $recommendedNetVersion = $netVersionDictionary["Net4d7d1"]
    } elseif ($isEx13CU20OrLess -or $isEx16CU12OrLess -or $isEx19CU1OrLess) {
        $recommendedNetVersion = $netVersionDictionary["Net4d7d2"]
    } elseif (($isEx19CU14OrGreater -or $isExSeRTMOrGreater) -and
        ($osVersion -ne "Windows2019")) {
        $recommendedNetVersion = $netVersionDictionary["Net4d8d1"]
    } else {
        $recommendedNetVersion = $netVersionDictionary["Net4d8"]
    }

    Write-Verbose "Recommended NET Version: $recommendedNetVersion"

    if ($osInformation.NETFramework.MajorVersion -eq $recommendedNetVersion) {
        $params = $baseParams + @{
            Name                  = ".NET Framework"
            Details               = $osInformation.NETFramework.FriendlyName
            DisplayWriteType      = "Green"
            AddHtmlOverviewValues = $true
        }
        Add-AnalyzedResultInformation @params
    } else {
        $displayFriendly = $null
        Get-NETFrameworkVersion -NetVersionKey $recommendedNetVersion | Invoke-RemotePipelineHandler -Result ([ref]$displayFriendly)
        $displayValue = "{0} - Warning Recommended .NET Version is {1}" -f $osInformation.NETFramework.FriendlyName, $displayFriendly.FriendlyName
        $testValue = [PSCustomObject]@{
            CurrentValue        = $osInformation.NETFramework.FriendlyName
            MaxSupportedVersion = $recommendedNetVersion
        }
        $params = $baseParams + @{
            Name                   = ".NET Framework"
            Details                = $displayValue
            DisplayWriteType       = "Yellow"
            DisplayTestingValue    = $testValue
            HtmlDetailsCustomValue = $osInformation.NETFramework.FriendlyName
            AddHtmlOverviewValues  = $true
        }
        Add-AnalyzedResultInformation @params

        if ($osInformation.NETFramework.MajorVersion -gt $recommendedNetVersion) {
            # Generic information stating we are looking into supporting this version of .NET
            # But don't use it till we update the supportability matrix
            $displayValue = "Microsoft is working on .NET $($osInformation.NETFramework.FriendlyName) validation with Exchange" +
            " and the recommendation is to not use .NET $($osInformation.NETFramework.FriendlyName) until it is officially added to the supportability matrix."

            $params = $baseParams + @{
                Details                = $displayValue
                DisplayWriteType       = "Yellow"
                DisplayCustomTabNumber = 2
            }
            Add-AnalyzedResultInformation @params
        }

        $params = $baseParams + @{
            Details                = "More Information: https://aka.ms/HC-NetFrameworkSupport"
            DisplayWriteType       = "Yellow"
            DisplayCustomTabNumber = 2
        }
        Add-AnalyzedResultInformation @params
    }

    $displayValue = [string]::Empty
    $displayWriteType = "Yellow"
    $totalPhysicalMemory = [Math]::Round($hardwareInformation.TotalMemory / 1MB)
    $instanceCount = 0
    Write-Verbose "Evaluating PageFile Information"
    Write-Verbose "Total Memory: $totalPhysicalMemory"

    foreach ($pageFile in $osInformation.PageFile) {

        $pageFileDisplayTemplate = "{0} Size: {1}MB"
        $pageFileAdditionalDisplayValue = $null

        Write-Verbose "Working on PageFile: $($pageFile.Name)"
        Write-Verbose "Max PageFile Size: $($pageFile.MaximumSize)"
        $pageFileObj = [PSCustomObject]@{
            Name                = $pageFile.Name
            TotalPhysicalMemory = $totalPhysicalMemory
            MaxPageSize         = $pageFile.MaximumSize
            MultiPageFile       = (($osInformation.PageFile).Count -gt 1)
            RecommendedPageFile = 0
        }

        if ($pageFileObj.MaxPageSize -eq 0) {
            Write-Verbose "Unconfigured PageFile detected"
            if ([System.String]::IsNullOrEmpty($pageFileObj.Name)) {
                Write-Verbose "System-wide automatically managed PageFile detected"
                $displayValue = ($pageFileDisplayTemplate -f "System is set to automatically manage the PageFile", $pageFileObj.MaxPageSize)
            } else {
                Write-Verbose "Specific system-managed PageFile detected"
                $displayValue = ($pageFileDisplayTemplate -f $pageFileObj.Name, $pageFileObj.MaxPageSize)
            }
            $displayWriteType = "Red"
        } else {
            Write-Verbose "Configured PageFile detected"
            $displayValue = ($pageFileDisplayTemplate -f $pageFileObj.Name, $pageFileObj.MaxPageSize)
        }

        if ($exchangeInformation.BuildInformation.VersionInformation.BuildVersion -ge "15.2.0.0") {
            $recommendedPageFile = [Math]::Round($totalPhysicalMemory / 4)
            $pageFileObj.RecommendedPageFile = $recommendedPageFile
            Write-Verbose "System is running $($exchangeInformation.BuildInformation.VersionInformation.FriendlyName). Recommended PageFile Size: $recommendedPageFile"

            $recommendedPageFileWording2019 = "On $($exchangeInformation.BuildInformation.VersionInformation.FriendlyName), the recommended PageFile size is 25% ({0}MB) of the total system memory ({1}MB)."
            if ($pageFileObj.MaxPageSize -eq 0) {
                $pageFileAdditionalDisplayValue = ("Error: $recommendedPageFileWording2019" -f $recommendedPageFile, $totalPhysicalMemory)
            } elseif ($recommendedPageFile -ne $pageFileObj.MaxPageSize) {
                $pageFileAdditionalDisplayValue = ("Warning: $recommendedPageFileWording2019" -f $recommendedPageFile, $totalPhysicalMemory)
            } else {
                $displayWriteType = "Grey"
            }
        } elseif ($totalPhysicalMemory -ge 32768) {
            Write-Verbose "System is not running Exchange 2019 and has more than 32GB memory. Recommended PageFile Size: 32778MB"

            $recommendedPageFileWording32GBPlus = "PageFile should be capped at 32778MB for 32GB plus 10MB."
            if ($pageFileObj.MaxPageSize -eq 0) {
                $pageFileAdditionalDisplayValue = "Error: $recommendedPageFileWording32GBPlus"
            } elseif ($pageFileObj.MaxPageSize -eq 32778) {
                $displayWriteType = "Grey"
            } else {
                $pageFileAdditionalDisplayValue = "Warning: $recommendedPageFileWording32GBPlus"
            }
        } else {
            $recommendedPageFile = $totalPhysicalMemory + 10
            Write-Verbose "System is not running Exchange 2019 and has less than 32GB of memory. Recommended PageFile Size: $recommendedPageFile"

            $recommendedPageFileWordingBelow32GB = "PageFile is not set to total system memory plus 10MB which should be {0}MB."
            if ($pageFileObj.MaxPageSize -eq 0) {
                $pageFileAdditionalDisplayValue = ("Error: $recommendedPageFileWordingBelow32GB" -f $recommendedPageFile)
            } elseif ($recommendedPageFile -ne $pageFileObj.MaxPageSize) {
                $pageFileAdditionalDisplayValue = ("Warning: $recommendedPageFileWordingBelow32GB" -f $recommendedPageFile)
            } else {
                $displayWriteType = "Grey"
            }
        }

        $params = $baseParams + @{
            Name                = "PageFile"
            Details             = $displayValue
            DisplayWriteType    = $displayWriteType
            TestingName         = "PageFile Size $instanceCount"
            DisplayTestingValue = $pageFileObj
        }
        Add-AnalyzedResultInformation @params

        if ($null -ne $pageFileAdditionalDisplayValue) {
            $params = $baseParams + @{
                Details                = $pageFileAdditionalDisplayValue
                DisplayWriteType       = $displayWriteType
                TestingName            = "PageFile Additional Information"
                DisplayCustomTabNumber = 2
            }
            Add-AnalyzedResultInformation @params

            $params = $baseParams + @{
                Details                = "More information: https://aka.ms/HC-PageFile"
                DisplayWriteType       = $displayWriteType
                DisplayCustomTabNumber = 2
            }
            Add-AnalyzedResultInformation @params
        }

        $instanceCount++
    }

    if ($null -ne $osInformation.PageFile -and
        $osInformation.PageFile.Count -gt 1) {
        $params = $baseParams + @{
            Details                = "`r`n`t`tError: Multiple PageFiles detected. This has been known to cause performance issues, please address this."
            DisplayWriteType       = "Red"
            TestingName            = "Multiple PageFile Detected"
            DisplayTestingValue    = $true
            DisplayCustomTabNumber = 2
        }
        Add-AnalyzedResultInformation @params
    }

    if ($osInformation.PowerPlan.HighPerformanceSet) {
        $params = $baseParams + @{
            Name             = "Power Plan"
            Details          = $osInformation.PowerPlan.PowerPlanSetting
            DisplayWriteType = "Green"
        }
        Add-AnalyzedResultInformation @params
    } else {
        $params = $baseParams + @{
            Name             = "Power Plan"
            Details          = "$($osInformation.PowerPlan.PowerPlanSetting) --- Error"
            DisplayWriteType = "Red"
        }
        Add-AnalyzedResultInformation @params
    }

    $displayWriteType = "Grey"
    $displayValue = $osInformation.NetworkInformation.HttpProxy.ProxyAddress

    if (($osInformation.NetworkInformation.HttpProxy.ProxyAddress -ne "None") -and
        ($exchangeInformation.GetExchangeServer.IsEdgeServer -eq $false)) {
        $displayValue = "$($osInformation.NetworkInformation.HttpProxy.ProxyAddress) --- Warning this can cause client connectivity issues."
        $displayWriteType = "Yellow"
    }

    $params = $baseParams + @{
        Name                = "Http Proxy Setting"
        Details             = $displayValue
        DisplayWriteType    = $displayWriteType
        DisplayTestingValue = $osInformation.NetworkInformation.HttpProxy
    }
    Add-AnalyzedResultInformation @params

    if ($displayWriteType -eq "Yellow") {
        $params = $baseParams + @{
            Name             = "Http Proxy By Pass List"
            Details          = "$($osInformation.NetworkInformation.HttpProxy.ByPassList)"
            DisplayWriteType = "Yellow"
        }
        Add-AnalyzedResultInformation @params
    }

    if (($osInformation.NetworkInformation.HttpProxy.ProxyAddress -ne "None") -and
        ($exchangeInformation.GetExchangeServer.IsEdgeServer -eq $false) -and
        ($null -ne $exchangeInformation.GetExchangeServer.InternetWebProxy) -and
        ($osInformation.NetworkInformation.HttpProxy.ProxyAddress -ne
        "$($exchangeInformation.GetExchangeServer.InternetWebProxy.Host):$($exchangeInformation.GetExchangeServer.InternetWebProxy.Port)")) {
        $params = $baseParams + @{
            Details                = "Error: Exchange Internet Web Proxy doesn't match OS Web Proxy."
            DisplayWriteType       = "Red"
            TestingName            = "Proxy Doesn't Match"
            DisplayCustomTabNumber = 2
        }
        Add-AnalyzedResultInformation @params
    }

    $isExSeCU1OrGreater = $null
    Test-ExchangeBuildGreaterOrEqualThanBuild -CurrentExchangeBuild $currentExchangeBuild -Version $exSE -CU "CU1" |
        Invoke-RemotePipelineHandler -Result ([ref]$isExSeCU1OrGreater)

    $years = @(2012)
    if ($isExSeCU1OrGreater) {
        $years = @(14, 2012, 2013)
    } elseif ($exchangeInformation.GetExchangeServer.IsEdgeServer -eq $false) {
        $years += 2013
    }

    $installed = @($osInformation.VcRedistributable)
    $legacyOutdated = $false
    $legacyMissing = $false

    foreach ($year in $years) {
        $latest = Get-VisualCRedistributableLatest -Year $year -Installed $installed
        $displayWriteType = "Red"
        $displayValue = "Error --- Unknown"
        $versionName = "$year"

        if ($year -eq 14) {
            $versionName = "v14"
            $v14Info = Get-VisualCRedistributableInfo -Year $year
            $displayValue = "Redistributable is not installed. Install Visual C++ v14 x64 version $($v14Info.VersionNumber) or later."
        }

        if ($isExSeCU1OrGreater -and $year -ne 14) {
            if ($null -eq $latest) {
                continue
            }
            $displayWriteType = "Yellow"
            $displayValue = "$($latest.DisplayVersion) - No longer required by Exchange SE CU1 or later. Removal is recommended, but not required. Other applications may still require this package."
        } elseif (Test-VisualCRedistributableUpToDate -Year $year -Installed $installed) {
            $displayWriteType = "Green"
            $displayValue = "$($latest.DisplayVersion) Version is current"
        } elseif ($null -ne $latest) {
            $displayWriteType = "Yellow"
            $displayValue = "Redistributable is outdated ($($latest.DisplayVersion)). Update the Visual C++ $year version."
            if ($year -eq 14) {
                $displayValue = "Redistributable is outdated ($($latest.DisplayVersion)). Update to Visual C++ v14 x64 version $($v14Info.VersionNumber) or later."
            }
        }

        $params = $baseParams + @{
            Name             = "Visual C++ $versionName x64"
            Details          = $displayValue
            DisplayWriteType = $displayWriteType
        }
        Add-AnalyzedResultInformation @params

        if ($year -eq 14 -and $displayWriteType -ne "Green") {
            $params = $baseParams + @{
                Details                = "Download: $($v14Info.DownloadUrl)`r`n`t`tMore information: https://aka.ms/HC-LatestVC"
                DisplayWriteType       = $displayWriteType
                DisplayCustomTabNumber = 2
            }
            Add-AnalyzedResultInformation @params
        } elseif (-not $isExSeCU1OrGreater) {
            $legacyOutdated = $legacyOutdated -or $displayWriteType -eq "Yellow"
            $legacyMissing = $legacyMissing -or $displayWriteType -eq "Red"
        }
    }

    if ($legacyOutdated) {
        $params = $baseParams + @{
            Details                = "Note: Exchange requires the Visual C++ 2012 and 2013 Redistributable specifically. These are not replaced by newer versions.`r`n`t`tFor more information please visit: https://aka.ms/HC-LatestVC"
            DisplayWriteType       = "Yellow"
            DisplayCustomTabNumber = 2
        }
        Add-AnalyzedResultInformation @params
    }

    if ($legacyMissing) {
        $params = $baseParams + @{
            Details                = "ERROR: Unable to find one of the Visual C++ Redistributable Packages. This can cause a wide range of issues on the server.`r`n`t`tPlease install the missing package as soon as possible. Latest C++ Redistributable please visit: https://aka.ms/HC-LatestVC"
            DisplayWriteType       = "Red"
            DisplayCustomTabNumber = 2
        }
        Add-AnalyzedResultInformation @params
    }

    $displayValue = "False"
    $writeType = "Grey"

    if ($osInformation.ServerPendingReboot.PendingReboot) {
        $displayValue = "True --- Warning a reboot is pending and can cause issues on the server."
        $writeType = "Yellow"
    }

    $params = $baseParams + @{
        Name                = "Server Pending Reboot"
        Details             = $displayValue
        DisplayWriteType    = $writeType
        DisplayTestingValue = $osInformation.ServerPendingReboot.PendingReboot
    }
    Add-AnalyzedResultInformation @params

    if ($osInformation.ServerPendingReboot.PendingReboot -and
        $osInformation.ServerPendingReboot.PendingRebootLocations.Count -gt 0) {

        foreach ($line in $osInformation.ServerPendingReboot.PendingRebootLocations) {
            $params = $baseParams + @{
                Details                = $line
                DisplayWriteType       = "Yellow"
                DisplayCustomTabNumber = 2
                TestingName            = $line
            }
            Add-AnalyzedResultInformation @params
        }

        $params = $baseParams + @{
            Details                = "More Information: https://aka.ms/HC-RebootPending"
            DisplayWriteType       = "Yellow"
            DisplayTestingValue    = $true
            DisplayCustomTabNumber = 2
            TestingName            = "Reboot More Information"
        }
        Add-AnalyzedResultInformation @params
    }

    # cSpell:disable
    # Check and display if MSMQ is installed only
    if ($null -ne $osInformation.WindowsFeature) {
        $installedFeatures = New-Object System.Collections.Generic.List[string]

        $osInformation.WindowsFeature |
            Where-Object { @("NET-WCF-MSMQ-Activation45", "MSMQ") -contains $_.Name -and $_.Installed -eq $true } |
            ForEach-Object { $installedFeatures.Add($_.Name) }

        if ($installedFeatures.Count -gt 0) {
            $params = $baseParams + @{
                Name                = "MSMQ Windows Feature Installed"
                Details             = "$true - This feature is no longer required and can be removed."
                DisplayWriteType    = "Yellow"
                DisplayTestingValue = $true
                TestingName         = "Messaging Queuing Feature"
            }
            Add-AnalyzedResultInformation @params
        }
    } else {
        Write-Verbose "No Windows Features where collected. Unable to process."
    }
    # cSpell:enable

    if ($null -ne $osInformation.EventLogInformation) {
        $days = 7
        $testDate = (Get-Date).AddDays(-$days)
        foreach ($logType in $osInformation.EventLogInformation.Keys) {
            $logInfo = $osInformation.EventLogInformation[$logType]
            # If the log isn't at the max limit, it is possible that they just cleared the logs or on a new server. This should be rare scenario.
            if ($logInfo.LastLogEntry -gt $testDate -and
                $logInfo.FileSize -ge $logInfo.MaxSize) {
                $params = $baseParams + @{
                    Name             = "Event Log - $logType"
                    Details          = "--ERROR-- Not enough logs to cover $days days. Oldest log entry is at $($logInfo.LastLogEntry)." +
                    " This could cause issues with determining Root Cause Analysis."
                    DisplayWriteType = "Red"
                }
                Add-AnalyzedResultInformation @params
            }
        }
    }
    Write-Verbose "Completed: $($MyInvocation.MyCommand) and took $($stopWatch.Elapsed.TotalSeconds) seconds"
}
