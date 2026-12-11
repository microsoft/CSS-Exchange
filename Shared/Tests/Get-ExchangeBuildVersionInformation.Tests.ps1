# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingInvokeExpression', '', Justification = 'Pester testing file')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Pester testing file')]
[CmdletBinding()]
param()
BeforeAll {
    $Script:parentPath = (Split-Path -Parent $PSScriptRoot)
    . $Script:parentPath\Get-ExchangeBuildVersionInformation.ps1

    <#
        Add overrides only when security expectations differ from the latest-SU/newer-HU defaults.
        For example, when Sep26SUv2 was the newest release, it added security fixes:
        Sep26SU was no longer secure, and Sep26SUv2 was secure.

        $Script:securityOverrides = @{
            ExchangeSE = @{
                RTM = @{
                    ReviewedLatestBuild = "15.2.2562.53"
                    Reason              = "Sep26SUv2 adds security fixes not included in Sep26SU."
                    Builds              = @{
                        "15.2.2562.49" = $false # Sep26SU
                        "15.2.2562.53" = $true  # Sep26SUv2
                    }
                }
            }
        }

        This is a historical example, not an active override.
        ReviewedLatestBuild forces renewed review when a newer catalog build is added.
    #>
    $Script:securityOverrides = @{}

    function Get-ExpectedSecureBuilds {
        [CmdletBinding()]
        [OutputType([hashtable])]
        param(
            [hashtable]$CatalogCU,
            [bool]$SecuritySupported = $true,
            [hashtable]$Override
        )
        $updates = $CatalogCU.SU
        if ($null -eq $updates) { $updates = @{} }

        foreach ($name in $updates.Keys) {
            if ($name -notmatch '^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\d{2}(SU(v[1-9]\d*)?|HU)$') {
                throw "Release $name needs an explicit classification in the test security policy."
            }
        }

        $latestSU = $updates.Keys |
            Where-Object { $_ -match 'SU$' } |
            ForEach-Object { [System.Version]$updates[$_] } |
            Sort-Object -Descending |
            Select-Object -First 1
        $boundary = if ($null -eq $latestSU) { [System.Version]$CatalogCU.CU } else { $latestSU }
        $expectedBuilds = @{}
        foreach ($build in @($CatalogCU.CU) + @($updates.Values)) {
            $expectedBuilds[([System.Version]$build).ToString()] = $false
        }
        $expectedBuilds[$CatalogCU.CU] = $SecuritySupported -and $null -eq $latestSU

        foreach ($name in $updates.Keys) {
            $build = [System.Version]$updates[$name]
            if ($SecuritySupported -and
                ($build -eq $latestSU -or ($name -match 'HU$' -and $build -gt $boundary))) {
                $expectedBuilds[$build.ToString()] = $true
            }
        }

        if ($null -ne $Override) {
            $latestBuild = $expectedBuilds.Keys |
                ForEach-Object { [System.Version]$_ } |
                Sort-Object -Descending |
                Select-Object -First 1
            if ($Override.ReviewedLatestBuild -ne $latestBuild.ToString()) {
                throw "Security override expired. Review it against newest catalog build $latestBuild."
            }
            if ([string]::IsNullOrWhiteSpace($Override.Reason) -or $Override.Builds.Count -eq 0) {
                throw "Security override needs exact Builds and a Reason."
            }
            foreach ($entry in $Override.Builds.GetEnumerator()) {
                if (-not $expectedBuilds.ContainsKey($entry.Key) -or $entry.Value -isnot [bool]) {
                    throw "Security override build $($entry.Key) needs a catalog build and a Boolean expectation."
                }
                $expectedBuilds[$entry.Key] = $entry.Value
            }
        }

        foreach ($name in $updates.Keys) {
            $build = $updates[$name]
            if ($SecuritySupported -and $name -match 'SUv\d+$' -and [System.Version]$build -gt $boundary -and
                ($null -eq $Override -or -not $Override.Builds.ContainsKey($build))) {
                throw "Reissued SU $name build $build requires an explicit security override."
            }
        }
        return $expectedBuilds
    }

    function Invoke-ProcessSUProcess {
        [CmdletBinding()]
        param(
            [Parameter(Mandatory = $true)]
            [string]$Product,
            [Parameter(Mandatory = $true)]
            [string]$CU,
            [bool]$IsSupportedBuild = $true,
            [bool]$SecuritySupported = $true
        )
        $catalogCU = (GetExchangeBuildDictionary)[$Product][$CU]
        $catalogCU.CU | Should -Not -BeNullOrEmpty -Because "$Product $CU must have a catalog base build"
        $override = if ($Script:securityOverrides.ContainsKey($Product)) {
            $Script:securityOverrides[$Product][$CU]
        }
        $expectedBuilds = Get-ExpectedSecureBuilds -CatalogCU $catalogCU -SecuritySupported $SecuritySupported -Override $override

        foreach ($entry in $expectedBuilds.GetEnumerator()) {
            $actual = Get-ExchangeBuildVersionInformation -FileVersion $entry.Key
            $because = "$Product $CU build $($entry.Key) must match its catalog-derived security expectation"
            $actual.IsKnownBuild | Should -BeTrue -Because $because
            $actual.IsUnknownNewerBuild | Should -BeFalse -Because $because
            $actual.MajorVersion | Should -Be $Product -Because $because
            $actual.CU | Should -Be $CU -Because $because
            $actual.BuildVersion | Should -Be ([System.Version]$entry.Key) -Because $because
            $actual.IsSupportedBuild | Should -Be $IsSupportedBuild -Because $because
            $actual.IsRevisionBuildSecure | Should -Be $entry.Value -Because $because
            $actual.PSObject.Properties.Name | Should -Not -Contain "Supported"
            $actual.PSObject.Properties.Name | Should -Not -Contain "LatestSU"
        }
    }
}

Describe "Testing Get-ExchangeBuildVersionInformation.ps1" {

    Context "Parse AdminDisplayVersion CU Build ServerVersion Object" {
        BeforeAll {
            [object]$e19CU11ServerVersion = Import-Clixml $Script:parentPath\Tests\E19CU11AdminDisplayVersion.xml
            $Script:results = Get-ExchangeBuildVersionInformation -AdminDisplayVersion $e19CU11ServerVersion
        }

        It "Return the final E19CU11 version object" {
            $results.MajorVersion | Should -Be "Exchange2019"
            $results.FriendlyName | Should -Be  "Exchange 2019 CU11"
            $results.BuildVersion.ToString() | Should -Be "15.2.986.5"
            $results.CU | Should -Be "CU11"
            $results.ReleaseDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"9/28/2021", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.ExtendedSupportDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"10/14/2025", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.IsSupportedBuild | Should -Be $false
            $results.IsRevisionBuildSecure | Should -Be $false
            $results.IsKnownBuild | Should -BeTrue
            $results.IsUnknownNewerBuild | Should -BeFalse
            $results.ADLevel.SchemaValue | Should -Be 17003
            $results.ADLevel.MESOValue | Should -Be 13242
            $results.ADLevel.OrgValue | Should -Be 16759
        }
    }

    Context "Parse AdminDisplayVersion CU Build String Object" {
        BeforeAll {
            [string]$e19CU11 = "Version 15.2 (Build 986.5)"
            $Script:results = Get-ExchangeBuildVersionInformation -AdminDisplayVersion $e19CU11
        }

        It "Return the final E19CU11 version object" {
            $results.MajorVersion | Should -Be "Exchange2019"
            $results.FriendlyName | Should -Be  "Exchange 2019 CU11"
            $results.BuildVersion.ToString() | Should -Be "15.2.986.5"
            $results.CU | Should -Be "CU11"
            $results.ReleaseDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"9/28/2021", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.ExtendedSupportDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"10/14/2025", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.IsSupportedBuild | Should -Be $false
            $results.IsRevisionBuildSecure | Should -Be $false
            $results.IsKnownBuild | Should -BeTrue
            $results.IsUnknownNewerBuild | Should -BeFalse
            $results.ADLevel.SchemaValue | Should -Be 17003
            $results.ADLevel.MESOValue | Should -Be 13242
            $results.ADLevel.OrgValue | Should -Be 16759
        }
    }

    Context "Parse FileVersion String Object" {
        BeforeAll {
            [string]$fileVersion = "15.2.1118.15"
            $Script:results = Get-ExchangeBuildVersionInformation -FileVersion $fileVersion
        }

        It "Return the final E19CU12 Oct22SU version object" {
            $results.MajorVersion | Should -Be "Exchange2019"
            $results.FriendlyName | Should -Be "Exchange 2019 CU12 Oct22SU"
            $results.BuildVersion.ToString() | Should -Be "15.2.1118.15"
            $results.CU | Should -Be "CU12"
            $results.ReleaseDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"04/20/2022", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.ExtendedSupportDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"10/14/2025", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.IsSupportedBuild | Should -Be $false
            $results.IsRevisionBuildSecure | Should -Be $false
            $results.ADLevel.SchemaValue | Should -Be 17003
            $results.ADLevel.MESOValue | Should -Be 13243
            $results.ADLevel.OrgValue | Should -Be 16760
        }
    }

    Context "Testing Unsupported CU Exchange 2019 CU 10 Jul21SU" {
        BeforeAll {
            [string]$fileVersion = "15.02.0922.013"
            $Script:results = Get-ExchangeBuildVersionInformation -FileVersion $fileVersion
        }

        It "Return the final E19CU10 Jul21SU version object" {
            $results.MajorVersion | Should -Be "Exchange2019"
            $results.FriendlyName | Should -Be "Exchange 2019 CU10 Jul21SU"
            $results.BuildVersion.ToString() | Should -Be "15.2.922.13"
            $results.CU | Should -Be "CU10"
            $results.ReleaseDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"06/29/2021", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.ExtendedSupportDate | Should -Be ([System.Convert]::ToDateTime([DateTime]"10/14/2025", [System.Globalization.DateTimeFormatInfo]::InvariantInfo))
            $results.IsSupportedBuild | Should -Be $false
            $results.IsRevisionBuildSecure | Should -Be $false
            $results.IsKnownBuild | Should -BeTrue
            $results.IsUnknownNewerBuild | Should -BeFalse
            $results.ADLevel.SchemaValue | Should -Be 17003
            $results.ADLevel.MESOValue | Should -Be 13241
            $results.ADLevel.OrgValue | Should -Be 16758
        }
    }

    Context "Testing Exchange CU Build Lookups" {
        It "Exchange 2013 CU23" {
            $results = Get-ExchangeBuildVersionInformation -Version "Exchange2013" -CU "CU23"
            $results.BuildVersion.ToString() | Should -Be "15.0.1497.2"
            $results.FriendlyName | Should -Be "Exchange 2013 CU23"
        }

        It "Exchange 2013 CU23 Jan23SU" {
            $results = Get-ExchangeBuildVersionInformation -Version "Exchange2013" -CU "CU23" -SU "Jan23SU"
            $results.BuildVersion.ToString() | Should -Be "15.0.1497.45"
            $results.FriendlyName | Should -Be "Exchange 2013 CU23 Jan23SU"
        }

        It "Exchange 2016 CU22" {
            $results = Get-ExchangeBuildVersionInformation -Version "Exchange2016" -CU "CU22"
            $results.BuildVersion.ToString() | Should -Be "15.1.2375.7"
            $results.FriendlyName | Should -Be "Exchange 2016 CU22"
        }

        It "Exchange 2016 CU22 Jan23SU - Should Be CU22 Base" {
            $results = Get-ExchangeBuildVersionInformation -Version "Exchange2016" -CU "CU22" -SU "Jan23SU"
            $results.BuildVersion.ToString() | Should -Be "15.1.2375.7"
            $results.FriendlyName | Should -Be "Exchange 2016 CU22"
        }

        It "Exchange 2019 CU12" {
            $results = Get-ExchangeBuildVersionInformation -Version "Exchange2019" -CU "CU12"
            $results.BuildVersion.ToString() | Should -Be "15.2.1118.7"
            $results.FriendlyName | Should -Be "Exchange 2019 CU12"
        }

        It "Exchange 2019 CU23 - Should be NULL" {
            $results = Get-ExchangeBuildVersionInformation -Version "Exchange2019" -CU "CU23"
            $results.BuildVersion | Should -Be $null
        }
    }

    Context "Testing FindBySUName" {
        It "Nov22SU" {
            $results = Get-ExchangeBuildVersionInformation -FindBySUName "Nov22SU"
            $results.Count | Should -Be 5
        }

        It "Nov26SU is available only for Exchange SE" {
            $results = @(Get-ExchangeBuildVersionInformation -FindBySUName "Nov26SU")
            $results.Count | Should -Be 2
            ($results.MajorVersion | Sort-Object -Unique) | Should -Be @("ExchangeSE")
            ($results.FriendlyName | Sort-Object) | Should -Be @(
                "Exchange SE CU1 Nov26SU"
                "Exchange SE RTM Nov26SU"
            )
            (($results.BuildVersion | ForEach-Object { $_.ToString() }) | Sort-Object) | Should -Be @(
                "15.2.2562.57"
                "15.2.2956.5"
            )

            foreach ($result in $results) {
                $result.IsKnownBuild | Should -BeTrue
                $result.IsUnknownNewerBuild | Should -BeFalse
            }
        }
    }

    Context "Build recognition for Exchange SE" {
        BeforeAll {
            $productCatalog = (GetExchangeBuildDictionary)["ExchangeSE"]
            $Script:latestCUEntry = $productCatalog.GetEnumerator() |
                Sort-Object -Property { [System.Version]$_.Value.CU } -Descending |
                Select-Object -First 1
        }

        It "identifies an unknown newer CU while preserving AD levels without warnings" {
            $expected = Get-ExchangeBuildVersionInformation -FileVersion $latestCUEntry.Value.CU
            $warnings = @()
            $actual = Get-ExchangeBuildVersionInformation -FileVersion "15.2.9999.9" -WarningVariable warnings
            $actual.IsKnownBuild | Should -BeFalse
            $actual.IsUnknownNewerBuild | Should -BeTrue
            $actual.IsRevisionBuildSecure | Should -BeFalse
            $actual.MajorVersion | Should -Be "ExchangeSE"
            $actual.CU | Should -Be $latestCUEntry.Key
            $actual.ADLevel.SchemaValue | Should -Be $expected.ADLevel.SchemaValue
            $actual.ADLevel.MESOValue | Should -Be $expected.ADLevel.MESOValue
            $actual.ADLevel.OrgValue | Should -Be $expected.ADLevel.OrgValue
            $warnings.Count | Should -Be 0
        }

        It "does not treat an unlisted revision gap as newer" {
            # 15.2.2562.30 is unlisted between Oct25SU (.29) and Dec25SU (.35).
            # It is unknown, but not newer than the latest known build for this CU.
            $actual = Get-ExchangeBuildVersionInformation -FileVersion "15.2.2562.30"
            $actual.IsKnownBuild | Should -BeFalse
            $actual.IsUnknownNewerBuild | Should -BeFalse
            $actual.IsRevisionBuildSecure | Should -BeFalse
            $actual.MajorVersion | Should -Be "ExchangeSE"
            $actual.CU | Should -Be "RTM"
        }
    }

    Context "Latest SU Results" {
        It "checks every catalog build in the three newest Exchange SE CUs" {
            $catalog = (GetExchangeBuildDictionary).ExchangeSE
            $catalog.Count | Should -BeGreaterThan 0
            $latestCUs = @($catalog.Keys |
                    Sort-Object -Property { [System.Version]$catalog[$_].CU } -Descending |
                    Select-Object -First 3)
            for ($index = 0; $index -lt $latestCUs.Count; $index++) {
                $supported = $index -lt 2
                Invoke-ProcessSUProcess -Product "ExchangeSE" -CU $latestCUs[$index] -IsSupportedBuild $supported -SecuritySupported $supported
            }
        }

        It "keeps Exchange 2019 CU15 builds eligible but not secure" {
            Invoke-ProcessSUProcess -Product "Exchange2019" -CU "CU15" -SecuritySupported $false
        }
    }
}
