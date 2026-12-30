# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester testing file')]
[CmdletBinding()]
param()

BeforeAll {
    . $PSScriptRoot\..\Get-LsaProtectionStatus.ps1
    $script:bootTime = Get-Date "2026-01-10 08:00"
    Mock Get-CimInstance { [PSCustomObject]@{ LastBootUpTime = $script:bootTime } }
    Mock Get-WinEvent { throw "No events were found" }
}

Describe "Get-LsaProtectionStatus" {

    It "Reports active only from an event logged since the last restart" {
        Mock Get-ItemProperty { [PSCustomObject]@{ RunAsPPL = 0 } }
        Mock Get-WinEvent { [PSCustomObject]@{ Id = 12 } } -ParameterFilter { $FilterHashtable.Id -eq 12 -and $FilterHashtable.StartTime -eq $script:bootTime }

        Get-LsaProtectionStatus | Should -BeLike "LSA protection is active.*"
    }

    It "Does not report active when only the registry value <Value> is set" -TestCases @(
        @{ Value = 1 }
        @{ Value = 2 }
    ) {
        param($Value)
        $script:runAsPPL = $Value
        Mock Get-ItemProperty { [PSCustomObject]@{ RunAsPPL = $script:runAsPPL } }

        Get-LsaProtectionStatus | Should -BeLike "*configured (RunAsPPL=$Value), but not confirmed as active*"
    }

    It "Reports not enabled when the registry value is <Name>" -TestCases @(
        @{ Name = "0"; Values = [PSCustomObject]@{ RunAsPPL = 0 } }
        @{ Name = "missing"; Values = [PSCustomObject]@{ Other = 1 } }
    ) {
        param($Values)
        $script:registryValues = $Values
        Mock Get-ItemProperty { $script:registryValues }

        Get-LsaProtectionStatus | Should -BeLike "*not enabled*"
    }
}
