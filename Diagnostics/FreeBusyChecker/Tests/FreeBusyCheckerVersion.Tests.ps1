# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[CmdletBinding()]
param()

BeforeAll {
    . $PSScriptRoot\..\Functions\HybridGraphFunctions.ps1

    function Get-ExchangeServer {
        [CmdletBinding()]
        param()
    }
}

Describe "FreeBusyChecker HealthChecker-based version detection" {
    BeforeEach {
        $Script:exchangeServer = [PSCustomObject]@{
            Name                = "EXCH01"
            Fqdn                = "EXCH01.contoso.local"
            ServerRole          = "Mailbox"
            AdminDisplayVersion = "Version 15.2 (Build 2562.17)"
        }
        Mock Get-ExchangeServer { $Script:exchangeServer }
        Mock Get-ExSetupFileVersionInfo { [PSCustomObject]@{ FileVersion = "15.2.2562.56" } }
        Mock Add-ScriptBlockInjection { {} }
        Mock Invoke-ScriptBlockHandler { [PSCustomObject]@{ FileVersion = "15.2.2562.41" } }
    }

    It "uses the shared HealthChecker reader locally without remoting" {
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01.contoso.local"

        $result.MinimumGraphBuild | Should -Be ([version]"15.2.2562.41")
        $result.Servers[0].InstalledBuild | Should -Be ([version]"15.2.2562.56")
        $result.Servers[0].Source | Should -Be "Local ExSetup.exe (HealthChecker reader)"
        $result.Servers[0].Details | Should -Match "15.2.2562.56"
        Should -Invoke Get-ExSetupFileVersionInfo -Times 1
        Should -Invoke Invoke-ScriptBlockHandler -Times 0
    }

    It "enforces the actual feature boundary for <Build>" -ForEach @(
        @{ Build = "15.2.2562.40"; Expected = "Unsupported" }
        @{ Build = "15.2.2562.41"; Expected = "Supported" }
        @{ Build = "15.2.2562.56"; Expected = "Supported" }
        @{ Build = "15.2.1748.55"; Expected = "Unsupported" }
        @{ Build = "15.1.2507.66"; Expected = "Unsupported" }
    ) {
        Mock Get-ExSetupFileVersionInfo { [PSCustomObject]@{ FileVersion = $Build } }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01"

        $result.Servers[0].GraphSupport | Should -Be $Expected
        $result.Servers[0].InstalledBuild.ToString() | Should -Be $Build
    }

    It "shows the Exchange Shell fallback without claiming hotfix verification" {
        Mock Get-ExSetupFileVersionInfo { $null }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01" -WarningAction SilentlyContinue

        $result.Servers[0].InstalledBuild | Should -BeNullOrEmpty
        $result.Servers[0].GraphSupport | Should -Be "Unknown"
        $result.Servers[0].Source | Should -Match "AdminDisplayVersion"
        $result.Servers[0].Details | Should -Match "CU baseline only"
        $result.Servers[0].Details | Should -Match "2562.17"
    }

    It "does not infer an installed hotfix even from a high AD display revision" {
        $Script:exchangeServer.AdminDisplayVersion = "Version 15.2 (Build 2562.56)"
        Mock Get-ExSetupFileVersionInfo { $null }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01" -WarningAction SilentlyContinue

        $result.Servers[0].GraphSupport | Should -Be "Unknown"
    }

    It "identifies a clearly unsupported product from the Exchange Shell baseline" {
        $Script:exchangeServer.AdminDisplayVersion = "Version 15.2 (Build 1748.10)"
        Mock Get-ExSetupFileVersionInfo { $null }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01" -WarningAction SilentlyContinue

        $result.Servers[0].GraphSupport | Should -Be "Unsupported"
        $result.Servers[0].InstalledBuild | Should -BeNullOrEmpty
    }

    It "reports the reason for a local read failure without calling the server offline" {
        Mock Get-ExSetupFileVersionInfo { throw "Local binary read denied" }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01" -WarningAction SilentlyContinue

        $result.Servers[0].Details | Should -Match "Local binary read denied"
        $result.Servers[0].Details | Should -Not -Match "offline"
        $result.Servers[0].GraphSupport | Should -Be "Unknown"
    }

    It "preserves errors reported through the shared reader's catch callback" {
        Mock Get-ExSetupFileVersionInfo {
            try {
                throw "ExSetup lookup failed inside the shared reader"
            } catch {
                & $CatchActionFunction
            }
            $null
        }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01" -WarningAction SilentlyContinue

        $result.Servers[0].Details | Should -Match "ExSetup lookup failed inside the shared reader"
    }

    It "does not certify a partial file version" {
        Mock Get-ExSetupFileVersionInfo { [PSCustomObject]@{ FileVersion = "15.2.2562" } }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01" -WarningAction SilentlyContinue

        $result.Servers[0].GraphSupport | Should -Be "Unknown"
        $result.Servers[0].InstalledBuild | Should -BeNullOrEmpty
    }

    It "uses the remote execution helper only for another server" {
        $remote = [PSCustomObject]@{
            Name = "EXCH02"; Fqdn = "EXCH02.contoso.local"; ServerRole = "Mailbox"
            AdminDisplayVersion = "Version 15.2 (Build 2562.17)"
        }
        Mock Get-ExchangeServer { @($Script:exchangeServer, $remote) }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01"

        $result.Servers.Count | Should -Be 2
        $result.Servers[1].Source | Should -Be "Remote ExSetup.exe (HealthChecker reader)"
        $result.Servers[1].GraphSupport | Should -Be "Supported"
        Should -Invoke Get-ExSetupFileVersionInfo -Times 1
        Should -Invoke Invoke-ScriptBlockHandler -Times 1 -ParameterFilter { $ComputerName -eq "EXCH02.contoso.local" }
    }

    It "retains remote collection errors rather than assuming an offline host" {
        $Script:exchangeServer.Name = "EXCH02"
        $Script:exchangeServer.Fqdn = "EXCH02.contoso.local"
        Mock Invoke-ScriptBlockHandler { throw "Remote read access denied" }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01" -WarningAction SilentlyContinue

        $result.Servers[0].Details | Should -Match "Remote read access denied"
        $result.Servers[0].Source | Should -Match "AdminDisplayVersion"
        $result.Servers[0].GraphSupport | Should -Be "Unknown"
    }

    It "does not certify a build absent from the shared catalog's product families" {
        Mock Get-ExSetupFileVersionInfo { [PSCustomObject]@{ FileVersion = "16.0.1000.1" } }
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01"

        $result.Servers[0].GraphSupport | Should -Be "Unknown"
    }

    It "does not query Edge Transport as a Graph availability server" {
        $Script:exchangeServer.ServerRole = "Edge"
        $result = Get-FreeBusyExchangeVersionInformation -Server "EXCH01"

        $result.Servers.Count | Should -Be 0
        Should -Invoke Get-ExSetupFileVersionInfo -Times 0
    }
}
