# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '', Justification = 'Pester testing file')]
[CmdletBinding()]
param()

BeforeAll {
    . $PSScriptRoot\..\Get-ProcessUnexpectedModule.ps1

    function Get-TestModule {
        param([string]$Name, [string]$Company)
        [PSCustomObject]@{
            ModuleName      = $Name
            FileName        = "C:\Windows\System32\$Name"
            FileVersionInfo = [PSCustomObject]@{ CompanyName = $Company; FileVersion = "1.0.0.0" }
        }
    }

    function Get-TestProcess {
        param([ScriptBlock]$GetModules, [int]$Id = 700)
        [PSCustomObject]@{ Id = $Id; Path = $null } |
            Add-Member -MemberType ScriptMethod -Name get_Modules -Value $GetModules -PassThru
    }

    $allowList = @("Microsoft Corporation")
}

Describe "Get-ProcessUnexpectedModule" {

    It "Reports only modules outside the company allow list, including those without a company" {
        $script:testModules = @(
            (Get-TestModule "kernel32.dll" "Microsoft Corporation"),
            (Get-TestModule "filter.dll" "Contoso Security"),
            (Get-TestModule "unknown.dll" "")
        )
        Mock Get-Process { Get-TestProcess { $script:testModules } }

        $result = Get-ProcessUnexpectedModule -ProcessName "lsass" -CompanyNameAllowList $allowList

        $result.Checked | Should -BeTrue
        $result.Modules.Count | Should -Be 2
        $result.Modules[0] | Should -BeLike "*filter.dll COMPANY: Contoso Security*"
        $result.Modules[1] | Should -BeLike "*unknown.dll*"
    }

    It "Returns an empty list when every module is allowed" {
        $script:testModules = @(Get-TestModule "kernel32.dll" "Microsoft Corporation")
        Mock Get-Process { Get-TestProcess { $script:testModules } }

        $result = Get-ProcessUnexpectedModule -ProcessName "lsass" -CompanyNameAllowList $allowList

        $result.Checked | Should -BeTrue
        $result.Modules.Count | Should -Be 0
    }

    It "Reports the process as not checked when access to the modules is denied" {
        Mock Get-Process { Get-TestProcess { throw (New-Object ComponentModel.Win32Exception 5) } }

        $result = Get-ProcessUnexpectedModule -ProcessName "lsass" -CompanyNameAllowList $allowList

        $result.Checked | Should -BeFalse
        $result.Reason | Should -BeLike "*RunAsPPL*"
    }

    It "Reports the process as not checked when a real Process object cannot list its modules" {
        # .NET always refuses to list the modules of the System process.
        $script:systemProcess = Get-Process -Id 4
        Mock Get-Process { $script:systemProcess }

        (Get-ProcessUnexpectedModule -ProcessName "lsass" -CompanyNameAllowList $allowList).Checked | Should -BeFalse
    }

    It "Reports the process as not checked when the module list is empty" {
        Mock Get-Process { Get-TestProcess { } }

        $result = Get-ProcessUnexpectedModule -ProcessName "lsass" -CompanyNameAllowList $allowList

        $result.Checked | Should -BeFalse
        $result.Reason | Should -Be "The module list is empty."
    }

    It "Returns nothing when the process is not running" {
        Mock Get-Process { }

        @(Get-ProcessUnexpectedModule -ProcessName "clussvc" -CompanyNameAllowList $allowList).Count | Should -Be 0
    }

    It "Returns a separate result for each running instance" {
        $script:testModules = @(Get-TestModule "filter.dll" "Contoso Security")
        Mock Get-Process {
            Get-TestProcess { $script:testModules } -Id 701
            Get-TestProcess { throw (New-Object ComponentModel.Win32Exception 5) } -Id 702
        }

        $result = @(Get-ProcessUnexpectedModule -ProcessName "sample" -CompanyNameAllowList $allowList)

        $result.Count | Should -Be 2
        $result[0].Checked | Should -BeTrue
        $result[0].Modules[0] | Should -BeLike "PROCESS: sample PID(701)*filter.dll*"
        $result[1].Process | Should -Be "sample PID(702)"
        $result[1].Checked | Should -BeFalse
    }
}
