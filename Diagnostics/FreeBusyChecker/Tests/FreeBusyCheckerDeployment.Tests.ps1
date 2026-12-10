# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[CmdletBinding()]
param()

BeforeAll {
    $Script:componentPath = Split-Path -Parent $PSScriptRoot
    . $PSScriptRoot\..\Functions\HybridGraphFunctions.ps1
    . $PSScriptRoot\..\..\..\.build\BuildFunctions\Get-ExpandedScriptContent.ps1

    $Script:mainPath = Join-Path -Path $Script:componentPath -ChildPath "FreeBusyChecker.ps1"
    $Script:sourceAst = [System.Management.Automation.Language.Parser]::ParseFile($Script:mainPath, [ref]$null, [ref]$null)
    $expanded = (Get-ExpandedScriptContent -File $Script:mainPath) -join "`n"
    $Script:expandedAst = [System.Management.Automation.Language.Parser]::ParseInput($expanded, [ref]$null, [ref]$null)
    $Script:requiredHelpers = @(
        "Get-ExchangeSettingOverride", "Get-ExSetupFileVersionInfo", "Get-ExchangeBuildVersionInformation", "Get-FreeBusyExchangeVersionInformation", "Get-CloudServiceEndpoint",
        "Get-NewJsonWebToken", "Get-NewOAuthToken",
        "New-ApiPermissionObject", "Invoke-GraphApiRequest", "Invoke-FreeBusyDirectoryGraphQuery", "Test-GraphApiEndpoint"
    )

    function Get-TestStartupCode {
        param(
            [System.Management.Automation.Language.ScriptBlockAst]$Ast
        )

        $guard = $Ast.BeginBlock.Statements | Where-Object {
            $_ -is [System.Management.Automation.Language.TryStatementAst] -and
            $_.Extent.Text -match "Unable to load FreeBusyChecker helper files"
        }
        if (@($guard).Count -ne 1) {
            throw "Expected one dependency-loading guard in the actual script startup."
        }
        return '$helperLoadPreference = $ErrorActionPreference' + "`n" + $guard.Extent.Text
    }

    function Invoke-TestStartupProbe {
        param(
            [string]$Path
        )

        $instance = [PowerShell]::Create()
        try {
            $null = $instance.AddCommand($Path)
            $output = @()
            $invocationFailure = $null
            try {
                $output = @($instance.Invoke())
            } catch {
                $invocationFailure = $_.Exception.GetBaseException().Message
            }
            $errors = @($instance.Streams.Error | ForEach-Object { $_.ToString() })
            if ($errors.Count -eq 0 -and $null -ne $invocationFailure) {
                $errors = @($invocationFailure)
            }
            return [PSCustomObject]@{
                Output = $output
                Errors = $errors
            }
        } finally {
            $instance.Dispose()
        }
    }
}

Describe "FreeBusyChecker deployment and dependency loading" {
    It "stops an incomplete source copy with standalone deployment guidance" {
        $directory = New-Item -Path (Join-Path -Path $TestDrive -ChildPath "incomplete/Functions") -ItemType Directory -Force
        Copy-Item -Path (Join-Path -Path $Script:componentPath -ChildPath "Functions/HybridGraphFunctions.ps1") -Destination $directory.FullName
        Test-Path -Path (Join-Path -Path $directory.FullName -ChildPath "HybridGraphFunctions.ps1") -PathType Leaf | Should -BeTrue
        $probePath = Join-Path -Path $directory.Parent.FullName -ChildPath "StartupProbe.ps1"
        $startup = Get-TestStartupCode -Ast $Script:sourceAst
        Set-Content -Path $probePath -Value "$startup`n'Startup completed'" -Encoding utf8

        $result = Invoke-TestStartupProbe -Path $probePath

        $result.Output | Should -BeNullOrEmpty
        $result.Errors.Count | Should -Be 1
        $result.Errors[0] | Should -Match "standalone built FreeBusyChecker.ps1"
        $result.Errors[0] | Should -Match "including Shared"
        $result.Errors[0] | Should -Not -Match "Assessment.*null"
    }

    It "loads all embedded helpers from an otherwise empty standalone directory" {
        $directory = New-Item -Path (Join-Path -Path $TestDrive -ChildPath "standalone") -ItemType Directory
        $probePath = Join-Path -Path $directory.FullName -ChildPath "StartupProbe.ps1"
        $startup = Get-TestStartupCode -Ast $Script:expandedAst
        $probe = @'
[CmdletBinding()]
param()
begin {
    $ErrorActionPreference = "Continue"
__STARTUP__
}
end {
    [PSCustomObject]@{
        GraphApiEndpoint = (Get-CloudServiceEndpoint -EndpointName "Global").GraphApiEndpoint
        ErrorPreference = [string]$ErrorActionPreference
        Helpers = @(Get-Command -Name Get-ExchangeSettingOverride, Get-ExSetupFileVersionInfo, Get-ExchangeBuildVersionInformation, Get-FreeBusyExchangeVersionInformation, Get-CloudServiceEndpoint, Get-NewJsonWebToken, Get-NewOAuthToken, New-ApiPermissionObject, Invoke-GraphApiRequest, Invoke-FreeBusyDirectoryGraphQuery, Test-GraphApiEndpoint -CommandType Function -ErrorAction Stop | Select-Object -ExpandProperty Name)
    }
}
'@
        Set-Content -Path $probePath -Value $probe.Replace("__STARTUP__", $startup) -Encoding utf8
        $result = Invoke-TestStartupProbe -Path $probePath

        $result.Errors | Should -BeNullOrEmpty
        $result.Output.Count | Should -Be 1
        $result.Output[0].GraphApiEndpoint | Should -Be "https://graph.microsoft.com"
        $result.Output[0].ErrorPreference | Should -Be "Continue"
        foreach ($helper in $Script:requiredHelpers) {
            $result.Output[0].Helpers | Should -Contain $helper
        }
        @(Get-ChildItem -Path $directory.FullName -Directory).Count | Should -Be 0
    }

    It "contains no unresolved file imports in the standalone script" {
        $dotSources = @($Script:expandedAst.FindAll({
                    param($node)
                    $node -is [System.Management.Automation.Language.CommandAst] -and
                    $node.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot
                }, $true))

        $dotSources.Count | Should -Be 0
    }

    It "does not load Exchange Online PowerShell as a startup requirement" {
        foreach ($ast in @($Script:sourceAst, $Script:expandedAst)) {
            $ast.ScriptRequirements.RequiredModules.Name | Should -Not -Contain "ExchangeOnlineManagement"
            $ast.ScriptRequirements.RequiredModules.Name | Should -Contain "ActiveDirectory"
        }
    }

    It "rejects a failed cloud endpoint lookup before constructing findings" {
        Mock Get-CloudServiceEndpoint { throw "Endpoint helper unavailable" }
        Mock Add-FreeBusyHybridFinding {}

        { Get-FreeBusyHybridAssessment -Server "EXCH01" -TargetDomains @("contoso.example") } |
            Should -Throw "*Endpoint helper unavailable*"
        Should -Invoke Add-FreeBusyHybridFinding -Times 0
    }

    It "does not construct a partial assessment from missing cloud endpoint data" {
        Mock Get-CloudServiceEndpoint { $null }
        Mock Add-FreeBusyHybridFinding {}

        { Get-FreeBusyHybridAssessment -Server "EXCH01" -TargetDomains @("contoso.example") } |
            Should -Throw "*cloud endpoints*"
        Should -Invoke Add-FreeBusyHybridFinding -Times 0
    }
}
