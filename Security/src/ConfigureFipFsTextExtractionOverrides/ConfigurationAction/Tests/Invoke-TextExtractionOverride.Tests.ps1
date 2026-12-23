# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

BeforeAll {
    $Script:parentPath = Split-Path -Parent $PSScriptRoot
    . $Script:parentPath\Invoke-TextExtractionOverride.ps1
    . $Script:parentPath\..\..\Shared\Invoke-StartStopService.ps1
    . $Script:parentPath\..\..\Shared\Invoke-XmlConfigurationRemoteAction.ps1

    $command = Get-Command -Name Invoke-TextExtractionOverride
    $assignment = $command.ScriptBlock.Ast.Find({
            param($Node)
            $Node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $Node.Left.Extent.Text -eq '$remoteScriptBlockExecute'
        }, $true)
    # Run the target-server block locally with mocked dependencies instead of loading them again.
    $remoteCode = $assignment.Right.Expression.ScriptBlock.GetScriptBlock().ToString() -replace '(?m)^\s*\. \$PSScriptRoot[^\r\n]*', ''
    $Script:remoteBlock = [ScriptBlock]::Create($remoteCode.Replace('$Using:VerbosePreference', '$VerbosePreference'))
}

Describe "Invoke-TextExtractionOverride version guard" {
    BeforeEach {
        $Script:owaVersion = "15.2.2562.58"
        Mock Get-RemoteRegistryValue {
            if ($GetValue -eq "DatabasePath") {
                return $TestDrive
            }
            return $Script:owaVersion
        }
        Mock Invoke-StartStopService { $true }
        Mock Invoke-XmlConfigurationRemoteAction {
            [PSCustomObject]@{ SuccessfulExecution = $true }
        }
        Mock Write-Progress {}
    }

    It "Rejects <Version> for <Operation> without changing services or XML" -TestCases @(
        @{ Version = "15.2.2956.4"; Operation = "Allow" }
        @{ Version = "15.2.2956.4"; Operation = "Block" }
        @{ Version = "15.2.2956.4"; Operation = "Rollback" }
        @{ Version = "15.2.2956.6"; Operation = "Allow" }
        @{ Version = "15.2.3000.1"; Operation = "Rollback" }
    ) {
        param($Version, $Operation)
        $Script:owaVersion = $Version
        $arguments = [PSCustomObject]@{
            ConfigureOverride = @("Jpeg")
            Action            = $Operation
            Rollback          = $Operation -eq "Rollback"
        }

        $result = & $Script:remoteBlock -ArgumentList $arguments

        $result.SuccessfulExecution | Should -BeFalse
        $result.ErrorContext[0].ToString() | Should -Match "not supported on Exchange Server SE CU1 or later"
        $result.ServicesStarted | Should -BeNullOrEmpty
        Should -Invoke -CommandName Invoke-StartStopService -Times 0
        Should -Invoke -CommandName Invoke-XmlConfigurationRemoteAction -Times 0
    }

    It "Preserves configuration behavior on supported build <Version>" -TestCases @(
        @{ Version = "15.2.1544.9" }
        @{ Version = "15.2.1748.55" }
        @{ Version = "15.2.2562.58" }
    ) {
        param($Version)
        $Script:owaVersion = $Version
        $result = & $Script:remoteBlock -ArgumentList ([PSCustomObject]@{
                ConfigureOverride = @("Jpeg")
                Action            = "Allow"
                Rollback          = $false
            })

        $result.SuccessfulExecution | Should -BeTrue
        $result.ServicesStarted | Should -BeTrue
        $result.ErrorContext.Count | Should -Be 0
        Should -Invoke -CommandName Invoke-StartStopService -Times 1 -ParameterFilter { $Action -eq "Stop" }
        Should -Invoke -CommandName Invoke-StartStopService -Times 1 -ParameterFilter { $Action -eq "Start" }
        Should -Invoke -CommandName Invoke-XmlConfigurationRemoteAction -Times 1
    }

    It "Does not change services or XML when the version cannot be detected" {
        $Script:owaVersion = $null
        $result = & $Script:remoteBlock -ArgumentList ([PSCustomObject]@{
                ConfigureOverride = @("Jpeg")
                Action            = "Allow"
                Rollback          = $false
            })

        $result.SuccessfulExecution | Should -BeFalse
        $result.ErrorContext[0].ToString() | Should -Match "Unable to get OWA Version"
        $result.ServicesStarted | Should -BeNullOrEmpty
        Should -Invoke -CommandName Invoke-StartStopService -Times 0
        Should -Invoke -CommandName Invoke-XmlConfigurationRemoteAction -Times 0
    }
}
