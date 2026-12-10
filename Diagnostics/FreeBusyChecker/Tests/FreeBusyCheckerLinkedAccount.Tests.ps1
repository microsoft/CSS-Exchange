# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[CmdletBinding()]
param()

BeforeAll {
    . $PSScriptRoot\..\Functions\OnPremOAuthFunctions.ps1
    . $PSScriptRoot\..\Functions\htmlContent.ps1

    function PrintDynamicWidthLine {}
    function Get-PartnerApplication { [CmdletBinding()] param() }
    function Get-User { [CmdletBinding()] param([string]$Identity) }
    function Get-ManagementRoleAssignment { [CmdletBinding()] param([string]$RoleAssignee) }

    function Invoke-TestLinkedAccountChecks {
        $identity = PartnerApplicationCheck
        $assignee = ApplicationAccountCheck -LinkedAccountIdentity $identity
        ManagementRoleAssignmentCheck -RoleAssignee $assignee
    }
}

Describe "FreeBusyChecker linked partner application account" {
    BeforeEach {
        $Script:htmlFile = Join-Path -Path $TestDrive -ChildPath "LinkedAccountReport.html"
        $Script:html = "<table>"
        $Script:accountDn = "CN=Exchange Online-ApplicationAccount,OU=Recipients,OU=Mail Migration & Archives,DC=contoso,DC=example"
        $Script:accountPath = "contoso.example/Mail Migration & Archives/Recipients/Exchange Online-ApplicationAccount"
        $Script:accountGuid = [guid]"11111111-2222-3333-4444-555555555555"
        $Script:partnerApplication = [PSCustomObject]@{
            Enabled               = $true
            ApplicationIdentifier = "00000002-0000-0ff1-ce00-000000000000"
            Realm                 = ""
            LinkedAccount         = [PSCustomObject]@{ DistinguishedName = $Script:accountDn; ObjectGuid = $Script:accountGuid }
        }
        $Script:account = [PSCustomObject]@{
            DistinguishedName    = $Script:accountDn
            Identity             = $Script:accountPath
            Guid                 = $Script:accountGuid
            Name                 = "Exchange Online-ApplicationAccount"
            RecipientType        = "User"
            RecipientTypeDetails = "LinkedUser"
            UserAccountControl   = "NormalAccount, AccountDisabled"
        }
        Mock Get-PartnerApplication { $Script:partnerApplication }
        Mock Get-User { $Script:account }
        Mock Get-ManagementRoleAssignment {
            [PSCustomObject]@{ Name = "UserApplication assignment"; Role = "UserApplication" }
        }
    }

    It "uses the configured distinguished name in a custom OU for both lookups" {
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String
        $report = Get-Content -LiteralPath $Script:htmlFile -Raw

        Should -Invoke Get-User -Times 1 -Exactly
        Should -Invoke Get-User -Times 1 -Exactly -ParameterFilter { $Identity -eq $Script:accountDn }
        Should -Invoke Get-ManagementRoleAssignment -Times 1 -Exactly -ParameterFilter { $RoleAssignee -eq $Script:accountDn }
        $console | Should -Match "\[Pass\] LinkedAccount lookup:"
        $console | Should -Match "\[Pass\] RecipientType: Actual: User"
        $console | Should -Match "\[Pass\] RecipientTypeDetails: Actual: LinkedUser"
        $console | Should -Match "\[Pass\] UserAccountControl:"
        $console | Should -Not -Match "/Users/|reboot"
        $report | Should -Match "Configured: CN=Exchange Online-ApplicationAccount,OU=Recipients,OU=Mail Migration &amp; Archives"
        $report | Should -Match "hybrid-finding-status--pass'>Pass</span><div class='hybrid-finding-details'>Get-User resolved"
        $report | Should -Not -Match "/Users/"
    }

    It "resolves a canonical path returned by Exchange remoting and uses the confirmed DN for RBAC" {
        $Script:partnerApplication.LinkedAccount = $Script:accountPath
        $Script:account.UserAccountControl = 514
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String

        Should -Invoke Get-User -Times 1 -Exactly -ParameterFilter { $Identity -eq $Script:accountPath }
        Should -Invoke Get-ManagementRoleAssignment -Times 1 -Exactly -ParameterFilter { $RoleAssignee -eq $Script:accountDn }
        $console | Should -Match "\[Pass\] UserAccountControl: Actual: 514"
    }

    It "uses the configured object GUID if a distinguished name is not available" {
        $Script:partnerApplication.LinkedAccount = [PSCustomObject]@{ ObjectGuid = $Script:accountGuid }
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String

        Should -Invoke Get-User -Times 1 -Exactly -ParameterFilter { $Identity -eq $Script:accountGuid.ToString() }
        Should -Invoke Get-ManagementRoleAssignment -Times 1 -Exactly -ParameterFilter { $RoleAssignee -eq $Script:accountDn }
        $console | Should -Match "\[Pass\] LinkedAccount lookup:"
    }

    It "still verifies a default-container account without emitting objects on the success stream" {
        $Script:accountDn = "CN=Exchange Online-ApplicationAccount,CN=Users,DC=contoso,DC=example"
        $Script:partnerApplication.LinkedAccount.DistinguishedName = $Script:accountDn
        $Script:account.DistinguishedName = $Script:accountDn
        $output = @(Invoke-TestLinkedAccountChecks 6>$null)
        $report = Get-Content -LiteralPath $Script:htmlFile -Raw

        $output.Count | Should -Be 0
        Should -Invoke Get-User -Times 1 -Exactly -ParameterFilter { $Identity -eq $Script:accountDn }
        Should -Invoke Get-ManagementRoleAssignment -Times 1 -Exactly -ParameterFilter { $RoleAssignee -eq $Script:accountDn }
        $report | Should -Match "<td>LinkedAccount lookup</td><td><span class='hybrid-finding-status hybrid-finding-status--pass'>Pass</span>"
    }

    It "does not query AD or RBAC when the configured identity is an empty GUID string" {
        $Script:partnerApplication.LinkedAccount = " $([guid]::Empty.ToString("B")) "
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String

        Should -Invoke Get-User -Times 0 -Exactly
        Should -Invoke Get-ManagementRoleAssignment -Times 0 -Exactly
        $console | Should -Match "LinkedAccount: Not verified"
    }

    It "does not query AD or RBAC when the partner application's LinkedAccount is blank" {
        $Script:partnerApplication.LinkedAccount = $null
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String
        $report = Get-Content -LiteralPath $Script:htmlFile -Raw

        Should -Invoke Get-User -Times 0 -Exactly
        Should -Invoke Get-ManagementRoleAssignment -Times 0 -Exactly
        $console | Should -Match "LinkedAccount: Not configured"
        $console | Should -Match "\[Not verified\] LinkedAccount lookup:"
        $console | Should -Match "\[Not verified\] Role assignment lookup:"
        $report | Should -Match "hybrid-finding-status--neutral'>Not verified</span>"
    }

    It "does not choose a linked account when the partner application is ambiguous" {
        Mock Get-PartnerApplication { $Script:partnerApplication; $Script:partnerApplication }
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String

        Should -Invoke Get-User -Times 0 -Exactly
        Should -Invoke Get-ManagementRoleAssignment -Times 0 -Exactly
        $console | Should -Match "\[Not verified\] LinkedAccount: Could not identify exactly one"
    }

    It "distinguishes a partner application read error from a missing configuration" {
        Mock Get-PartnerApplication { throw "Synthetic partner application lookup denied" }
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String

        Should -Invoke Get-User -Times 0 -Exactly
        Should -Invoke Get-ManagementRoleAssignment -Times 0 -Exactly
        $console | Should -Match "\[Not verified\] LinkedAccount:.*Synthetic partner application lookup denied"
        $console | Should -Not -Match "LinkedAccount: Not configured"
    }

    It "marks account properties unverified when Get-User <Scenario>" -ForEach @(
        @{ Scenario = "throws an error"; Result = "Error"; Reason = "Synthetic access denied" }
        @{ Scenario = "returns no account"; Result = "Empty"; Reason = "did not return exactly one account" }
        @{ Scenario = "returns multiple accounts"; Result = "Multiple"; Reason = "did not return exactly one account" }
        @{ Scenario = "returns a different account with the same name"; Result = "Unrelated"; Reason = "did not match" }
    ) {
        $Script:lookupResult = $Result
        Mock Get-User {
            switch ($Script:lookupResult) {
                "Error" { throw "Synthetic access denied" }
                "Multiple" { $Script:account; $Script:account }
                "Unrelated" {
                    [PSCustomObject]@{ DistinguishedName = "CN=Exchange Online-ApplicationAccount,OU=Other,DC=contoso,DC=example"; Name = $Script:account.Name }
                }
            }
        }
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String
        $report = Get-Content -LiteralPath $Script:htmlFile -Raw

        Should -Invoke Get-User -Times 1 -Exactly -ParameterFilter { $Identity -eq $Script:accountDn }
        Should -Invoke Get-ManagementRoleAssignment -Times 0 -Exactly
        $console | Should -Match $Reason
        foreach ($property in @("RecipientType", "RecipientTypeDetails", "UserAccountControl")) {
            $console | Should -Match "\[Not verified\] ${property}:"
            $report | Should -Match "<td>$property</td><td><span class='hybrid-finding-status hybrid-finding-status--neutral'>Not verified</span>"
        }
        $console | Should -Not -Match "\[Fail\] (RecipientType|RecipientTypeDetails|UserAccountControl):"
    }

    It "distinguishes a property that was not returned from properties that are actually incorrect" {
        $Script:account.RecipientType = "UserMailbox"
        $Script:account.RecipientTypeDetails = $null
        $Script:account.UserAccountControl = 512
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String
        $report = Get-Content -LiteralPath $Script:htmlFile -Raw

        $console | Should -Match "\[Fail\] RecipientType: Actual: UserMailbox"
        $console | Should -Match "\[Not verified\] RecipientTypeDetails:"
        $console | Should -Match "\[Fail\] UserAccountControl: Actual: 512"
        $report | Should -Match "<td>RecipientType</td><td><span class='hybrid-finding-status hybrid-finding-status--fail'>Fail</span>"
    }

    It "reports an RBAC lookup error without calling any role missing" {
        Mock Get-ManagementRoleAssignment { throw "Synthetic RBAC lookup denied" }
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String

        $console | Should -Match "\[Not verified\] Role assignment lookup:.*Synthetic RBAC lookup denied"
        $console | Should -Not -Match "\[Fail\] UserApplication:"
    }

    It "keeps console and HTML role verdicts consistent after a successful lookup" {
        $console = Invoke-TestLinkedAccountChecks 6>&1 | Out-String
        $report = Get-Content -LiteralPath $Script:htmlFile -Raw

        $console | Should -Match "\[Pass\] UserApplication:"
        $report | Should -Match "<td>UserApplication</td><td><span class='hybrid-finding-status hybrid-finding-status--pass'>Pass</span>"
        foreach ($role in @("LegalHoldApplication", "MeetingGraphApplication")) {
            $console | Should -Match "\[Fail\] ${role}:"
            $report | Should -Match "<td>$role</td><td><span class='hybrid-finding-status hybrid-finding-status--fail'>Fail</span>"
        }
    }
}
