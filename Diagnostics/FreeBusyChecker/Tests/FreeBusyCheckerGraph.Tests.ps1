# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[CmdletBinding()]
param()

BeforeAll {
    $Script:componentPath = Split-Path -Parent $PSScriptRoot
    . $Script:componentPath\Functions\HybridGraphFunctions.ps1
    . $Script:componentPath\Functions\OnPremOAuthFunctions.ps1
    . $Script:componentPath\Functions\htmlContent.ps1

    function Get-AuthServer {
        [CmdletBinding()]
        param()
    }
    function Get-AuthConfig {
        [CmdletBinding()]
        param()
    }
    function Get-ExchangeCertificate {
        [CmdletBinding()]
        param([string]$Server, [string]$Thumbprint)
    }
    function Test-OAuthConnectivity {
        [CmdletBinding()]
        param([string]$Service, [string]$TargetUri, [string]$Mailbox)
    }
    function Get-MgContext {
        [CmdletBinding()]
        param()
    }
    function Get-MgEnvironment {
        [CmdletBinding()]
        param([string]$Name)
    }
    function Connect-MgGraph {
        [CmdletBinding()]
        param([string]$TenantId, [string]$Environment, [string[]]$Scopes, [switch]$UseDeviceCode, [string]$ContextScope, [switch]$NoWelcome)
    }
    function Invoke-MgGraphRequest {
        [CmdletBinding()]
        param([string]$Method, [string]$Uri, [string]$OutputType)
    }
    function PrintDynamicWidthLine {}

    function New-TestAuthServer {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Creates an in-memory test fixture without changing Exchange settings')]
        param(
            [string]$Realm = "11111111-2222-3333-4444-555555555555",
            [string[]]$Domains = @("contoso.mail.onmicrosoft.com", "contoso.example")
        )
        [PSCustomObject]@{
            Name                  = "EvoSts - $Realm"
            Type                  = "AzureAD"
            Enabled               = $true
            Realm                 = $Realm
            ApplicationIdentifier = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
            DomainName            = $Domains
            GraphBaseUrl          = "https://graph.microsoft.com"
            IssuerIdentifier      = "https://sts.windows.net/$Realm/"
            TokenIssuingEndpoint  = "https://login.windows.net/common/oauth2/token"
            AuthMetadataUrl       = "https://login.windows.net/contoso.onmicrosoft.com/federationmetadata/2007-06/federationmetadata.xml"
        }
    }
}

Describe "FreeBusyChecker dedicated app and Graph checks" {
    BeforeEach {
        $Script:authServer = New-TestAuthServer
        $Script:overrides = [PSCustomObject]@{
            LastUpdated            = Get-Date
            SimpleSettingOverrides = @(
                [PSCustomObject]@{
                    Name          = "Custom dedicated app name"
                    ComponentName = "Global"
                    SectionName   = "ExchangeOnpremAsThirdPartyAppId"
                    Status        = "Accepted"
                    Parameters    = @("Enabled=true")
                }
                [PSCustomObject]@{
                    Name          = "Custom Graph name"
                    ComponentName = "SettingOverride"
                    SectionName   = "RouteThroughMSGraph"
                    Status        = "Accepted"
                    Parameters    = @("Enabled=true")
                }
            )
        }
        $Script:server = [PSCustomObject]@{ Name = "EXCH01"; Fqdn = "EXCH01.contoso.local"; ServerRole = "Mailbox" }
        $Script:serverVersion = [PSCustomObject]@{
            Name           = $Script:server.Name
            Fqdn           = $Script:server.Fqdn
            InstalledBuild = [version]"15.2.2562.56"
            GraphSupport   = "Supported"
            Details        = "EXCH01: installed build 15.2.2562.56. Source: Local ExSetup.exe (HealthChecker reader)."
        }
        $Script:serverInformation = [PSCustomObject]@{
            MinimumGraphBuild = [version]"15.2.2562.41"
            Servers           = @($Script:serverVersion)
        }
        $Script:assessmentParams = @{
            Server              = "EXCH01"
            TargetDomains       = @("contoso.mail.onmicrosoft.com", "contoso.example")
            AuthServers         = @($Script:authServer)
            OverrideInformation = $Script:overrides
            ServerInformation   = $Script:serverInformation
        }
        $Script:authConfig = [PSCustomObject]@{
            CurrentCertificateThumbprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            NextCertificateThumbprint    = $null
        }
        Mock Get-AuthServer { $Script:authServer }
        Mock Get-ExchangeSettingOverride { $Script:overrides }
        Mock Get-FreeBusyExchangeVersionInformation { $Script:serverInformation }
        Mock Get-AuthConfig { $Script:authConfig }
        Mock Test-GraphApiEndpoint { $true }
        $Script:graphContext = [PSCustomObject]@{ TenantId = $Script:authServer.Realm; Environment = "Global" }
        $Script:permissionIds = @{
            "Calendars.Read"         = "11111111-1111-1111-1111-111111111111"
            "MailboxSettings.Read"   = "22222222-2222-2222-2222-222222222222"
            "MailTips.ReadBasic.All" = "33333333-3333-3333-3333-333333333333"
            "ProfilePhoto.Read.All"  = "44444444-4444-4444-4444-444444444444"
            "full_access_as_app"     = "55555555-5555-5555-5555-555555555555"
        }
        $roles = @($Script:permissionIds.Keys | ForEach-Object {
                [PSCustomObject]@{ id = $Script:permissionIds[$_]; value = $_; isEnabled = $true; allowedMemberTypes = @("Application") }
            })
        $Script:graphResource = [PSCustomObject]@{
            id = "dddddddd-1111-2222-3333-cccccccccccc"; appId = "00000003-0000-0000-c000-000000000000"
            appRoles = @($roles | Where-Object { $_.value -ne "full_access_as_app" })
        }
        $Script:ewsResource = [PSCustomObject]@{
            id = "eeeeeeee-1111-2222-3333-cccccccccccc"; appId = "00000002-0000-0ff1-ce00-000000000000"
            appRoles = @($roles | Where-Object { $_.value -eq "full_access_as_app" })
        }
        $Script:principal = [PSCustomObject]@{
            id = "cccccccc-1111-2222-3333-cccccccccccc"; appId = $Script:authServer.ApplicationIdentifier; accountEnabled = $true
        }
        $Script:applications = @(
            [PSCustomObject]@{
                id = "bbbbbbbb-1111-2222-3333-cccccccccccc"; appId = $Script:authServer.ApplicationIdentifier
                displayName = "ExchangeServerApp-Test"
                requiredResourceAccess = @(
                    [PSCustomObject]@{
                        resourceAppId  = $Script:graphResource.appId
                        resourceAccess = @($Script:graphResource.appRoles | ForEach-Object { [PSCustomObject]@{ id = $_.id; type = "Role" } })
                    }
                    [PSCustomObject]@{
                        resourceAppId  = $Script:ewsResource.appId
                        resourceAccess = @([PSCustomObject]@{ id = $Script:permissionIds["full_access_as_app"]; type = "Role" })
                    }
                )
                keyCredentials = @(
                    [PSCustomObject]@{
                        customKeyIdentifier = [Convert]::ToBase64String([byte[]](1..20 | ForEach-Object { 170 }))
                        startDateTime       = (Get-Date).AddDays(-10).ToString("o")
                        endDateTime         = (Get-Date).AddDays(90).ToString("o")
                    }
                )
            }
        )
        $Script:grants = @($roles | ForEach-Object {
                [PSCustomObject]@{
                    principalId = $Script:principal.id
                    resourceId  = if ($_.value -eq "full_access_as_app") { $Script:ewsResource.id } else { $Script:graphResource.id }
                    appRoleId   = $_.id
                }
            })
        Mock Get-MgContext { $Script:graphContext }
        Mock Get-MgEnvironment { [PSCustomObject]@{ Name = $Name; GraphEndpoint = "https://graph.microsoft.com" } }
        Mock Connect-MgGraph { throw "The checker must not start interactive sign-in." }
        Mock Invoke-MgGraphRequest {
            $request = [uri]$Uri
            $query = [uri]::UnescapeDataString($Uri)
            $value = if ($request.AbsolutePath -eq "/v1.0/applications") {
                $Script:applications
            } elseif ($request.AbsolutePath -like "*/appRoleAssignments") {
                $Script:grants
            } elseif ($query.Contains($Script:graphResource.appId)) {
                $Script:graphResource
            } elseif ($query.Contains($Script:ewsResource.appId)) {
                $Script:ewsResource
            } else {
                $Script:principal
            }
            [PSCustomObject]@{ value = @($value | Where-Object { $null -ne $_ }) }
        }
        Mock Get-ExchangeCertificate {
            [PSCustomObject]@{
                HasPrivateKey = $true
                NotBefore     = (Get-Date).AddDays(-10)
                NotAfter      = (Get-Date).AddDays(90)
            }
        }
        Mock Get-NewJsonWebToken { "signed.client.assertion" }
        Mock Get-NewOAuthToken {
            [PSCustomObject]@{
                Successful = $true
                OAuthToken = [PSCustomObject]@{ access_token = "header.payload.signature" }
            }
        }
        Mock Invoke-GraphApiRequest {
            [PSCustomObject]@{
                Successful = $true
                StatusCode = 200
                Content    = [PSCustomObject]@{
                    value = @([PSCustomObject]@{ scheduleId = "sam@contoso.example"; availabilityView = "00"; error = $null })
                }
            }
        }
    }

    Context "Effective setting overrides" {
        It "recognizes both accepted feature overrides regardless of their names" {
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.DedicatedApplication.State | Should -Be "Enabled"
            $assessment.GraphRouting.State | Should -Be "Enabled"
            @($assessment.Findings | Where-Object { $_.Status -in @("Fail", "Not verified") }).Count | Should -Be 0
        }

        It "does not assume unknown server data means the overrides are absent" {
            $Script:assessmentParams.OverrideInformation = $null
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.GraphRouting.State | Should -Be "Unknown"
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph routing override" }).Status | Should -Be "Not verified"
        }

        It "treats a failed diagnostic collection timestamp as unknown" {
            $Script:overrides.LastUpdated = [DateTime]::MinValue
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.GraphRouting.State | Should -Be "Unknown"
        }

        It "does not trust an invalid diagnostic snapshot timestamp" {
            $Script:overrides.LastUpdated = "unavailable"
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.GraphRouting.State | Should -Be "Unknown"
        }

        It "preserves a DateTime snapshot on servers with a non-US culture" {
            $previousCulture = [System.Globalization.CultureInfo]::CurrentCulture
            try {
                [System.Globalization.CultureInfo]::CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo("en-GB")
                $Script:overrides.LastUpdated = [DateTime]::new(2026, 10, 27, 12, 0, 0)
                $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

                $assessment.GraphRouting.State | Should -Be "Enabled"
            } finally {
                [System.Globalization.CultureInfo]::CurrentCulture = $previousCulture
            }
        }

        It "parses Enabled=false instead of treating override existence as enabled" {
            $Script:overrides.SimpleSettingOverrides[1].Parameters = @(" Enabled = false ")
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.GraphRouting.State | Should -Be "Disabled"
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph routing override" }).Status | Should -Be "Warning"
        }

        It "recognizes a supported dedicated-app EWS-only configuration" {
            $Script:overrides.SimpleSettingOverrides = @($Script:overrides.SimpleSettingOverrides[0])
            $Script:authServer.GraphBaseUrl = ""
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.DedicatedApplication.State | Should -Be "Enabled"
            $assessment.GraphRouting.State | Should -Be "Not configured"
            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer GraphBaseUrl" }).Status | Should -Be "Warning"
        }

        It "rejects Graph routing without the dedicated app feature" {
            $Script:overrides.SimpleSettingOverrides[0].Parameters = @("Enabled=false")
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "Graph routing dependency" }).Status | Should -Be "Fail"
        }

        It "detects duplicate accepted overrides rather than picking one" {
            $Script:overrides.SimpleSettingOverrides += $Script:overrides.SimpleSettingOverrides[1]
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.GraphRouting.State | Should -Be "Conflict"
        }

        It "does not treat a rejected override as active" {
            $Script:overrides.SimpleSettingOverrides[1].Status = "Invalid"
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.GraphRouting.State | Should -Be "Rejected"
        }

        It "requires one unambiguous enabled parameter" {
            $Script:overrides.SimpleSettingOverrides[1].Parameters = @("Enabled=true", "Enabled=false")
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.GraphRouting.State | Should -Be "Unknown"
        }
    }

    Context "AuthServer tenant selection" {
        It "selects the explicitly requested tenant, not the alphabetically first object" {
            $other = New-TestAuthServer -Realm "22222222-3333-4444-5555-666666666666"
            $Script:assessmentParams.AuthServers = @($other, $Script:authServer)
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams -TenantId $Script:authServer.Realm

            $assessment.AuthServer.Realm | Should -Be $Script:authServer.Realm
        }

        It "uses target domains to distinguish tenants when possible" {
            $other = New-TestAuthServer -Realm "22222222-3333-4444-5555-666666666666" -Domains @("fabrikam.example")
            $Script:assessmentParams.AuthServers = @($other, $Script:authServer)
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.AuthServer.Realm | Should -Be $Script:authServer.Realm
        }

        It "does not silently select among ambiguous tenants" {
            $other = New-TestAuthServer -Realm "22222222-3333-4444-5555-666666666666"
            $Script:assessmentParams.AuthServers = @($other, $Script:authServer)
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.AuthServer | Should -BeNullOrEmpty
            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer selection" }).Status | Should -Be "Fail"
        }

        It "does not confuse MicrosoftACS with the AzureAD AuthServer" {
            $acs = New-TestAuthServer
            $acs.Type = "MicrosoftACS"
            $Script:assessmentParams.AuthServers = @($acs, $Script:authServer)
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            $assessment.AuthServer.Type | Should -Be "AzureAD"
        }

        It "reports disabled AuthServer objects" {
            $Script:authServer.Enabled = $false
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer enabled" }).Status | Should -Be "Fail"
        }

        It "rejects the resource application ID as the dedicated app ID" -ForEach @(
            @{ Resource = "00000002-0000-0ff1-ce00-000000000000" }
            @{ Resource = "00000003-0000-0000-c000-000000000000" }
            @{ Resource = "not-a-guid" }
        ) {
            $Script:authServer.ApplicationIdentifier = $Resource
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "Dedicated application identifier" }).Status | Should -Be "Fail"
        }

        It "accepts deserialized domain objects and the primary SMTP domain" {
            $Script:authServer.DomainName = @([PSCustomObject]@{ Domain = "contoso.example" })
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer target domains" }).Status | Should -Be "Pass"
        }

        It "checks GraphBaseUrl only against the cloud endpoint" {
            $Script:authServer.GraphBaseUrl = "https://graph.microsoft.com.attacker.example"
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer GraphBaseUrl" }).Status | Should -Be "Fail"
        }

        It "accepts a harmless trailing slash on GraphBaseUrl" {
            $Script:authServer.GraphBaseUrl += "/"
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer GraphBaseUrl" }).Status | Should -Be "Pass"
        }

        It "accepts the tenant-specific modern token endpoint" {
            $Script:authServer.TokenIssuingEndpoint = "https://login.microsoftonline.com/$($Script:authServer.Realm)/oauth2/v2.0/token"
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer token endpoint" }).Status | Should -Be "Pass"
        }
    }

    Context "Build and cloud support" {
        It "does not report organization-wide readiness without version results" {
            $Script:serverInformation.Servers = @()
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "Local Graph workflow build" }).Status | Should -Be "Not verified"
            ($assessment.Findings | Where-Object { $_.Name -eq "Organization Graph workflow builds" }).Status | Should -Be "Warning"
        }

        It "warns about EWS-only builds without claiming Graph is active" {
            $Script:serverVersion.GraphSupport = "Unsupported"
            $Script:overrides.SimpleSettingOverrides[1].Parameters = @("Enabled=false")
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "Local Graph workflow build" }).Status | Should -Be "Warning"
        }

        It "fails an enabled Graph workflow on an unsupported build" {
            $Script:serverVersion.GraphSupport = "Unsupported"
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "Local Graph workflow build" }).Status | Should -Be "Fail"
        }

        It "does not classify a failed binary read as a verified supported build" {
            $Script:serverVersion.InstalledBuild = $null
            $Script:serverVersion.GraphSupport = "Unknown"
            $Script:serverVersion.Details = "The binary build could not be read; Exchange Shell CU information is not proof of the installed hotfix level."
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams

            ($assessment.Findings | Where-Object { $_.Name -eq "Local Graph workflow build" }).Status | Should -Be "Not verified"
        }

        It "does not assume national-cloud Graph API support implies hybrid workflow support" {
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams -AzureEnvironment "USGovernmentL4"

            $assessment.Cloud.GraphApiEndpoint | Should -Be "https://graph.microsoft.us"
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph hybrid cloud support" }).Status | Should -Be "Fail"
        }
    }

    Context "Optional cloud validation" {
        It "keeps local collection failures explicit instead of assuming missing settings" {
            Mock Get-AuthServer { throw "Collection unavailable" }
            Mock Get-ExchangeSettingOverride { throw "Diagnostic request unavailable" }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -WarningAction SilentlyContinue

            ($assessment.Findings | Where-Object { $_.Name -eq "AuthServer selection" }).Status | Should -Be "Not verified"
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph routing override" }).Status | Should -Be "Not verified"
        }

        It "does not sign in or query cloud applications by default" {
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example")

            Should -Invoke Connect-MgGraph -Times 0
            Should -Invoke Invoke-MgGraphRequest -Times 0
            Should -Invoke Invoke-GraphApiRequest -Times 0
            ($assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }).Status | Should -Be "Not checked"
        }

        It "provides a complete runnable command for each skipped optional check" {
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example")
            $prefix = ".\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck"
            $cloud = $assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }
            $graph = $assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }

            $cloud.Details | Should -Match ([regex]::Escape("$prefix -CheckCloudApplication"))
            $graph.Details | Should -Match ([regex]::Escape("$prefix -TestGraphAvailability -GraphMailbox `"user@contoso.com`""))
            $graph.Details | Should -Match "Replace user@contoso.com"
            foreach ($finding in @($cloud, $graph)) {
                $command = $finding.Details -split "`n" | Where-Object { $_.StartsWith(".\FreeBusyChecker.ps1 ") }
                $errors = $null
                $null = [System.Management.Automation.Language.Parser]::ParseInput($command, [ref]$null, [ref]$errors)
                $errors.Count | Should -Be 0
                $finding.Details | Should -Match "existing -OnPremisesUser and -OnlineUser"
            }
        }

        It "retains explicit tenant and cloud selection in rerun examples" {
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") `
                -TenantId $Script:authServer.Realm -AzureEnvironment "USGovernmentL4"
            $hints = $assessment.Findings | Where-Object { $_.Name -in @("Cloud application inspection", "Graph availability probe") }

            foreach ($hint in $hints) {
                $hint.Details | Should -Match ([regex]::Escape("-TenantId `"$($Script:authServer.Realm)`""))
                $hint.Details | Should -Match "-AzureEnvironment USGovernmentL4"
            }
        }

        It "skips cloud inspection and gives a same-shell sign-in command when there is no SDK session" {
            $Script:graphContext = $null
            $output = @(Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication 6>&1)
            $results = @($output | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })
            $progress = @($output | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } |
                    ForEach-Object { [string]$_.MessageData })

            Should -Invoke Connect-MgGraph -Times 0 -Exactly
            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
            $results.Count | Should -Be 1
            $finding = $results[0].Findings | Where-Object { $_.Name -eq "Cloud application inspection" }
            $finding.Status | Should -Be "Not verified"
            $command = 'Connect-MgGraph -TenantId "{0}" -Environment Global -Scopes "Application.Read.All" -UseDeviceCode -ContextScope Process' -f $Script:authServer.Realm
            $finding.Details | Should -Match ([regex]::Escape($command))
            $finding.Details | Should -Match "same Exchange Management Shell"
            ($results[0].Findings | Where-Object { $_.Name -eq "Graph endpoint reachability" }).Status | Should -Be "Pass"
            $progress | Should -Contain "  Checking the current Microsoft Graph PowerShell session..."
        }

        It "uses a matching Graph SDK session to inspect the application by client ID" {
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            Should -Invoke Connect-MgGraph -Times 0 -Exactly
            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Uri -like "*/applications?*" -and $Uri.Contains($Script:authServer.ApplicationIdentifier) -and $Method -eq "GET" }
            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Uri -like "*/servicePrincipals?*" -and $Uri.Contains($Script:graphResource.appId) -and $Method -eq "GET" }
            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -ParameterFilter { $Method -ne "GET" }
            ($assessment.Findings | Where-Object { $_.Name -eq "Dedicated cloud application" }).Status | Should -Be "Pass"
            ($assessment.Findings | Where-Object { $_.Name -eq "Free/Busy Graph permissions and consent" }).Status | Should -Be "Pass"
            ($assessment.Findings | Where-Object { $_.Name -eq "Other hybrid Graph permissions and consent" }).Status | Should -Be "Pass"
            ($assessment.Findings | Where-Object { $_.Name -eq "Current Auth certificate registration" }).Status | Should -Be "Pass"
        }

        It "continues to the certificate-based availability probe when cloud sign-in is unavailable" {
            $Script:graphContext = $null
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") `
                -CheckCloudApplication -TestGraphAvailability -GraphMailbox "sam@contoso.example"

            Should -Invoke Connect-MgGraph -Times 0 -Exactly
            Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
            ($assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }).Status | Should -Be "Not verified"
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Pass"
        }

        It "explains the optional SDK dependency instead of trying an unrelated first-party client" {
            Mock Get-Command { $null } -ParameterFilter { $Name -eq "Get-MgContext" }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            Should -Invoke Connect-MgGraph -Times 0
            Should -Invoke Invoke-MgGraphRequest -Times 0
            $finding = $assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }
            $finding.Status | Should -Be "Not verified"
            $finding.Details | Should -Match "Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser"
        }

        It "rejects a matching tenant in the wrong SDK cloud environment" {
            $Script:graphContext = [PSCustomObject]@{ TenantId = $Script:authServer.Realm; Environment = "USGov" }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            Should -Invoke Invoke-MgGraphRequest -Times 0
            ($assessment.Findings | Where-Object { $_.Name -eq "Cloud application tenant" }).Status | Should -Be "Fail"
        }

        It "does not inspect the wrong tenant after sign-in" {
            $Script:graphContext = [PSCustomObject]@{ TenantId = "22222222-3333-4444-5555-666666666666"; Environment = "Global" }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            Should -Invoke Invoke-MgGraphRequest -Times 0
            ($assessment.Findings | Where-Object { $_.Name -eq "Cloud application tenant" }).Status | Should -Be "Fail"
        }

        It "distinguishes a failed application query from a missing application" {
            Mock Invoke-MgGraphRequest { throw "Authorization_RequestDenied" }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication -WarningAction SilentlyContinue

            ($assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }).Status | Should -Be "Not verified"
            ($assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }).Details | Should -Match "Authorization_RequestDenied"
        }

        It "reports a nested SDK listener failure separately and continues to the availability probe" {
            Mock Invoke-MgGraphRequest {
                $inner = [System.InvalidOperationException]::new("Synthetic inner exception payload")
                $listener = [System.Diagnostics.Tracing.EventSourceException]::new("Listener callback failed", $inner)
                throw [System.Security.Authentication.AuthenticationException]::new("Graph SDK authentication failed", $listener)
            }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") `
                -CheckCloudApplication -TestGraphAvailability -GraphMailbox "sam@contoso.example" -WarningAction SilentlyContinue
            $finding = $assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }

            $finding.Status | Should -Be "Not verified"
            $finding.Details | Should -Match "client-side listener error \(System.InvalidOperationException\)"
            $finding.Details | Should -Match "does not establish a permissions problem"
            $finding.Details | Should -Match ([regex]::Escape(".\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck -CheckCloudApplication"))
            $finding.Details | Should -Not -Match "Synthetic inner exception payload"
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph endpoint reachability" }).Status | Should -Be "Pass"
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Pass"
        }

        It "recognizes the lab listener error message even without the exception type" {
            Mock Invoke-MgGraphRequest { throw "An error occurred when writing to a listener." }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication -WarningAction SilentlyContinue
            $finding = $assessment.Findings | Where-Object { $_.Name -eq "Cloud application inspection" }

            $finding.Status | Should -Be "Not verified"
            $finding.Details | Should -Match "client-side listener error"
            $finding.Details | Should -Match "without importing or connecting to Exchange Online"
            Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly
        }

        It "reports a conclusively missing cloud application" {
            $Script:applications = @()
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            ($assessment.Findings | Where-Object { $_.Name -eq "Dedicated cloud application" }).Status | Should -Be "Fail"
        }

        It "does not turn a missing permission query result into a pass" {
            Mock Invoke-FreeBusyDirectoryGraphQuery { @() } -ParameterFilter { $Query.Contains("00000003-0000-0000-c000-000000000000") }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            ($assessment.Findings | Where-Object { $_.Name -eq "Free/Busy Graph permissions and consent" }).Status | Should -Be "Not verified"
        }

        It "fails missing calendar consent when Graph routing is enabled" {
            $Script:grants = @($Script:grants | Where-Object { $_.appRoleId -ne $Script:permissionIds["Calendars.Read"] })
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            ($assessment.Findings | Where-Object { $_.Name -eq "Free/Busy Graph permissions and consent" }).Status | Should -Be "Fail"
            ($assessment.Findings | Where-Object { $_.Name -eq "Other hybrid Graph permissions and consent" }).Status | Should -Be "Pass"
        }

        It "does not accept a delegated manifest scope as an application permission" {
            ($Script:applications[0].requiredResourceAccess[0].resourceAccess |
                Where-Object { $_.id -eq $Script:permissionIds["Calendars.Read"] }).type = "Scope"
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            ($assessment.Findings | Where-Object { $_.Name -eq "Free/Busy Graph permissions and consent" }).Status | Should -Be "Fail"
        }

        It "does not accept a grant for a different API resource as calendar consent" {
            ($Script:grants | Where-Object { $_.appRoleId -eq $Script:permissionIds["Calendars.Read"] }).resourceId = $Script:ewsResource.id
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            ($assessment.Findings | Where-Object { $_.Name -eq "Free/Busy Graph permissions and consent" }).Status | Should -Be "Fail"
        }

        It "does not accept an unrelated uploaded certificate" {
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams
            $application = [PSCustomObject]@{ KeyCredentials = @() }
            Test-FreeBusyCloudCertificate -Assessment $assessment -Application $application -Thumbprint $Script:authConfig.CurrentCertificateThumbprint -Name "Current certificate"

            ($assessment.Findings | Where-Object { $_.Name -eq "Current certificate" }).Status | Should -Be "Fail"
        }

        It "validates the dedicated EWS permission when Graph routing is disabled" {
            $Script:overrides.SimpleSettingOverrides[1].Parameters = @("Enabled=false")
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -CheckCloudApplication

            Should -Invoke Invoke-MgGraphRequest -Times 1 -ParameterFilter { $Uri.Contains("00000002-0000-0ff1-ce00-000000000000") -and $Method -eq "GET" }
            ($assessment.Findings | Where-Object { $_.Name -eq "Dedicated-app EWS permissions and consent" }).Status | Should -Be "Pass"
        }

        It "rejects an expired matching cloud certificate" {
            $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams
            $application = [PSCustomObject]@{
                KeyCredentials = @(
                    [PSCustomObject]@{
                        customKeyIdentifier = $Script:authConfig.CurrentCertificateThumbprint
                        startDateTime       = (Get-Date).AddDays(-10).ToString("o")
                        endDateTime         = (Get-Date).AddDays(-1).ToString("o")
                    }
                )
            }
            Test-FreeBusyCloudCertificate -Assessment $assessment -Application $application -Thumbprint $Script:authConfig.CurrentCertificateThumbprint -Name "Current certificate"

            ($assessment.Findings | Where-Object { $_.Name -eq "Current certificate" }).Status | Should -Be "Fail"
        }
    }

    Context "Read-only Graph SDK directory requests" {
        It "follows same-endpoint pagination without extracting an access token" {
            $Script:pageNumber = 0
            Mock Invoke-MgGraphRequest {
                $Script:pageNumber++
                if ($Script:pageNumber -eq 1) {
                    [PSCustomObject]@{ value = @([PSCustomObject]@{ id = "first" }); "@odata.nextLink" = "https://graph.microsoft.com/v1.0/applications?skiptoken=two" }
                } else {
                    [PSCustomObject]@{ value = @([PSCustomObject]@{ id = "second" }) }
                }
            }
            $items = @(Invoke-FreeBusyDirectoryGraphQuery -GraphApiUrl "https://graph.microsoft.com" -Query "applications")

            $items.Count | Should -Be 2
            Should -Invoke Invoke-MgGraphRequest -Times 2 -ParameterFilter { $Method -eq "GET" -and $OutputType -eq "PSObject" }
        }

        It "does not follow a pagination link to another host" {
            Mock Invoke-MgGraphRequest {
                [PSCustomObject]@{ value = @(); "@odata.nextLink" = "https://untrusted.example/v1.0/applications" }
            }

            { Invoke-FreeBusyDirectoryGraphQuery -GraphApiUrl "https://graph.microsoft.com" -Query "applications" } |
                Should -Throw "*unexpected*pagination URL*"
            Should -Invoke Invoke-MgGraphRequest -Times 1
        }

        It "does not treat an invalid null list as proof that no application exists" {
            Mock Invoke-MgGraphRequest { [PSCustomObject]@{ value = $null } }

            { Invoke-FreeBusyDirectoryGraphQuery -GraphApiUrl "https://graph.microsoft.com" -Query "applications" } |
                Should -Throw "*expected directory list*"
        }
    }

    Context "Graph availability probe" {
        It "uses the dedicated app and local Auth certificate, not the inspector's token" {
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -TestGraphAvailability -GraphMailbox "sam@contoso.example"

            Should -Invoke Connect-MgGraph -Times 0
            Should -Invoke Invoke-MgGraphRequest -Times 0
            Should -Invoke Get-NewJsonWebToken -Times 1 -ParameterFilter {
                $CertificateStore -eq "LocalMachine" -and
                $Issuer -eq $Script:authServer.ApplicationIdentifier -and
                $Subject -eq $Script:authServer.ApplicationIdentifier -and
                $Audience -eq "https://login.microsoftonline.com/$($Script:authServer.Realm)/oauth2/v2.0/token"
            }

            Should -Invoke Get-NewOAuthToken -Times 1 -ParameterFilter {
                $ClientID -eq $Script:authServer.ApplicationIdentifier -and
                $TenantID -eq $Script:authServer.Realm -and
                $Scope -eq "https://graph.microsoft.com/.default" -and $CertificateBasedAuthentication
            }
            Should -Invoke Invoke-GraphApiRequest -Times 1 -ParameterFilter {
                $Method -eq "POST" -and $Query -eq "users/sam%40contoso.example/calendar/getSchedule"
            }
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Pass"
            ($assessment.Findings.Details -join " ") | Should -Not -Match "header.payload.signature|signed.client.assertion"
        }

        It "does not accept HTTP 200 with a mailbox-level error" {
            Mock Invoke-GraphApiRequest {
                [PSCustomObject]@{
                    Successful = $true
                    StatusCode = 200
                    Content    = [PSCustomObject]@{
                        value = @([PSCustomObject]@{ scheduleId = "sam@contoso.example"; error = [PSCustomObject]@{ message = "Access denied" }; availabilityView = "" })
                    }
                }
            }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -TestGraphAvailability -GraphMailbox "sam@contoso.example"

            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Fail"
        }

        It "does not accept a missing schedule result" {
            Mock Invoke-GraphApiRequest {
                [PSCustomObject]@{ Successful = $true; StatusCode = 200; Content = [PSCustomObject]@{ value = @() } }
            }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -TestGraphAvailability -GraphMailbox "sam@contoso.example"

            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Fail"
        }

        It "rejects an invalid availability view even with HTTP success" {
            Mock Invoke-GraphApiRequest {
                [PSCustomObject]@{
                    Successful = $true
                    StatusCode = 200
                    Content    = [PSCustomObject]@{
                        value = @([PSCustomObject]@{ scheduleId = "sam@contoso.example"; availabilityView = "not-a-view"; error = $null })
                    }
                }
            }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -TestGraphAvailability -GraphMailbox "sam@contoso.example"

            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Fail"
        }

        It "does not request a token without a valid local private key" {
            Mock Get-ExchangeCertificate {
                [PSCustomObject]@{ HasPrivateKey = $false; NotBefore = (Get-Date).AddDays(-10); NotAfter = (Get-Date).AddDays(90) }
            }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -TestGraphAvailability -GraphMailbox "sam@contoso.example"

            Should -Invoke Get-NewOAuthToken -Times 0
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Fail"
        }

        It "reports token failures without proceeding to Graph" {
            Mock Get-NewOAuthToken { [PSCustomObject]@{ Successful = $false; OAuthToken = $null } }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -TestGraphAvailability -GraphMailbox "sam@contoso.example"

            Should -Invoke Invoke-GraphApiRequest -Times 0
            ($assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }).Status | Should -Be "Fail"
        }

        It "includes the underlying signing error without requesting a Graph token" {
            Mock Get-NewJsonWebToken {
                try {
                    throw "Keyset does not exist for the current shell account"
                } catch {
                    & $CatchActionFunction
                }
                $null
            }
            $assessment = Invoke-FreeBusyHybridCheck -Server "EXCH01" -TargetDomains @("contoso.example") -TestGraphAvailability -GraphMailbox "sam@contoso.example"
            $finding = $assessment.Findings | Where-Object { $_.Name -eq "Graph availability probe" }

            $finding.Status | Should -Be "Not verified"
            $finding.Details | Should -Match "Keyset does not exist"
            $finding.Details | Should -Match ([regex]::Escape("Cert:\LocalMachine\My"))
            $finding.Details | Should -Match $Script:authConfig.CurrentCertificateThumbprint
            Should -Invoke Get-NewOAuthToken -Times 0
        }
    }

    Context "Existing EWS OAuth test" {
        BeforeEach {
            $Script:HybridGraphAssessment = Get-FreeBusyHybridAssessment @Script:assessmentParams
            $Script:UserOnPrem = "alex@contoso.example"
            $Script:htmlFile = Join-Path -Path $TestDrive -ChildPath "EwsReport.html"
            $Script:html = "<html><body><table>"
            Mock Test-OAuthConnectivity {
                [PSCustomObject]@{ ResultType = "Error"; Detail = [PSCustomObject]@{ FullId = "EWS permission denied" } }
            }
        }

        It "does not classify a failed EWS test as a Graph availability failure" {
            $null = OAuthConnectivityCheck

            $Script:OAuthConnectivityResultTypeColor | Should -Be "yellow"
            $Script:OAuthConnectivityResultType | Should -Match "not a Graph availability verdict"
            Get-Content -Path $Script:htmlFile -Raw | Should -Match "not a Graph availability test"
        }

        It "preserves an EWS failure when Graph routing is disabled" {
            $Script:HybridGraphAssessment.GraphRouting.State = "Disabled"
            $null = OAuthConnectivityCheck

            $Script:OAuthConnectivityResultTypeColor | Should -Be "red"
        }

        It "identifies when an EWS test used a different client application" {
            $Script:HybridGraphAssessment.GraphRouting.State = "Disabled"
            Mock Test-OAuthConnectivity {
                [PSCustomObject]@{
                    ResultType = "Success"
                    Detail     = [PSCustomObject]@{ FullId = "L:bbbbbbbb-1111-2222-3333-cccccccccccc-AS:example" }
                }
            }
            $null = OAuthConnectivityCheck

            $Script:OAuthConnectivityAppId | Should -Match "does not match"
            $Script:OAuthConnectivityResultTypeColor | Should -Be "red"
        }
    }

    It "renders the same findings with the correct colors, explicit status text, and escaped HTML" {
        $Script:htmlFile = Join-Path -Path $TestDrive -ChildPath "GraphReport.html"
        showParametersHtml
        $Script:html += "<table>"
        $assessment = Get-FreeBusyHybridAssessment @Script:assessmentParams
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Sample <check>" -Status "Not verified" -Details "Value <script> & example"
        $cases = @(
            @{ Status = "Pass"; Modifier = "pass"; Color = "#087443" }
            @{ Status = "Fail"; Modifier = "fail"; Color = "#b42332" }
            @{ Status = "Warning"; Modifier = "warning"; Color = "#925b0a" }
            @{ Status = "Not verified"; Modifier = "neutral"; Color = "#52657b" }
            @{ Status = "Not checked"; Modifier = "neutral"; Color = "#52657b" }
        )
        foreach ($case in $cases) {
            Add-FreeBusyHybridFinding -Assessment $assessment -Name "Sample $($case.Status)" -Status $case.Status -Details "Example finding"
        }
        HybridGraphCheckHtml -Assessment $assessment
        $report = Get-Content -Path $Script:htmlFile -Raw

        $report | Should -Match "GraphBaseUrl"
        $report | Should -Match "Sample &lt;check&gt;"
        $report | Should -Match "Value &lt;script&gt; &amp; example"
        foreach ($case in $cases) {
            $report | Should -Match ([regex]::Escape(".hybrid-finding-status--$($case.Modifier) { color: $($case.Color);"))
            $report | Should -Match "<td>Sample $($case.Status)</td><td><span class='hybrid-finding-status hybrid-finding-status--$($case.Modifier)'>$($case.Status)</span>"
        }
        $report | Should -Match ([regex]::Escape(".hybrid-finding-details { white-space: pre-line; }"))
        $report | Should -Not -Match "<script>"
    }

    It "contains no configuration-changing commands in the new checker" {
        $path = Join-Path -Path $Script:componentPath -ChildPath "Functions/HybridGraphFunctions.ps1"
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $commands = $ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst]
            }, $true) | ForEach-Object { $_.GetCommandName() }

        $commands | Should -Not -Contain "Set-AuthServer"
        $commands | Should -Not -Contain "New-SettingOverride"
        $commands | Should -Not -Contain "Set-SettingOverride"
        $commands | Should -Not -Contain "Remove-SettingOverride"
        $commands | Should -Not -Contain "Grant-AzureApplicationAdminConsent"
        $commands | Should -Not -Contain "Add-CertificateToAzureApplication"
    }
}

Describe "FreeBusyChecker Graph parameter binding" {
    BeforeAll {
        $path = Join-Path -Path $Script:componentPath -ChildPath "FreeBusyChecker.ps1"
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$null)
        $attribute = $ast.ParamBlock.Attributes | Select-Object -First 1
        $content = Get-Content -Path $path -Raw
        $validation = ($ast.BeginBlock.Statements | Select-Object -First 2 | ForEach-Object { $_.Extent.Text }) -join "`n"
        $Script:bindingBlock = [ScriptBlock]::Create(
            $content.Substring($attribute.Extent.StartOffset, $ast.ParamBlock.Extent.EndOffset - $attribute.Extent.StartOffset) +
            "`n$validation`n`$PSCmdlet.ParameterSetName"
        )
    }

    It "binds the lab switches alongside SkipVersionCheck" {
        & $Script:bindingBlock -Auth "OAuth" -Org "ExchangeOnPremise" -SkipVersionCheck -CheckCloudApplication -TestGraphAvailability -GraphMailbox "sam@contoso.example" |
            Should -Be "Test"
    }

    It "preserves the dedicated help and script-update parameter sets" {
        & $Script:bindingBlock -Help | Should -Be "Help"
        & $Script:bindingBlock -ScriptUpdateOnly -SkipVersionCheck | Should -Be "ScriptUpdateOnly"
    }

    It "requires a cloud mailbox UPN for the live availability probe" {
        { & $Script:bindingBlock -TestGraphAvailability } | Should -Throw "*GraphMailbox*"
    }

    It "rejects optional Graph checks in a DAuth-only run" {
        { & $Script:bindingBlock -Auth "DAuth" -CheckCloudApplication } | Should -Throw "*on-premises OAuth*"
    }

    It "rejects optional Graph checks in an Exchange-Online-only run" {
        { & $Script:bindingBlock -Org "ExchangeOnline" -TestGraphAvailability -GraphMailbox "sam@contoso.example" } |
            Should -Throw "*on-premises OAuth*"
    }
}
