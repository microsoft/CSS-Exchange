# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
function IntraOrgConCheck {
    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Get-IntraOrganizationConnector | Select Name,TarGetAddressDomains,DiscoveryEndpoint,Enabled"
    PrintDynamicWidthLine
    $IOC =$Script:IntraOrgCon | Format-List
    $IOC
    $Script:tdIntraOrgTarGetAddressDomain =$Script:IntraOrgCon.TarGetAddressDomains
    $Script:tdDiscoveryEndpoint =$Script:IntraOrgCon.DiscoveryEndpoint
    $Script:tdEnabled =$Script:IntraOrgCon.Enabled

    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Summary - Get-IntraOrganizationConnector"
    PrintDynamicWidthLine
    $IntraOrgTarGetAddressDomain =$Script:IntraOrgCon.TarGetAddressDomains.Domain
    $IntraOrgTarGetAddressDomain = $IntraOrgTarGetAddressDomain.ToLower()
    Write-Host -ForegroundColor White " TarGet Address Domains: "
    if ($Script:IntraOrgCon.TarGetAddressDomains -like "*$Script:ExchangeOnlineDomain*" -or $Script:IntraOrgCon.TarGetAddressDomains -like "*$Script:ExchangeOnlineAltDomain*" ) {
        Write-Host -ForegroundColor Green " "$Script:IntraOrgCon.TarGetAddressDomains
        $Script:tdIntraOrgTarGetAddressDomainColor = "green"
    } else {
        Write-Host -ForegroundColor Red " TarGet Address Domains appears not to be correct."
        Write-Host -ForegroundColor White " Should contain the $Script:ExchangeOnlineDomain domain or the $Script:ExchangeOnlineAltDomain domain."
        $Script:tdIntraOrgTarGetAddressDomainColor = "red"
    }
    Write-Host -ForegroundColor White " DiscoveryEndpoint: "
    if ($Script:IntraOrgCon.DiscoveryEndpoint -like "https://AutoDiscover-s.outlook.com/AutoDiscover/AutoDiscover.svc") {
        Write-Host -ForegroundColor Green "  https://AutoDiscover-s.outlook.com/AutoDiscover/AutoDiscover.svc"
        $Script:tdDiscoveryEndpointColor = "green"
    } else {
        Write-Host -ForegroundColor Red "  The DiscoveryEndpoint appears not to be correct. "
        Write-Host -ForegroundColor White "  It should represent the address of EXO AutoDiscover endpoint."
        Write-Host  "  Examples: https://AutoDiscover-s.outlook.com/AutoDiscover/AutoDiscover.svc; https://outlook.office365.com/AutoDiscover/AutoDiscover.svc "
        $Script:tdDiscoveryEndpointColor = "red"
    }
    Write-Host -ForegroundColor White " Enabled: "
    if ($Script:IntraOrgCon.Enabled -like "True") {
        Write-Host -ForegroundColor Green "  True "
        $Script:tdEnabledColor = "green"
    } else {
        Write-Host -ForegroundColor Red "  On-Prem Intra Organization Connector is not Enabled"
        Write-Host -ForegroundColor White "  In order to use OAuth it Should be True."
        Write-Host "  If it is set to False, the Organization Relationship (DAuth) , if enabled, is used for the Hybrid Availability Sharing"
        $Script:tdEnabledColor = "red"
    }
    Write-Host -ForegroundColor Yellow "https://techcommunity.microsoft.com/t5/exchange-team-blog/demystifying-hybrid-free-busy-what-are-the-moving-parts/ba-p/607704"
    IntraOrgConCheckHtml
}
function AuthServerCheck {
    [CmdletBinding()]
    param(
        [string]$TenantId,
        [string]$AzureEnvironment = "Global",
        [switch]$CheckCloudApplication,
        [switch]$TestGraphAvailability,
        [string]$GraphMailbox
    )

    $targetDomains = @($Script:ExchangeOnlineDomain)
    if (-not [string]::IsNullOrWhiteSpace($Script:OnlinePrimarySmtpAddress)) {
        $targetDomains += ($Script:OnlinePrimarySmtpAddress -split "@")[-1]
    }
    $params = @{
        Server                = $Script:Server
        TenantId              = $TenantId
        TargetDomains         = $targetDomains
        AzureEnvironment      = $AzureEnvironment
        CheckCloudApplication = $CheckCloudApplication
        TestGraphAvailability = $TestGraphAvailability
        GraphMailbox          = $GraphMailbox
    }
    $Script:HybridGraphAssessment = Invoke-FreeBusyHybridCheck @params
    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Dedicated hybrid application / Graph availability"
    foreach ($finding in $Script:HybridGraphAssessment.Findings) {
        $color = switch ($finding.Status) {
            "Pass" { "Green" }
            "Fail" { "Red" }
            "Warning" { "Yellow" }
            default { "Gray" }
        }
        Write-Host -ForegroundColor $color " [$($finding.Status)] $($finding.Name): $($finding.Details)"
    }
    HybridGraphCheckHtml -Assessment $Script:HybridGraphAssessment
}
function PartnerApplicationCheck {
    Write-Host -ForegroundColor Green -Object " Reading the Exchange Online partner application and its configured LinkedAccount"
    PrintDynamicWidthLine
    $selectionError = $null
    try {
        $partnerApplications = @(Get-PartnerApplication -ErrorAction Stop | Where-Object {
                [string]$_.ApplicationIdentifier -eq "00000002-0000-0ff1-ce00-000000000000" -and
                [string]::IsNullOrEmpty([string]$_.Realm)
            } | Select-Object -First 2)
        if ($partnerApplications.Count -ne 1) {
            $selectionError = "Could not identify exactly one Exchange Online partner application. No LinkedAccount was selected."
        }
    } catch {
        $selectionError = "Get-PartnerApplication failed: $($_.Exception.Message)"
    }
    if ($null -ne $selectionError) {
        Write-FreeBusyOAuthFindings -Title "Summary - Partner Application" -Findings @(
            [PSCustomObject]@{ Name = "LinkedAccount"; Status = "Not verified"; Details = $selectionError }
        )
        return
    }
    $PartnerApplication = $partnerApplications[0]
    $PartnerApplication | Select-Object -Property Enabled, ApplicationIdentifier, CertificateStrings, AuthMetadataUrl, Realm, UseAuthServer,
    AcceptSecurityIdentifierInformation, LinkedAccount, IssuerIdentifier, AppOnlyPermissions, ActAsPermissions, Name | Out-Host
    $Script:tdPartnerApplicationEnabled = $PartnerApplication.Enabled
    $Script:tdPartnerApplicationApplicationIdentifier = $PartnerApplication.ApplicationIdentifier
    $Script:tdPartnerApplicationCertificateStrings = $PartnerApplication.CertificateStrings
    $Script:tdPartnerApplicationAuthMetadataUrl = $PartnerApplication.AuthMetadataUrl
    $Script:tdPartnerApplicationRealm = $PartnerApplication.Realm
    $Script:tdPartnerApplicationUseAuthServer = $PartnerApplication.UseAuthServer
    $Script:tdPartnerApplicationAcceptSecurityIdentifierInformation = $PartnerApplication.AcceptSecurityIdentifierInformation
    $Script:tdPartnerApplicationIssuerIdentifier = $PartnerApplication.IssuerIdentifier
    $Script:tdPartnerApplicationAppOnlyPermissions = $PartnerApplication.AppOnlyPermissions
    $Script:tdPartnerApplicationActAsPermissions = $PartnerApplication.ActAsPermissions
    $Script:tdPartnerApplicationName = $PartnerApplication.Name
    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Summary - Partner Application"
    PrintDynamicWidthLine
    Write-Host -ForegroundColor White " Enabled: "
    if ($PartnerApplication.Enabled -like "True" ) {
        Write-Host -ForegroundColor Green " " $PartnerApplication.Enabled
        $Script:tdPartnerApplicationEnabledColor = "green"
    } else {
        Write-Host -ForegroundColor Red " Enabled: False "
        Write-Host -ForegroundColor White " Should be True"
        $Script:tdPartnerApplicationEnabledColor = "red"
    }
    Write-Host -ForegroundColor White " ApplicationIdentifier: "
    if ($PartnerApplication.ApplicationIdentifier -like "00000002-0000-0ff1-ce00-000000000000" ) {
        Write-Host -ForegroundColor Green " " $PartnerApplication.ApplicationIdentifier
        $Script:tdPartnerApplicationApplicationIdentifierColor = "green"
    } else {
        Write-Host -ForegroundColor Red " ApplicationIdentifier does not appear to be correct"
        Write-Host -ForegroundColor White " Should be 00000002-0000-0ff1-ce00-000000000000"
        $Script:tdPartnerApplicationApplicationIdentifierColor = "red"
    }
    Write-Host -ForegroundColor White " AuthMetadataUrl: "
    if ([string]::IsNullOrWhitespace( $PartnerApplication.AuthMetadataUrl)) {
        Write-Host -ForegroundColor Green "  Blank"
        $Script:tdPartnerApplicationAuthMetadataUrlColor = "green"
        $Script:tdPartnerApplicationAuthMetadataUrl = "Blank"
    } else {
        Write-Host -ForegroundColor Red " AuthMetadataUrl does not seem to be correct"
        Write-Host -ForegroundColor White " Should be Blank"
        $Script:tdPartnerApplicationAuthMetadataUrlColor = "red"
        $Script:tdPartnerApplicationAuthMetadataUrl = " Should be Blank"
    }
    Write-Host -ForegroundColor White " Realm: "
    if ([string]::IsNullOrWhitespace( $PartnerApplication.Realm)) {
        Write-Host -ForegroundColor Green "  Blank"
        $Script:tdPartnerApplicationRealmColor = "green"
        $Script:tdPartnerApplicationRealm = "Blank"
    } else {
        Write-Host -ForegroundColor Red "  Realm does not seem to be correct"
        Write-Host -ForegroundColor White " Should be Blank"
        $Script:tdPartnerApplicationRealmColor = "Red"
        $Script:tdPartnerApplicationRealm = "Should be Blank"
    }
    $linkedAccount = $PartnerApplication.LinkedAccount
    $linkedAccountIdentity = $null
    $linkedAccountGuid = [guid]::Empty
    if (-not [string]::IsNullOrWhiteSpace($linkedAccount.DistinguishedName)) {
        $linkedAccountIdentity = [string]$linkedAccount.DistinguishedName
    } elseif ([guid]::TryParse([string]$linkedAccount.ObjectGuid, [ref]$linkedAccountGuid) -and $linkedAccountGuid -ne [guid]::Empty) {
        $linkedAccountIdentity = $linkedAccountGuid.ToString()
    } elseif ($linkedAccount -is [guid] -and $linkedAccount -ne [guid]::Empty) {
        $linkedAccountIdentity = $linkedAccount.ToString()
    } elseif ($linkedAccount -is [string] -and -not [string]::IsNullOrWhiteSpace($linkedAccount)) {
        $candidateIdentity = $linkedAccount.Trim()
        if ([guid]::TryParse($candidateIdentity, [ref]$linkedAccountGuid)) {
            if ($linkedAccountGuid -ne [guid]::Empty) {
                $linkedAccountIdentity = $linkedAccountGuid.ToString()
            }
        } else {
            $linkedAccountIdentity = $candidateIdentity
        }
    }
    if ($null -ne $linkedAccountIdentity) {
        $Script:tdPartnerApplicationLinkedAccount = "Configured: $linkedAccountIdentity"
        $Script:tdPartnerApplicationLinkedAccountColor = "green"
    } elseif ($null -ne $PartnerApplication.PSObject.Properties["LinkedAccount"] -and
        ($null -eq $linkedAccount -or ($linkedAccount -is [string] -and [string]::IsNullOrWhiteSpace($linkedAccount)))) {
        $Script:tdPartnerApplicationLinkedAccount = "Not configured on the Exchange Online partner application."
        $Script:tdPartnerApplicationLinkedAccountColor = "red"
    } else {
        $Script:tdPartnerApplicationLinkedAccount = "Not verified: the configured account identity could not be read."
        $Script:tdPartnerApplicationLinkedAccountColor = "gray"
    }
    Write-Host -ForegroundColor $Script:tdPartnerApplicationLinkedAccountColor -Object " LinkedAccount: $Script:tdPartnerApplicationLinkedAccount"
    PartnerApplicationCheckHtml
    return $linkedAccountIdentity
}

function Write-FreeBusyOAuthFindings {
    param(
        [string]$Title,
        [object[]]$Findings
    )

    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green -Object " $Title"
    foreach ($finding in $Findings) {
        $color = switch ($finding.Status) {
            "Pass" { "Green" }
            "Fail" { "Red" }
            default { "Gray" }
        }
        Write-Host -ForegroundColor $color -Object " [$($finding.Status)] $($finding.Name): $($finding.Details)"
    }
    Write-FreeBusyFindingsHtml -Title $Title -Findings $Findings
}

function ApplicationAccountCheck {
    param(
        [string]$LinkedAccountIdentity
    )

    $title = "Summary - Application Account"
    $lookupError = $null
    $applicationAccount = $null
    if ([string]::IsNullOrWhiteSpace($LinkedAccountIdentity)) {
        $lookupError = "No usable LinkedAccount identity was provided by the partner application. Get-User was not run."
    } else {
        Write-Host -ForegroundColor Green -Object " Get-User -Identity '$($LinkedAccountIdentity.Replace("'", "''"))'"
        try {
            $accounts = @(Get-User -Identity $LinkedAccountIdentity -ErrorAction Stop | Select-Object -First 2)
            if ($accounts.Count -eq 1) {
                $applicationAccount = $accounts[0]
                $returnedIdentities = @(
                    $applicationAccount.DistinguishedName
                    $applicationAccount.Identity.DistinguishedName
                    [string]$applicationAccount.Guid
                    [string]$applicationAccount.Identity.ObjectGuid
                    $applicationAccount.CanonicalName
                    $applicationAccount.UserPrincipalName
                    [string]$applicationAccount.Identity
                    $applicationAccount.Name
                )
                if ($returnedIdentities -notcontains $LinkedAccountIdentity) {
                    $lookupError = "Get-User returned an account that did not match '$LinkedAccountIdentity'."
                }
            } else {
                $lookupError = "Get-User did not return exactly one account for '$LinkedAccountIdentity'."
            }
        } catch {
            $lookupError = "Get-User failed for '$LinkedAccountIdentity': $($_.Exception.Message)"
        }
    }
    if ($null -ne $lookupError) {
        Write-FreeBusyOAuthFindings -Title $title -Findings @(
            [PSCustomObject]@{ Name = "LinkedAccount lookup"; Status = "Not verified"; Details = $lookupError }
            foreach ($propertyName in @("RecipientType", "RecipientTypeDetails", "UserAccountControl")) {
                [PSCustomObject]@{ Name = $propertyName; Status = "Not verified"; Details = "The linked account could not be verified." }
            }
        )
        return
    }

    $expectedProperties = @(
        @{ Name = "RecipientType"; Value = "User" }
        @{ Name = "RecipientTypeDetails"; Value = "LinkedUser" }
        @{ Name = "UserAccountControl"; Value = "AccountDisabled" }
    )
    $findings = @(
        [PSCustomObject]@{ Name = "LinkedAccount lookup"; Status = "Pass"; Details = "Get-User resolved '$LinkedAccountIdentity'." }
        foreach ($property in $expectedProperties) {
            $value = [string]$applicationAccount.($property.Name)
            if ([string]::IsNullOrWhiteSpace($value)) {
                $status = "Not verified"
                $details = "Get-User did not return a value for $($property.Name)."
            } else {
                if ($property.Name -eq "UserAccountControl") {
                    $flags = 0L
                    if ([long]::TryParse($value, [ref]$flags)) {
                        $matchesExpected = ($flags -band 2) -ne 0
                    } else {
                        $matchesExpected = ($value.Trim() -split "\s*,\s*") -contains $property.Value
                    }
                    $expected = "the $($property.Value) flag (a disabled account)"
                } else {
                    $matchesExpected = $value -eq $property.Value
                    $expected = $property.Value
                }
                $status = if ($matchesExpected) { "Pass" } else { "Fail" }
                $details = "Actual: $value. Expected: $expected."
            }
            [PSCustomObject]@{ Name = $property.Name; Status = $status; Details = $details }
        }
    )
    Write-FreeBusyOAuthFindings -Title $title -Findings $findings

    foreach ($identity in @($applicationAccount.DistinguishedName, $applicationAccount.Identity.DistinguishedName, $LinkedAccountIdentity)) {
        if (-not [string]::IsNullOrWhiteSpace($identity)) {
            return [string]$identity
        }
    }
}

function ManagementRoleAssignmentCheck {
    param(
        [string]$RoleAssignee
    )

    $title = "Summary - Management Role Assignments for the linked account"
    $lookupError = $null
    if ([string]::IsNullOrWhiteSpace($RoleAssignee)) {
        $lookupError = "The configured LinkedAccount could not be verified. Get-ManagementRoleAssignment was not run."
    } else {
        Write-Host -ForegroundColor Green -Object " Get-ManagementRoleAssignment -RoleAssignee '$($RoleAssignee.Replace("'", "''"))'"
        try {
            $assignments = @(Get-ManagementRoleAssignment -RoleAssignee $RoleAssignee -ErrorAction Stop)
        } catch {
            $lookupError = "Get-ManagementRoleAssignment failed for '$RoleAssignee': $($_.Exception.Message)"
        }
    }
    if ($null -ne $lookupError) {
        Write-FreeBusyOAuthFindings -Title $title -Findings @(
            [PSCustomObject]@{ Name = "Role assignment lookup"; Status = "Not verified"; Details = $lookupError }
        )
        return
    }

    $assignments | Format-Table -Property Name, Role -AutoSize | Out-Host
    $expectedRoles = @(
        "UserApplication", "ArchiveApplication", "LegalHoldApplication", "Mailbox Search",
        "TeamMailboxLifecycleApplication", "MailboxSearchApplication", "MeetingGraphApplication"
    )
    $findings = @(
        [PSCustomObject]@{ Name = "Role assignee"; Status = "Pass"; Details = "Read role assignments for '$RoleAssignee'." }
        foreach ($role in $expectedRoles) {
            $assigned = $assignments.Role -like "*$role*"
            $status = if ($assigned) { "Pass" } else { "Fail" }
            $details = if ($assigned) { "Role assigned." } else { "Role not found in the returned assignments." }
            [PSCustomObject]@{ Name = $role; Status = $status; Details = $details }
        }
    )
    Write-FreeBusyOAuthFindings -Title $title -Findings $findings
}

function AuthConfigCheck {
    Write-Host -ForegroundColor Green " Get-AuthConfig | Select *Thumbprint, ServiceName, Realm, Name"
    PrintDynamicWidthLine
    $AuthConfig = Get-AuthConfig | Select-Object *Thumbprint, ServiceName, Realm, Name
    $AC = $AuthConfig | Format-List
    $AC
    $Script:tDAuthConfigName = $AuthConfig.Name
    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Summary - Auth Config"
    PrintDynamicWidthLine
    if (![string]::IsNullOrWhitespace($AuthConfig.CurrentCertificateThumbprint)) {
        Write-Host " Thumbprint: "$AuthConfig.CurrentCertificateThumbprint
        Write-Host -ForegroundColor Green " Certificate is Assigned"
        $Script:tDAuthConfigCurrentCertificateThumbprint = $AuthConfig.CurrentCertificateThumbprint
        $Script:tDAuthConfigCurrentCertificateThumbprintColor = "green"
    } else {
        Write-Host " Thumbprint: "$AuthConfig.CurrentCertificateThumbprint
        Write-Host -ForegroundColor Red " No valid certificate Assigned "
        $Script:tDAuthConfigCurrentCertificateThumbprintColor = "red"
        $Script:tDAuthConfigCurrentCertificateThumbprint = "$AuthConfig.CurrentCertificateThumbprint - No valid certificate Assigned "
    }
    if ($AuthConfig.ServiceName -like "00000002-0000-0ff1-ce00-000000000000" ) {
        Write-Host " ServiceName: "$AuthConfig.ServiceName
        Write-Host -ForegroundColor Green " Service Name Seems correct"
        $Script:tDAuthConfigServiceNameColor = "green"
        $Script:tDAuthConfigServiceName = $AuthConfig.ServiceName
    } else {
        Write-Host " ServiceName: "$AuthConfig.ServiceName
        Write-Host -ForegroundColor Red " Service Name does not Seems correct. Should be 00000002-0000-0ff1-ce00-000000000000"
        $Script:tDAuthConfigServiceNameColor = "red"
        $Script:tDAuthConfigServiceName = "$AuthConfig.ServiceName  Should be 00000002-0000-0ff1-ce00-000000000000"
    }
    if ([string]::IsNullOrWhitespace($AuthConfig.Realm)) {
        Write-Host " Realm: "
        Write-Host -ForegroundColor Green " Realm is Blank"
        $Script:tDAuthConfigRealmColor = "green"
        $Script:tDAuthConfigRealm = " Realm is Blank"
    } else {
        Write-Host " Realm: "$AuthConfig.Realm
        Write-Host -ForegroundColor Red " Realm should be Blank"
        $Script:tDAuthConfigRealmColor = "red"
        $Script:tDAuthConfigRealm = "$Script:tDAuthConfig.Realm - Realm should be Blank"
    }
    AuthConfigCheckHtml
}
function CurrentCertificateThumbprintCheck {
    $thumb = Get-AuthConfig | Select-Object CurrentCertificateThumbprint
    $thumbprint = $thumb.CurrentCertificateThumbprint
    #PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Get-ExchangeCertificate -Thumbprint $thumbprint | Select FriendlyName, Issuer, Services, NotAfter, Status, HasPrivateKey, Subject, Thumb*"
    PrintDynamicWidthLine
    $CurrentCertificate = Get-ExchangeCertificate $thumb.CurrentCertificateThumbprint | Select-Object  FriendlyName, Issuer, Services, NotAfter, Status, HasPrivateKey, Subject, Thumb*
    $CC = $CurrentCertificate | Format-List
    $CC

    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Summary - Microsoft Exchange Server Auth Certificate"
    PrintDynamicWidthLine
    if ($CurrentCertificate.Issuer -like "CN=Microsoft Exchange Server Auth Certificate" ) {
        Write-Host " Issuer: " $CurrentCertificate.Issuer
        Write-Host -ForegroundColor Green " Issuer is CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateIssuer = "   $($CurrentCertificate.Issuer) - Issuer is CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateIssuerColor = "green"
    } else {
        Write-Host -ForegroundColor Red "  Issuer is not CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateIssuer = "   $($CurrentCertificate.Issuer) - Issuer is Not CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateIssuerColor = "red"
    }
    if ($CurrentCertificate.Services -like "SMTP" ) {
        Write-Host " Services: " $CurrentCertificate.Services
        Write-Host -ForegroundColor Green "  Certificate enabled for SMTP"
        $Script:tdCurrentCertificateServices = "  $($tdCurrentCertificate.Services) - Certificate enabled for SMTP"
        $Script:tdCurrentCertificateServicesColor = "green"
    } else {
        Write-Host -ForegroundColor Red "  Certificate Not enabled for SMTP"
        $Script:tdCurrentCertificateServices = "  $($tdCurrentCertificate.Services) - Certificate Not enabled for SMTP"
        $Script:tdCurrentCertificateServicesColor = "red"
    }
    if ($CurrentCertificate.Status -like "Valid" ) {
        Write-Host " Status: " $CurrentCertificate.Status
        Write-Host -ForegroundColor Green "  Certificate is valid"
        $Script:tdCurrentCertificateStatus = "  Certificate is valid"
        $Script:tdCurrentCertificateStatusColor = "green"
    } else {
        Write-Host -ForegroundColor Red "  Certificate is not Valid"
        $Script:tdCurrentCertificateStatus = "  Certificate is Not Valid"
        $Script:tdCurrentCertificateStatusColor = "red"
    }
    if ($CurrentCertificate.Subject -like "CN=Microsoft Exchange Server Auth Certificate" ) {
        Write-Host " Subject: " $CurrentCertificate.Subject
        Write-Host -ForegroundColor Green "  Subject is CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateSubject = "  Subject is CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateSubjectColor = "green"
    } else {
        Write-Host -ForegroundColor Red "  Subject is not CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateSubject = "  $($CurrentCertificate.Subject) - Subject should be CN=Microsoft Exchange Server Auth Certificate"
        $Script:tdCurrentCertificateSubjectColor = "red"
    }
    Write-Host -ForegroundColor White "`n Checking Exchange Auth Certificate Distribution `n"
    $CheckAuthCertDistribution = foreach ($name in (Get-ExchangeServer).name) { Get-ExchangeCertificate -Thumbprint (Get-AuthConfig).CurrentCertificateThumbprint -Server $name -ErrorAction SilentlyContinue | Select-Object Identity, thumbprint, Services, subject }
    foreach ($Server in $CheckAuthCertDistribution) {
        $ServerName = ($Server -split "\.")[0]
        Write-Host -ForegroundColor White  "  Server: " $ServerName
        #Write-Host  "   Thumbprint: " $Thumbprint
        if ($Server.Thumbprint -like $thumbprint) {
            Write-Host  "   Thumbprint: "$Server.Thumbprint
            Write-Host  "   Subject: "$Server.Subject
            $ServerIdentity = $Server.Identity
            $Script:tdCheckAuthCertDistribution = "   <div>Certificate with Thumbprint: $($Server.Thumbprint) Subject: $($Server.Subject) is present in Server $ServerIdentity</div>"
            $Script:tdCheckAuthCertDistributionColor = "green"
        }
        if ($Server.Thumbprint -ne $thumbprint) {
            Write-Host -ForegroundColor Red "  Auth Certificate seems Not to be present in $ServerName"
            $Script:tdCheckAuthCertDistribution = "   Auth Certificate seems Not to be present in $ServerName"
            $Script:tdCheckAuthCertDistributionColor = "Red"
        }
    }
    CurrentCertificateThumbprintCheckHtml
}
function OAuthConnectivityCheck {
    $Script:OAuthConnectivityAppId = "Not identified in the EWS test detail."
    Write-Host -ForegroundColor Green " Test-OAuthConnectivity -Service EWS -TarGetUri https://outlook.office365.com/EWS/Exchange.asmx -Mailbox $Script:UserOnPrem"
    PrintDynamicWidthLine
    $Script:OAuthConnectivity = Test-OAuthConnectivity -Service EWS -TarGetUri https://outlook.office365.com/EWS/Exchange.asmx -Mailbox $Script:UserOnPrem
    if ($Script:OAuthConnectivity.ResultType -ne 'Success') {
        $Script:OAuthConnectivity
    }
    if ($Script:OAuthConnectivity.Detail.FullId -like '*(401) Unauthorized*') {
        Write-Host -ForegroundColor Red "Error: The remote Server returned an error: (401) Unauthorized"
        if ($Script:OAuthConnectivity.Detail.FullId -like '*The user specified by the user-context in the token does not exist*') {
            Write-Host -ForegroundColor Yellow "The user specified by the user-context in the token does not exist"
            Write-Host "Please run Test-OAuthConnectivity with a different Exchange On Premises Mailbox"
        }
    }
    Write-Host -ForegroundColor Green " Summary - Test OAuth Connectivity"
    PrintDynamicWidthLine
    if ($Script:OAuthConnectivity.ResultType -like "Success") {
        Write-Host -ForegroundColor Green "$($Script:OAuthConnectivity.ResultType). OAuth Test was completed successfully "
        $Script:OAuthConnectivityResultType = " OAuth Test was completed successfully "
        $Script:OAuthConnectivityResultTypeColor = "green"
    } else {
        Write-Host -ForegroundColor Red " $Script:OAuthConnectivity.ResultType - OAuth Test was completed with Error. "
        Write-Host -ForegroundColor White " Please rerun Test-OAuthConnectivity -Service EWS -TarGetUri https://outlook.office365.com/EWS/Exchange.asmx -Mailbox <On Premises Mailbox> | fl to confirm the test failure"
        $Script:OAuthConnectivityResultType = " <div>OAuth Test was completed with Error.</div><div>Please rerun Test-OAuthConnectivity -Service EWS -TarGetUri https://outlook.office365.com/EWS/Exchange.asmx -Mailbox <On Premises Mailbox> | fl to confirm the test failure</div>"
        $Script:OAuthConnectivityResultTypeColor = "red"
    }
    if ($Script:OAuthConnectivity.Detail.FullId -match "L:(?<appId>[0-9a-fA-F-]{36})-AS:") {
        $usedAppId = $matches["appId"]
        $Script:OAuthConnectivityAppId = "EWS test used application $usedAppId."
        if ($null -ne $Script:HybridGraphAssessment.AuthServer -and
            $usedAppId -ne $Script:HybridGraphAssessment.AuthServer.ApplicationIdentifier) {
            $Script:OAuthConnectivityAppId += " This does not match the selected dedicated application."
            $Script:OAuthConnectivityResultTypeColor = "red"
        }
    }
    if ($Script:HybridGraphAssessment.GraphRouting.State -eq "Enabled" -and
        $Script:OAuthConnectivityResultTypeColor -eq "red") {
        $Script:OAuthConnectivityResultTypeColor = "yellow"
        $Script:OAuthConnectivityResultType += " Graph routing is enabled. This EWS result is not a Graph availability verdict; EWS permissions may intentionally be absent."
    }
    Write-Host -ForegroundColor $Script:OAuthConnectivityResultTypeColor $Script:OAuthConnectivityAppId
    Write-Host " This test targets EWS, not Microsoft Graph. See the separate Graph availability probe result."
    Write-Host -ForegroundColor Green " Reference: "
    Write-Host -ForegroundColor White " Configure OAuth authentication between Exchange and Exchange Online organizations"
    Write-Host -ForegroundColor Yellow " https://technet.microsoft.com/en-us/library/dn594521(v=exchg.150).aspx"
    OAuthConnectivityCheckHtml
}
function AutoDVirtualDCheckOauth {
    Write-Host -ForegroundColor Green " Get-AutoDiscoverVirtualDirectory -Server $($server) | Select Identity, Name,ExchangeVersion,*authentication*"
    PrintDynamicWidthLine
    FetchAutoDiscoverInformation
    $AD = $AutoDiscoveryVirtualDirectoryOAuth | Format-List
    $AD
    AutoDVirtualDCheckOauthHtmlHead
    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Summary - Get-AutoDiscoverVirtualDirectory"
    PrintDynamicWidthLine
    Write-Host -ForegroundColor White "  InternalAuthenticationMethods"
    if ($AutoDiscoveryVirtualDirectoryOAuth.InternalAuthenticationMethods -like "*OAuth*") {
        foreach ( $EWS in $AutoDiscoveryVirtualDirectoryOAuth) {
            Write-Host " $($EWS.Identity) "
            Write-Host -ForegroundColor Green "  InternalAuthenticationMethods Include OAuth Authentication Method "
            $Script:AutoD_VD_Identity = $EWS.Identity
            $Script:AutoD_VD_Name = $EWS.Name
            $Script:AutoD_VD_InternalAuthenticationMethods = $EWS.InternalAuthenticationMethods
            $Script:AutoD_VD_ExternalAuthenticationMethods = $EWS.ExternalAuthenticationMethods
            $Script:AutoD_VD_WSAuthentication = $EWS.WSSecurityAuthentication
            $Script:AutoD_VD_WSAuthenticationColor = "green"
            $Script:AutoD_VD_WindowsAuthentication = $EWS.WindowsAuthentication
            $Script:AutoD_VD_OAuthAuthentication = $EWS.OAuthAuthentication
            if ($Script:AutoD_VD_WindowsAuthentication -eq "True") {
                $Script:AutoD_VD_WindowsAuthenticationColor = "green"
            } else {
                $Script:AutoD_VD_WindowsAuthenticationColor = "red"
            }
            if ($Script:AutoD_VD_OAuthAuthentication -eq "True") {
                $Script:AutoD_VD_OAuthAuthenticationColor = "green"
            } else {
                $Script:AutoD_VD_OAuthAuthenticationColor = "red"
            }
            $Script:AutoD_VD_InternalNblBypassUrl = $EWS.InternalNblBypassUrl
            $Script:AutoD_VD_InternalUrl = $EWS.InternalUrl
            $Script:AutoD_VD_ExternalUrl = $EWS.ExternalUrl
            AutoDVirtualDCheckOauthHtmlOk
        }
    } else {
        Write-Host -ForegroundColor Red "  InternalAuthenticationMethods seems not to include OAuth Authentication Method."
        $Script:AutoD_VD_Identity = $EWS.Identity
        $Script:AutoD_VD_Name = $EWS.Name
        $Script:AutoD_VD_InternalAuthenticationMethods = $EWS.InternalAuthenticationMethods
        $Script:AutoD_VD_ExternalAuthenticationMethods = $EWS.ExternalAuthenticationMethods
        $Script:AutoD_VD_WSAuthentication = $EWS.WSSecurityAuthentication
        $Script:AutoD_VD_WSAuthenticationColor = "green"
        $Script:AutoD_VD_OAuthAuthentication = $EWS.OAuthAuthentication
        $Script:AutoD_VD_WindowsAuthentication = $EWS.WindowsAuthentication
        if ($Script:AutoD_VD_WindowsAuthentication -eq "True") {
            $Script:AutoD_VD_WindowsAuthenticationColor = "green"
        } else {
            $Script:AutoD_VD_WindowsAuthenticationColor = "red"
        }
        $Script:AutoD_VD_InternalNblBypassUrl = $EWS.InternalNblBypassUrl
        $Script:AutoD_VD_InternalUrl = $EWS.InternalUrl
        $Script:AutoD_VD_ExternalUrl = $EWS.ExternalUrl
    }
    Write-Host -ForegroundColor White "`n  ExternalAuthenticationMethods"
    if ($AutoDiscoveryVirtualDirectoryOAuth.ExternalAuthenticationMethods -like "*OAuth*") {
        foreach ( $EWS in $AutoDiscoveryVirtualDirectoryOAuth) {
            Write-Host " $($EWS.Identity) "
            Write-Host -ForegroundColor Green "  ExternalAuthenticationMethods Include OAuth Authentication Method "
        }
    } else {
        Write-Host -ForegroundColor Red "  ExternalAuthenticationMethods seems not to include OAuth Authentication Method."
    }
    Write-Host -ForegroundColor White "`n  WSSecurityAuthentication:"
    if ($AutoDiscoveryVirtualDirectoryOAuth.WSSecurityAuthentication -like "True") {
        foreach ( $AdVd in $AutoDiscoveryVirtualDirectoryOAuth) {
            Write-Host " $($AdVd.Identity) "
            Write-Host -ForegroundColor Green "  WSSecurityAuthentication: $($AdVd.WSSecurityAuthentication)"
        }
    } else {
        Write-Host -ForegroundColor Red "  WSSecurityAuthentication settings are NOT correct."
        foreach ( $AdVd in $AutoDiscoveryVirtualDirectoryOAuth) {
            Write-Host " $($AdVd.Identity) "
            Write-Host -ForegroundColor Red "  WSSecurityAuthentication: $($AdVd.WSSecurityAuthentication).  WSSecurityAuthentication setting should be True."
        }
        Write-Host -ForegroundColor White "  Should be True "
    }
    Write-Host -ForegroundColor White "`n  WindowsAuthentication:"
    if ($AutoDiscoveryVirtualDirectoryOAuth.WindowsAuthentication -eq "True") {
        foreach ( $ser in $AutoDiscoveryVirtualDirectoryOAuth) {
            Write-Host " $($ser.Identity) "
            Write-Host -ForegroundColor Green "  WindowsAuthentication: $($ser.WindowsAuthentication)"
        }
    } else {
        Write-Host -ForegroundColor Red " WindowsAuthentication is NOT correct."
        foreach ( $ser in $AutoDiscoveryVirtualDirectoryOAuth) {
            Write-Host " $($ser.Identity)"
            Write-Host -ForegroundColor Red "  WindowsAuthentication: $($ser.WindowsAuthentication)"
        }
        Write-Host -ForegroundColor White "  Should be True "
    }
}
function EWSVirtualDirectoryCheckOAuth {
    Write-Host -ForegroundColor Green " Get-WebServicesVirtualDirectory  -Server $($server)| Select Identity,Name,ExchangeVersion,*Authentication*,*url"
    PrintDynamicWidthLine
    FetchEWSInformation
    $W = $WebServicesVirtualDirectoryOAuth | Format-List
    $W
    EWSVirtualDirectoryCheckOAuthHtmlHead
    PrintDynamicWidthLine
    Write-Host -ForegroundColor Green " Summary - On-Prem Get-WebServicesVirtualDirectory"
    PrintDynamicWidthLine
    Write-Host -ForegroundColor White "  InternalAuthenticationMethods"
    if ($WebServicesVirtualDirectoryOAuth.InternalAuthenticationMethods -like "*OAuth*") {
        foreach ( $EWS in $WebServicesVirtualDirectoryOAuth) {
            Write-Host " $($EWS.Identity) "
            Write-Host -ForegroundColor Green "  InternalAuthenticationMethods Include OAuth Authentication Method "
            $Script:EwsVDIdentity = $EWS.Identity
            $Script:EwsVDName = $EWS.Name
            $Script:EwsVDInternalAuthenticationMethods = $EWS.InternalAuthenticationMethods
            $Script:EwsVDExternalAuthenticationMethods = $EWS.ExternalAuthenticationMethods
            $Script:EwsVD_WSAuthentication = $EWS.WSSecurityAuthentication
            $Script:EwsVD_WSAuthenticationColor = "green"
            $Script:EwsVDWindowsAuthentication = $EWS.WindowsAuthentication
            $Script:EwsVDOAuthAuthentication = $EWS.OAuthAuthentication
            if ($Script:EwsVDWindowsAuthentication -eq "True") {
                $Script:EwsVDWindowsAuthenticationColor = "green"
            } else {
                $Script:EWS_VDWindowsAuthenticationColor = "red"
            }
            if ($EwsVDOAuthAuthentication -eq "True") {
                $Script:EwsVDW_OAuthAuthenticationColor = "green"
            } else {
                $Script:EWS_DOAuthAuthenticationColor = "red"
            }
            $Script:EwsVDInternalNblBypassUrl = $EWS.InternalNblBypassUrl
            $Script:EwsVDInternalUrl = $EWS.InternalUrl
            $Script:EwsVDExternalUrl = $EWS.ExternalUrl
            EWSVirtualDirectoryCheckOAuthHtmlOk
        }
    } else {
        Write-Host -ForegroundColor Red "  InternalAuthenticationMethods seems not to include OAuth Authentication Method."
        $Script:EwsVDIdentity = $EWS.Identity
        $Script:EwsVDName = $EWS.Name
        $Script:EwsVDInternalAuthenticationMethods = $EWS.InternalAuthenticationMethods
        $Script:EwsVDExternalAuthenticationMethods = $EWS.ExternalAuthenticationMethods
        $Script:EwsVD_WSAuthentication = $EWS.WSSecurityAuthentication
        $Script:EwsVD_WSAuthenticationColor = "green"
        $Script:EwsVDWindowsAuthentication = $EWS.WindowsAuthentication
        $Script:EwsVDOAuthAuthentication = $EWS.OAuthAuthentication
        if ($Script:EwsVDWindowsAuthentication -eq "True") {
            $Script:EwsVDWindowsAuthenticationColor = "green"
        } else {
            $Script:EWS_DWindowsAuthenticationColor = "red"
        }
        if ($EwsVDOAuthAuthentication -eq "True") {
            $Script:EwsVDW_OAuthAuthenticationColor = "green"
        } else {
            $Script:EWS_DOAuthAuthenticationColor = "red"
        }
        $Script:EwsVDInternalNblBypassUrl = $EWS.InternalNblBypassUrl
        $Script:EwsVDInternalUrl = $EWS.InternalUrl
        $Script:EwsVDExternalUrl = $EWS.ExternalUrl
        EWSVirtualDirectoryCheckOAuthHtmlNotOk
    }
    Write-Host -ForegroundColor White "`n  ExternalAuthenticationMethods"
    if ($WebServicesVirtualDirectoryOAuth.ExternalAuthenticationMethods -like "*OAuth*") {
        foreach ( $EWS in $WebServicesVirtualDirectoryOAuth) {
            Write-Host " $($EWS.Identity) "
            Write-Host -ForegroundColor Green "  ExternalAuthenticationMethods Include OAuth Authentication Method "
        }
    } else {
        Write-Host -ForegroundColor Red "  ExternalAuthenticationMethods seems not to include OAuth Authentication Method."
    }
    Write-Host -ForegroundColor White "`n  WSSecurityAuthentication:"
    if ($WebServicesVirtualDirectoryOAuth.WSSecurityAuthentication -like "True") {
        foreach ( $EWS in $WebServicesVirtualDirectoryOAuth) {
            Write-Host " $($EWS.Identity) "
            Write-Host -ForegroundColor Green "  WSSecurityAuthentication: $($EWS.WSSecurityAuthentication) "
        }
    } else {
        Write-Host -ForegroundColor Red "  WSSecurityAuthentication is NOT correct."
        foreach ( $EWS in $WebServicesVirtualDirectoryOauth) {
            Write-Host " $($EWS.Identity) "
            Write-Host -ForegroundColor Red "  WSSecurityAuthentication: $($EWS.WSSecurityAuthentication)"
        }
        Write-Host -ForegroundColor White "  Should be True"
    }
    #PrintDynamicWidthLine
    Write-Host -ForegroundColor White "`n  WindowsAuthentication:"
    if ($WebServicesVirtualDirectoryOauth.WindowsAuthentication -eq "True") {
        foreach ( $ser in $WebServicesVirtualDirectoryOauth) {
            Write-Host " $($ser.Identity) "
            Write-Host -ForegroundColor Green "  WindowsAuthentication: $($ser.WindowsAuthentication)"
        }
    } else {
        Write-Host -ForegroundColor Red " WindowsAuthentication is NOT correct."
        foreach ( $ser in $WebServicesVirtualDirectoryOauth) {
            Write-Host " $($ser.Identity)"
            Write-Host -ForegroundColor Red "  WindowsAuthentication: $($ser.WindowsAuthentication)"
        }
        Write-Host -ForegroundColor White "  Should be True "
    }
}
