# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
<#
.SYNOPSIS

.\FreeBusyChecker.ps1

.DESCRIPTION

This script can be used to validate the Availability configuration of the following Exchange Server Versions:

- Exchange Server
- Exchange Online

Required Permissions:

    - Organization Management
    - Domain Admin

Please make sure that the account used is a member of the Local Administrator group. This should be fulfilled on Exchange Servers by being a member of the Organization Management group. However, if the group membership was adjusted, or in case the script is executed on a non-Exchange system like a management Server, you need to add your account to the Local Administrator group.

How To Run:

This script must be run as Administrator in Exchange Management Shell on an Exchange Server. You can provide no parameters, and the script will just run against Exchange On-Premises and Exchange Online to query for OAuth and DAuth configuration settings. It will compare existing values with standard values and provide details of what may not be correct.
Please take note that though this script may output that a specific setting is not a standard setting, it does not mean that your configurations are incorrect. For example, DNS may be configured with specific mappings that this script cannot evaluate.

To collect information for Exchange Online a connection to Exchange Online must be established before running the script using Connection Prefix "EO".

Example:

PS C:\scripts\FreeBusyChecker> Connect-ExchangeOnline -Prefix EO

.PARAMETER Auth
Allows you to choose the authentication type to validate.
.PARAMETER Org
Allows you to choose the organization type to validate.
.PARAMETER OnPremisesUser
Specifies the Exchange On Premise User that will be used to test Free Busy Settings.
.PARAMETER OnlineUser
Specifies the Exchange Online User that will be used to test Free Busy Settings.
.PARAMETER OnPremDomain
Specifies the domain for on-premises Organization.
.PARAMETER OnPremEWSUrl
Specifies the EWS (Exchange Web Services) URL for on-premises Exchange Server.
.PARAMETER OnPremLocalDomain
Specifies the local AD domain for the on-premises Organization.
.PARAMETER Help
Show help for this script.
.PARAMETER TenantId
Selects the tenant-specific AzureAD AuthServer. Use this when target domains do not uniquely identify one tenant.
.PARAMETER AzureEnvironment
Selects the cloud endpoints for dedicated hybrid application and Graph checks. Defaults to Global.
.PARAMETER CheckCloudApplication
Uses an existing Microsoft Graph PowerShell session in this Exchange Management Shell for read-only inspection of the dedicated application, permissions, consent, and Auth certificate registration. Sign in with Connect-MgGraph and delegated Application.Read.All before running the checker.
.PARAMETER TestGraphAvailability
Tests Graph availability using the dedicated application and the current local Auth certificate. Requires GraphMailbox.
This tests application access to Graph, not the complete Exchange-routed Free/Busy lookup.
.PARAMETER GraphMailbox
Specifies the Exchange Online mailbox UPN used for the optional Graph availability probe.

.EXAMPLE
.\FreeBusyChecker.ps1
This cmdlet will run the Free Busy Checker script and Check Availability OAuth and DAuth Configurations both for Exchange On-Premises and Exchange Online.
.EXAMPLE
.\FreeBusyChecker.ps1 -Auth OAuth
This cmdlet will run the Free Busy Checker Script against OAuth Availability Configurations.
.EXAMPLE
.\FreeBusyChecker.ps1 -Auth DAuth
This cmdlet will run the Free Busy Checker Script against DAuth Availability Configurations.
.EXAMPLE
.\FreeBusyChecker.ps1 -Org ExchangeOnline
This cmdlet will run the Free Busy Checker Script for Exchange Online Availability Configurations.
.EXAMPLE
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise
This cmdlet will run the Free Busy Checker Script for Exchange On-Premises OAuth or DAuth Availability Configurations.
.EXAMPLE
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise,ExchangeOnline -Auth All
This cmdlet will run the Free Busy Checker Script for Exchange On-Premises and Exchange Online OAuth or DAuth Availability Configurations.
.EXAMPLE
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth
This cmdlet will run the Free Busy Checker Script for Exchange On-Premises Availability OAuth Configurations
.EXAMPLE
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck -TenantId "11111111-2222-3333-4444-555555555555"
Checks the dedicated hybrid application and Graph configuration locally without signing in to Microsoft Graph.
.EXAMPLE
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck -CheckCloudApplication -TestGraphAvailability -GraphMailbox "user@contoso.com"
After signing in with Connect-MgGraph in the same shell, inspects the dedicated application in Entra ID and requests availability with the dedicated app's own certificate credentials.
#>

# Exchange On-Premises
#>
#region Properties and Parameters

#Requires -Module ActiveDirectory

[CmdletBinding(DefaultParameterSetName = "FreeBusyInfo_OP", SupportsShouldProcess)]

param(
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [ValidateSet('DAuth', 'OAuth', 'All', '')]
    [string[]]$Auth,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [ValidateSet('ExchangeOnPremise', 'ExchangeOnline')]
    [string[]]$Org,
    [Parameter(Mandatory = $true, ParameterSetName = "Help")]
    [switch]$Help,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [string]$OnPremisesUser,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [string]$OnlineUser,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [string]$OnPremDomain,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [string]$OnPremEWSUrl,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [string]$OnPremLocalDomain,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [ValidatePattern("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")]
    [string]$TenantId,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [ValidateSet("Global", "USGovernmentL4", "USGovernmentL5", "ChinaCloud", "BleuCloud", "DelosCloud")]
    [string]$AzureEnvironment = "Global",
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [switch]$CheckCloudApplication,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [switch]$TestGraphAvailability,
    [Parameter(Mandatory = $false, ParameterSetName = "Test")]
    [ValidatePattern("^[^@\s/]+@[^@\s/]+$")]
    [string]$GraphMailbox,
    [Parameter(Mandatory = $true, ParameterSetName = "ScriptUpdateOnly", HelpMessage = "Update only script.")]
    [switch]$ScriptUpdateOnly,
    [switch]$SkipVersionCheck
)
begin {
    if ($TestGraphAvailability -and [string]::IsNullOrWhiteSpace($GraphMailbox)) {
        throw "Specify -GraphMailbox with the Exchange Online mailbox UPN when using -TestGraphAvailability."
    }
    if (($CheckCloudApplication -or $TestGraphAvailability) -and
        (($Auth -and $Auth -notcontains "OAuth" -and $Auth -notcontains "All") -or
        ($Org -and $Org -notcontains "ExchangeOnPremise"))) {
        throw "Optional Graph checks require on-premises OAuth checks. Use -Org ExchangeOnPremise -Auth OAuth or include both organizations/authentication methods."
    }
    . $PSScriptRoot\Functions\OnPremDAuthFunctions.ps1
    . $PSScriptRoot\Functions\OnPremOAuthFunctions.ps1
    $helperLoadPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Stop"
        . $PSScriptRoot\Functions\HybridGraphFunctions.ps1
    } catch {
        throw "Unable to load FreeBusyChecker helper files. For a copied lab deployment, run the standalone built FreeBusyChecker.ps1. To run the multi-file source, keep the complete CSS-Exchange repository folder structure, including Shared. Dependency error: $($_.Exception.Message)"
    } finally {
        $ErrorActionPreference = $helperLoadPreference
    }
    . $PSScriptRoot\Functions\ExoDAuthFunctions.ps1
    . $PSScriptRoot\Functions\ExoOAuthFunctions.ps1
    . $PSScriptRoot\Functions\htmlContent.ps1
    . $PSScriptRoot\Functions\hostOutput.ps1
    . $PSScriptRoot\Functions\CommonFunctions.ps1
    . $PSScriptRoot\..\..\Shared\Confirm-ExchangeShell.ps1
    . $PSScriptRoot\..\..\Shared\ScriptUpdateFunctions\GenericScriptUpdate.ps1
} end {
    $Script:countOrgRelIssues = (0)
    $Script:WebServicesVirtualDirectory = $null
    $Script:HybridGraphAssessment = $null
    $Script:Server = hostname
    $Script:startingDate = (Get-Date -Format yyyyMMdd_HHmmss)
    $Script:htmlFile = "$PSScriptRoot\FBCheckerOutput_$($Script:startingDate).html"

    loadingParameters
    #Parameter input

    if (-not $OnlineUser) {
        $remoteMailbox = Get-RemoteMailbox -ResultSize 1 -WarningAction SilentlyContinue
    } else {
        $remoteMailbox = Get-RemoteMailbox $OnlineUser -ResultSize 1 -WarningAction SilentlyContinue -ErrorAction SilentlyContinue
    }
    $Script:UserOnline = $remoteMailbox.RemoteRoutingAddress.SmtpAddress
    $Script:OnlinePrimarySmtpAddress = [string]$remoteMailbox.PrimarySmtpAddress

    $Script:ExchangeOnlineDomain = ($Script:UserOnline -split "@")[1]

    if ($Script:ExchangeOnlineDomain -like "*.mail.onmicrosoft.com") {
        $Script:ExchangeOnlineAltDomain = (($Script:ExchangeOnlineDomain.Split(".")))[0] + ".onmicrosoft.com"
    } else {
        $Script:ExchangeOnlineAltDomain = (($Script:ExchangeOnlineDomain.Split(".")))[0] + ".mail.onmicrosoft.com"
    }
    $Script:temp = "*" + $Script:ExchangeOnlineDomain
    $Script:UserOnPrem = ""
    if (-not  $OnPremisesUser) {
        $Script:UserOnPrem = Get-mailbox -ResultSize 2 -WarningAction SilentlyContinue -Filter 'EmailAddresses -like $temp -and HiddenFromAddressListsEnabled -eq $false' -ErrorAction SilentlyContinue
        if ($Script:UserOnPrem) {
            $Script:UserOnPrem = $Script:UserOnPrem[1].PrimarySmtpAddress.Address
        }
    } else {
        $Script:UserOnPrem = Get-mailbox $OnPremisesUser -WarningAction SilentlyContinue -Filter 'EmailAddresses -like $temp -and HiddenFromAddressListsEnabled -eq $false' -ErrorAction SilentlyContinue
        $Script:UserOnPrem = $Script:UserOnPrem.PrimarySmtpAddress.Address
    }
    $Script:ExchangeOnPremDomain = ($Script:UserOnPrem -split "@")[1]

    if (-not $OnPremEWSUrl) {
        FetchEWSInformation
    } else {
        FetchEWSInformation
        $Script:ExchangeOnPremEWS = ($OnPremEWSUrl)
    }

    if (-not $OnPremDomain) {
        $ADDomain = Get-ADDomain
        $Script:ExchangeOnPremLocalDomain = $ADDomain.forest
    } else {
        $Script:ExchangeOnPremLocalDomain = $OnPremDomain
    }

    $Script:ExchangeOnPremLocalDomain = $ADDomain.forest
    if ([string]::IsNullOrWhitespace($ADDomain)) {
        $Script:ExchangeOnPremLocalDomain = $Script:ExchangeOnPremDomain
    }

    if ($Script:ExchangeOnPremDomain) {
        $Script:FedInfoEOP = Get-federationInformation -DomainName $Script:ExchangeOnPremDomain  -BypassAdditionalDomainValidation -ErrorAction SilentlyContinue -WarningAction SilentlyContinue | Select-Object *
    }
    #endregion

    if ($Help) {
        PrintDynamicWidthLine
        ShowHelp
        PrintDynamicWidthLine
        exit
    }
    #region Show Parameters
    $Script:IntraOrgCon = Get-IntraOrganizationConnector -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Where-Object { $_.TargetAddressDomains -contains $Script:ExchangeOnlineDomain } | Select-Object Name, TarGetAddressDomains, DiscoveryEndpoint, Enabled
    ShowParameters
    CheckParameters
    if ($Script:IntraOrgCon.enabled -eq $true) {
        $Auth = hostOutputIntraOrgConEnabled($Auth)
    }
    if ($Script:IntraOrgCon.enabled -eq $false) {
        hostOutputIntraOrgConNotEnabled
    }
    # Free busy Lookup methods
    PrintDynamicWidthLine
    $Script:OrgRel = Get-OrganizationRelationship | Where-Object { ($_.DomainNames -like $Script:ExchangeOnlineDomain) }  -WarningAction SilentlyContinue -ErrorAction SilentlyContinue  | Select-Object Enabled, Identity, DomainNames, FreeBusy*, TarGet*
    $Script:EDiscoveryEndpoint = Get-IntraOrganizationConfiguration -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Select-Object OnPremiseDiscoveryEndpoint
    $Script:SPDomainsOnprem = Get-SharingPolicy -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Format-List Domains
    $Script:SPOnprem = Get-SharingPolicy  -WarningAction SilentlyContinue -ErrorAction SilentlyContinue | Select-Object *

    if ($Org -contains 'ExchangeOnPremise' -or -not $Org) {
        #region DAuth Checks
        if ($Auth -like "DAuth" -or -not $Auth -or $Auth -like "All") {
            Write-Host "  Testing DAuth Configuration"
            OrgRelCheck -OrgRelParameter $Script:OrgRel
            PrintDynamicWidthLine
            FedInfoCheck
            FedTrustCheck
            AutoDVirtualDCheck
            PrintDynamicWidthLine
            EWSVirtualDirectoryCheck
            AvailabilityAddressSpaceCheck
            TestFedTrust
            TestOrgRel
        }
        #endregion
        #region OAuth Check
        if ($Auth -like "OAuth" -or -not $Auth -or $Auth -like "All") {
            Write-Host "  Testing OAuth Configuration"
            IntraOrgConCheck
            PrintDynamicWidthLine
            $hybridCheckParams = @{
                TenantId              = $TenantId
                AzureEnvironment      = $AzureEnvironment
                CheckCloudApplication = $CheckCloudApplication
                TestGraphAvailability = $TestGraphAvailability
                GraphMailbox          = $GraphMailbox
            }
            AuthServerCheck @hybridCheckParams
            PrintDynamicWidthLine
            $linkedAccountIdentity = PartnerApplicationCheck
            PrintDynamicWidthLine
            $roleAssignee = ApplicationAccountCheck -LinkedAccountIdentity $linkedAccountIdentity
            PrintDynamicWidthLine
            ManagementRoleAssignmentCheck -RoleAssignee $roleAssignee
            PrintDynamicWidthLine
            AuthConfigCheck
            PrintDynamicWidthLine
            CurrentCertificateThumbprintCheck
            PrintDynamicWidthLine
            AutoDVirtualDCheckOAuth
            PrintDynamicWidthLine
            EWSVirtualDirectoryCheckOAuth
            PrintDynamicWidthLine
            AvailabilityAddressSpaceCheckOAuth
            PrintDynamicWidthLine
            OAuthConnectivityCheck
            PrintDynamicWidthLine
        }
        #endregion
    }
    # EXO Part
    if ($Org -contains 'ExchangeOnline' -or -not $Org) {
        #region ConnectExo
        $Exo = Test-ExchangeOnlineConnection
        if (-not ($Exo)) {
            Write-Host -ForegroundColor Red "`n Please connect to Exchange Online Using the EXO V3 module using EO as connection Prefix to collect Exchange OnLine Free Busy configuration Information."
            Write-Host -ForegroundColor Cyan "`n`n   Example: PS C:\Connect-ExchangeOnline -Prefix EO"
            Write-Host -ForegroundColor Yellow "`n   More Info at:https://learn.microsoft.com/en-us/powershell/exchange/exchange-online-powershell-v2?view=exchange-ps"
            exit
        }
        Write-Host " Connected to Exchange Online."
        $Script:ExoOrgRel = Get-EOOrganizationRelationship | Where-Object { ($_.DomainNames -like $Script:ExchangeOnPremDomain ) } | Select-Object Enabled, Identity, DomainNames, FreeBusy*, TarGet*
        $Script:ExoIntraOrgCon = Get-EOIntraOrganizationConnector | Select-Object Name, TarGetAddressDomains, DiscoveryEndpoint, Enabled
        $Script:tarGetAddressPr1 = ("https://AutoDiscover." + $Script:ExchangeOnPremDomain + "/AutoDiscover/AutoDiscover.svc/WSSecurity")
        $Script:tarGetAddressPr2 = ("https://" + $Script:ExchangeOnPremDomain + "/AutoDiscover/AutoDiscover.svc/WSSecurity")
        exoHeaderHtml

        #endregion

        #region ExoDAuthCheck
        if ($Auth -like "DAuth" -or -not $Auth -or $Auth -like "All") {
            PrintDynamicWidthLine
            Write-Host $TestingExoDAuthConfiguration
            ExoOrgRelCheck
            PrintDynamicWidthLine
            ExoFedOrgIdCheck
            PrintDynamicWidthLine
            ExoTestOrgRelCheck
            SharingPolicyCheck
        }
        #endregion

        #region ExoOauthCheck
        if ($Auth -like "OAuth" -or -not $Auth -or $Auth -like "All") {
            Write-Host $TestingExoOAuthConfiguration
            ExoIntraOrgConCheck
            PrintDynamicWidthLine
            EXOIntraOrgConfigCheck
            PrintDynamicWidthLine
            EXOAuthServerCheck
            PrintDynamicWidthLine
            ExoTestOAuthCheck
            PrintDynamicWidthLine
        }
        #endregion

        Write-Host -ForegroundColor Green $ThatIsAllForTheExchangeOnlineSide

        PrintDynamicWidthLine
    }

    Stop-Transcript
}
