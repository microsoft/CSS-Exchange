# Hybrid-Free-Busy-Configuration-Checker

View this Project at GitHub! [GitHub Repository](https://github.com/microsoft/CSS-Exchange/Diagnostics/FreeBusyChecker)

Download the latest release: [FreeBusyChecker.ps1](https://github.com/microsoft/CSS-Exchange/releases/latest/download/FreeBusyChecker.ps1)

To Provide Feedback about this tool: [Feedback Form](https://forms.office.com/pages/responsepage.aspx?id=v4j5cvGGr0GRqy180BHbR2LVru-UswhJmHot_XEUrVVURFVMRkE5VUg4QUU0MEpNRjgxUExPVlBVOS4u)

- This script does not make changes to current settings. It collects relevant configuration information regarding Hybrid Free Busy configurations on Exchange On Premises Servers and on Exchange Online, both for OAuth and DAuth.

- This is a Beta Version. Please double check on any information provided by this script before proceeding to address any changes to your Environment. Be advised that there may be incorrect content in the provided output.

Run the script from an elevated Exchange Management Shell on an Exchange server. Use `-Org ExchangeOnPremise -Auth OAuth` for on-premises OAuth diagnostics, including the dedicated hybrid application and Graph settings. Connect to Exchange Online with `Connect-ExchangeOnline -Prefix EO` only when you want the Exchange Online diagnostics. That connection is not required for the on-premises Graph checks.

The checker compares your settings with expected values. A nonstandard value may be intentional. For example, the checker cannot evaluate custom DNS mappings in your environment.

Example Screen Output:

![image](./image1.png)

Example TXT Output:

![image](./image2.png)

Supported Exchange Server Versions:

The script can be used to validate the Availability configuration for:

- Exchange Server
- Exchange Online

Required Permissions:

- Organization Management
- Domain Admins

Please make sure that the account used is a member of the Local Administrator group. This should be fulfilled on Exchange servers by being a member of the Organization Management group. However, if the group membership was adjusted or in case the script is executed on a non-Exchange system like a management server, you need to add your account to the Local Administrator group.

Other Pre Requisites:

Module  : ActiveDirectory Module
Module  : ExchangeOnlineManagement Module (only for Exchange Online checks; connect using `-Prefix EO`)


## Syntax:

```powershell
    .\FreeBusyChecker.ps1
        [-Auth <string[]>]
        [-Org <string[]>]
        [-OnPremisesUser <string>]
        [-OnlineUser <string>]
        [-OnPremDomain <string>]
        [-OnPremEWSUrl <string>]
        [-OnPremLocalDomain <string>]
        [-TenantId <string>]
        [-AzureEnvironment <string>]
        [-CheckCloudApplication]
        [-TestGraphAvailability]
        [-GraphMailbox <string>]
        [-SkipVersionCheck]
```

Run `-Help` on its own to display the script's help:

```powershell
.\FreeBusyChecker.ps1 -Help
```

## Output

The script writes two files:

- **HTML report:** `FBCheckerOutput_<timestamp>.html` in the folder containing the script.
- **Console transcript:** `FreeBusyChecker_<timestamp>.txt` in the shell's current folder. Change to the script's folder before running it if you want both files together.

The HTML report can be opened offline in a browser. The Graph, linked-account, and role-assignment sections use these status badges:

| Status | Color | Meaning |
| --- | --- | --- |
| **Pass** | Green | The check verified the expected value or operation. |
| **Fail** | Red | The check found a mismatch or a failed operation. |
| **Warning** | Amber | Review the finding in the context of your environment. |
| **Not verified** | Gray | The checker could not confirm the condition, for example because a lookup failed. |
| **Not checked** | Gray | The check was not run, for example because an optional switch was not used. |

[Open a sample HTML report](./Graph-Report-Sample.html#diagnostics) to see the status badges and report layout. The report uses synthetic data and can be downloaded and opened offline.

Use the browser's Print command to print the report or save it as a PDF.

## Exchange Online partner application account

The on-premises OAuth checks follow the Exchange Online partner application's configured [`LinkedAccount`](https://learn.microsoft.com/powershell/module/exchangepowershell/set-partnerapplication#-linkedaccount). The account does not have to be in the default `Users` container. The checker prefers the linked account's distinguished name, verifies that `Get-User` returns the intended account, and uses the resolved identity for role-assignment checks.

The expected `RecipientType` is `User`, `RecipientTypeDetails` is `LinkedUser`, and `UserAccountControl` must include `AccountDisabled`. A blank `LinkedAccount` is reported as not configured. If the checker cannot verify the configured account, it marks the properties and role assignments **Not verified** and skips the role query. If the role query fails for a verified account, the role lookup is also **Not verified**. An unexpected property value or a missing expected role after a successful lookup is a **Fail**. These checks do not move, recreate, enable, or modify the account.

## Dedicated hybrid application and Graph availability

### Copying the script to a lab server

Use the **standalone built script** when copying FreeBusyChecker to an Exchange server. It embeds its shared helpers and can be placed in a new folder by itself; a `Functions` or `Shared` folder is not required alongside it.

The files under `Diagnostics/FreeBusyChecker` are the multi-file development source, not a standalone distribution. If running that source, preserve the complete CSS-Exchange repository layout, including `Shared` at the repository root. Copying only the FreeBusyChecker source folder leaves dependencies missing.

Errors such as `Get-CloudServiceEndpoint`, `Get-ExchangeSettingOverride`, or `Get-ProcessedServerList` not being recognized indicate missing script helpers, not missing Exchange cmdlets or proof of a broken Graph configuration. Incomplete source copies stop during helper loading with deployment guidance rather than generating cascading null-assessment errors.

For an unreleased lab build, retain `-SkipVersionCheck` so the test script does not replace itself with the published release. Extract a standalone lab package to a new folder to avoid confusing it with an older source copy.

### Checks and prerequisites

The on-premises OAuth checks also inspect the dedicated Exchange hybrid application and the Microsoft Graph availability workflow. These checks are read-only: they do not create an app, grant permissions or consent, upload certificates, change AuthServer, create overrides, or refresh server configuration.

The on-premises OAuth run checks:

- The effective, accepted `Global/ExchangeOnpremAsThirdPartyAppId` and `SettingOverride/RouteThroughMSGraph` overrides on the current server, including their `Enabled` values. Override names are not assumed. Rejected, duplicate, or unreadable settings are not treated as enabled.
- The target tenant's AzureAD AuthServer, including `Enabled`, `Realm`, `ApplicationIdentifier`, `DomainName`, `GraphBaseUrl`, issuer, and token/metadata endpoints. The dedicated client ID must not be confused with the first-party Exchange or Graph resource IDs.
- Installed Exchange builds using HealthChecker's shared `Get-ExSetupFileVersionInfo` reader and `Get-ExchangeBuildVersionInformation` catalog. The current server is read directly; other servers use the shared remote-execution helpers. Graph hybrid starts with Exchange SE May 2026 HU (15.2.2562.41); Exchange 2016/2019 can use the dedicated app's EWS workflow but not the new Graph workflow.
- Cloud support and, when Graph routing is enabled or an optional Graph check is requested, Graph endpoint reachability. Current Microsoft guidance supports the Exchange Graph hybrid workflow in Global only. Endpoint reachability does not verify tokens, permissions, or Free/Busy, and a reachable national-cloud endpoint does not establish Exchange support there.

Use `-TenantId` if more than one tenant matches the target domains. The checker does not choose the first AuthServer arbitrarily. In a multi-tenant hybrid deployment, repeat validation for every tenant: the Graph routing override can affect tenants other than the one selected for this run.

The console shows progress while collecting settings, checking installed builds, and running the requested Graph checks, even without `-Verbose`. A progress message or a configured routing path does not prove that availability works. A denied cloud query leaves the inspection **Not verified**.

Version findings show the actual detected build, the collection source, and the Graph minimum from the shared catalog. If the installed binary version cannot be read, the checker displays the Exchange Shell's `Get-ExchangeServer.AdminDisplayVersion` as a **CU-only fallback**, following HealthChecker's approach. This fallback does not prove which hotfix is installed. An Exchange SE CU baseline therefore remains **Not verified** for the Graph hotfix requirement. A failed version read is not classified as an offline server; the collection detail is reported instead.

### Optional cloud application inspection

`-CheckCloudApplication` uses the optional `Microsoft.Graph.Authentication` module and delegated `Application.Read.All`. It requires an existing Microsoft Graph PowerShell session for the tenant identified by `AuthServer.Realm`. The checker does not start interactive sign-in, so device codes stay outside the checker's transcript. The module handles its own access tokens; the checker does not extract them.

Install the optional module separately if needed:

```powershell
Install-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser
```

The checker does not install modules automatically. An administrator may need to approve the read-only inspection permission. In the **same Exchange Management Shell** where you will run the checker, connect first:

```powershell
Connect-MgGraph -TenantId "<tenant-guid>" -Environment Global -Scopes "Application.Read.All" -UseDeviceCode -ContextScope Process
```

Use the `Realm` GUID from the selected AzureAD AuthServer, not the Intra-Organization Connector GUID. Complete device-code sign-in in your browser. Then run FreeBusyChecker with `-CheckCloudApplication` in the same shell. If no session is active, the checker prints the sign-in command and continues with the other checks. An existing session for a different tenant or cloud is rejected before directory queries run. The checker performs only Graph `GET` requests for directory inspection and follows pagination only within the selected Graph endpoint.

If optional inspection reports `An error occurred when writing to a listener`, run it from a **fresh Exchange Management Shell without importing `ExchangeOnlineManagement` or connecting to Exchange Online**. Sign in to Graph in that shell, then use the cloud inspection command in [Parameters and lab examples](#parameters-and-lab-examples). The two modules can load conflicting identity libraries in the same process. The checker no longer loads Exchange Online PowerShell at startup; run Exchange Online diagnostics in a separate shell if you encounter this conflict. A listener error leaves cloud permissions, consent, and certificate registration **Not verified**; it does not mean Graph Free/Busy failed.

The checker looks up the application by its client ID and uses the same expected application-permission definitions as ConfigureExchangeHybridApplication. It inspects:

- The dedicated application and its service-principal permission/consent information.
- `Calendars.Read` application permission and tenant-wide admin consent for availability.
- `MailboxSettings.Read`, `MailTips.ReadBasic.All`, and `ProfilePhoto.Read.All` separately for the other hybrid Graph features. Missing these does not automatically mean Free/Busy is broken.
- `full_access_as_app` and consent when the configured outbound workflow is dedicated-app EWS.
- Whether the current AuthConfig certificate thumbprint matches a currently valid application key credential. If a next certificate is configured, its registration is checked separately.

Local-only checks remain usable if cloud inspection cannot complete. Certificate contents, access tokens, and calendar contents are not added to the report.

### Optional live Graph availability probe

`-TestGraphAvailability -GraphMailbox <cloud mailbox UPN>` uses the dedicated app's own client ID and the active Auth certificate from the local machine certificate store to obtain a Graph token and call `calendar/getSchedule` for a one-hour window. The certificate must be valid and its private key accessible on the server running the script. `GraphMailbox` must be a cloud mailbox UPN, not an assumed remote-routing address.

This probe does not use the cloud inspector's delegated token. It checks the mailbox-level schedule response as well as HTTP success, without saving calendar contents. A successful result proves that the dedicated app can obtain availability through Graph; a real Exchange/Outlook Free/Busy lookup is still needed to verify the complete Exchange-routed flow.

The live probe does not require the Graph authentication module. It reads the exact Auth certificate from `Cert:\LocalMachine\My` and signs with its RSA private key. Exchange reporting `HasPrivateKey=True` does not prove that the account running the shell has permission to open that key. If signing fails, the warning and report include the underlying error and certificate store/thumbprint. Run elevated and investigate the reported key/provider access issue; the checker does not export private keys, replace certificates, or modify key permissions.

The existing `Test-OAuthConnectivity -Service EWS` result remains an **EWS** test. Its diagnostic App ID is displayed when available. With Graph routing enabled, an EWS failure is shown for review rather than being presented as a failed Graph availability probe, since EWS permissions might intentionally be absent. Existing inbound Exchange Online-to-on-premises checks are preserved.

### Parameters and lab examples

| Parameter | Purpose |
| --- | --- |
| `TenantId` | Select the AzureAD AuthServer by tenant GUID; otherwise matching target domains are used when multiple objects exist. |
| `AzureEnvironment` | Cloud endpoints for the new checks: `Global` (default), `USGovernmentL4`, `USGovernmentL5`, `ChinaCloud`, `BleuCloud`, or `DelosCloud`. This does not parameterize the older EWS/DAuth checks. |
| `CheckCloudApplication` | Inspect the cloud application, Graph permissions/consent, and certificate registration using a Graph PowerShell session started in the same shell. |
| `TestGraphAvailability` | Opt into a Graph availability request authenticated as the dedicated app. Requires `GraphMailbox`. |
| `GraphMailbox` | Exchange Online mailbox UPN for the optional availability probe. |
| `SkipVersionCheck` | Skip script updates; combine this with lab switches to keep an unreleased test build from updating itself. |

Run these examples from the folder with the standalone script in an elevated Exchange Management Shell. Replace the example mailbox addresses and keep your existing `-OnPremisesUser` and `-OnlineUser` choices. If you specify `-TenantId` or `-AzureEnvironment`, keep those selections on each rerun.

Run local readiness checks first. No Graph sign-in is needed:

```powershell
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck `
    -OnPremisesUser "alex@contoso.com" -OnlineUser "sam@contoso.com"
```

After running `Connect-MgGraph` and completing sign-in, add read-only cloud inspection in the same shell:

```powershell
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck `
    -OnPremisesUser "alex@contoso.com" -OnlineUser "sam@contoso.com" `
    -CheckCloudApplication
```

To test the dedicated app's access to Graph availability without a delegated Graph session, supply the cloud mailbox UPN:

```powershell
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck `
    -OnPremisesUser "alex@contoso.com" -OnlineUser "sam@contoso.com" `
    -TestGraphAvailability -GraphMailbox "sam@contoso.com"
```

Both optional switches can be combined. They require the on-premises OAuth checks, so they cannot be combined with DAuth-only or Exchange-Online-only runs.

When either optional check is skipped, the console and HTML report show a complete `FreeBusyChecker.ps1` rerun example rather than only a switch name. Run the example from the script's folder, replace the sample cloud mailbox UPN, and retain your existing mailbox options. Explicit tenant and cloud selections are included in the suggested command.

See [Deploy dedicated Exchange hybrid app](https://learn.microsoft.com/exchange/hybrid-deployment/deploy-dedicated-hybrid-app) for current build/cloud support and configuration guidance.


## Usage:

- Run the script from an elevated Exchange Management Shell on an Exchange server. Without `-Auth`, the checker uses its default authentication selection. Use `-Auth All` to request both OAuth and DAuth checks. Exchange Online checks require a connection with the `EO` prefix.

- To connect to Exchange Online:

```powershell
          Connect-ExchangeOnline -Prefix EO
```

- Please take note that though this script may output that a specific setting is not a standard setting, it does not mean that your configurations are incorrect. For example, DNS may be configured with specific mappings that this script can not evaluate.


Valid Input Option Parameters:

  Parameter               : Auth
    Options               : All; DAuth; OAUth; Null

        All               : Collects information both for OAuth and DAuth;
        DAuth             : DAuth Authentication
        OAuth             : OAuth Authentication
        Default Value.    : Null. No switch input means the script will collect information for the current used method. If OAuth is enabled only OAuth is checked.

  Parameter               : Org
    Options               : ExchangeOnPremise; ExchangeOnline; Null

        ExchangeOnPremise : Use ExchangeOnPremise parameter to collect Availability information in the Exchange On Premise Tenant
        ExchangeOnline    : Use ExchangeOnline parameter to collect Availability information in the Exchange Online Tenant
        Default Value.    : Null. No switch input means the script will collect both Exchange On Premise and Exchange OnlineAvailability configuration Detail

  Parameter               : OnPremisesUser
    Options               : Exchange On premise Email Address

        OnPremisesUser    : Use OnPremisesUser parameter to run script using a specific Exchange on premises mailbox

  Parameter               : OnlineUser
    Options               : Exchange Online Hybrid Email Address

        OnlineUser        : Use OnlineUser parameter to run script using a specific Exchange Online Hybrid mailbox

  Parameter               : OnPremEWSUrl
    Options               : Exchange On Premises EWS url

        OnPremEWSUrl      : Use OnPremEWSUrl parameter to run script specifying the Exchange On Premises EWS url

  Parameter               : OnPremLocalDomain
    Options               : Exchange On Premises EWS url

        OnPremLocalDomain : Use OnPremLocalDomain parameter to run script specifying the Exchange On Premises local Domain


## Examples:

- This cmdlet will establish connection to Exchange Online using a Prefix to assure cmdlet independence between Exchange On Premises and Exchange Online. If connection to Exchange online is not established with "EO" Prefix script will collect Exchange On Premises Information only-

```powershell
          Connect-ExchangeOnline -Prefix EO
```

- Run the checker with its default authentication selection. Connect to Exchange Online first if you want to include those checks.

```powershell
.\FreeBusyChecker.ps1
```

- Request both authentication methods for both organizations after connecting to Exchange Online.

```powershell
.\FreeBusyChecker.ps1 -Org ExchangeOnPremise,ExchangeOnline -Auth All
```

- This cmdlet will run the Free Busy Checker Script against for OAuth Availability Configurations only.

```powershell
            PS C:\> .\FreeBusyChecker.ps1 -Auth OAuth
```

- This cmdlet will run the Free Busy Checker Script against for DAuth Availability Configurations only.

```powershell
            PS C:\> .\FreeBusyChecker.ps1 -Auth DAuth
```

- This cmdlet will run the Free Busy Checker Script for Exchange Online Availability Configurations only.

```powershell
            PS C:\> .\FreeBusyChecker.ps1 -Org ExchangeOnline
```

- This cmdlet will run the Free Busy Checker Script for Exchange On Premises OAuth and DAuth Availability Configurations only.

```powershell
            PS C:\> .\FreeBusyChecker.ps1 -Org ExchangeOnPremise
```

- This cmdlet will run the Free Busy Checker Script for Exchange On Premises Availability OAuth Configurations using a specific On Premises mailbox

```powershell
            PS C:\> .\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -OnPremisesUser John.OnPrem@Contoso.com
```
