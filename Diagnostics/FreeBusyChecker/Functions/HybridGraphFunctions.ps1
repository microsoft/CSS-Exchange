# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\..\..\..\Shared\Get-ExchangeSettingOverride.ps1
. $PSScriptRoot\..\..\..\Shared\Get-ExSetupFileVersionInfo.ps1
. $PSScriptRoot\..\..\..\Shared\Get-ExchangeBuildVersionInformation.ps1
. $PSScriptRoot\..\..\..\Shared\Invoke-ScriptBlockHandler.ps1
. $PSScriptRoot\..\..\..\Shared\ScriptBlockFunctions\Add-ScriptBlockInjection.ps1
. $PSScriptRoot\..\..\..\Shared\AzureFunctions\Get-CloudServiceEndpoint.ps1
. $PSScriptRoot\..\..\..\Shared\AzureFunctions\Get-NewJsonWebToken.ps1
. $PSScriptRoot\..\..\..\Shared\AzureFunctions\Get-NewOAuthToken.ps1
. $PSScriptRoot\..\..\..\Shared\AzureFunctions\Invoke-GraphApiRequest.ps1
. $PSScriptRoot\..\..\..\Shared\GraphApiFunctions\New-ApiPermissionObject.ps1
. $PSScriptRoot\..\..\..\Shared\GraphApiFunctions\Test-GraphApiEndpoint.ps1

function Get-FreeBusyExchangeVersionInformation {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Server
    )

    $minimum = $null
    Get-ExchangeBuildVersionInformation -Version "ExchangeSE" -CU "RTM" -SU "May26HU" |
        Invoke-RemotePipelineHandler -Result ([ref]$minimum)
    if ($null -eq $minimum -or $null -eq $minimum.BuildVersion) {
        throw "The shared Exchange build catalog did not return the Graph workflow minimum (Exchange SE May26HU)."
    }

    $versions = New-Object 'System.Collections.Generic.List[object]'
    $exchangeServers = @(Get-ExchangeServer -ErrorAction Stop | Where-Object { [string]$_.ServerRole -notmatch "Edge" })
    foreach ($exchangeServer in $exchangeServers) {
        $name = [string]$exchangeServer.Name
        $local = $name -eq $Server.Split(".")[0] -or $exchangeServer.Fqdn -eq $Server
        $binary = $null
        $versionInfo = $null
        $installedVersion = $null
        $readErrors = New-Object 'System.Collections.Generic.List[string]'
        $catchAction = {
            if ($Error.Count -gt 0) {
                $readErrors.Add($Error[0].Exception.Message)
            }
        }
        try {
            if ($local) {
                Get-ExSetupFileVersionInfo -CatchActionFunction $catchAction |
                    Invoke-RemotePipelineHandler -Result ([ref]$binary)
            } else {
                $injection = @{
                    PrimaryScriptBlock = ${Function:Get-ExSetupFileVersionInfo}
                    IncludeScriptBlock = ${Function:Invoke-CatchActionError}
                }
                $scriptBlock = Add-ScriptBlockInjection @injection
                Invoke-ScriptBlockHandler -ComputerName $exchangeServer.Fqdn -ScriptBlock $scriptBlock `
                    -ScriptBlockDescription "Read installed Exchange build on $name" -CatchActionFunction $catchAction |
                    Invoke-RemotePipelineHandler -Result ([ref]$binary)
            }
        } catch {
            $readErrors.Add($_.Exception.Message)
        }

        $parsed = [version]::new()
        $exact = @($binary | Where-Object { $null -ne $_ }).Count -eq 1 -and
        [version]::TryParse([string]$binary.FileVersion, [ref]$parsed) -and $parsed.Revision -ge 0
        if ($exact) {
            $installedVersion = $parsed
            Get-ExchangeBuildVersionInformation -FileVersion $installedVersion |
                Invoke-RemotePipelineHandler -Result ([ref]$versionInfo)
            $source = if ($local) { "Local ExSetup.exe (HealthChecker reader)" } else { "Remote ExSetup.exe (HealthChecker reader)" }
            $support = if ($versionInfo.MajorVersion -eq "ExchangeSE") {
                if ($installedVersion -ge $minimum.BuildVersion) { "Supported" } else { "Unsupported" }
            } elseif ($versionInfo.MajorVersion -in @("Exchange2013", "Exchange2016", "Exchange2019")) {
                "Unsupported"
            } else {
                "Unknown"
            }
            $details = "${name}: $($versionInfo.FriendlyName), installed build $installedVersion. Source: $source. Graph minimum: $($minimum.BuildVersion) (Exchange SE May26HU)."
        } else {
            $source = "Get-ExchangeServer.AdminDisplayVersion (CU baseline only)"
            $support = "Unknown"
            if (-not [string]::IsNullOrWhiteSpace([string]$exchangeServer.AdminDisplayVersion)) {
                try {
                    Get-ExchangeBuildVersionInformation -AdminDisplayVersion $exchangeServer.AdminDisplayVersion -CatchActionFunction $catchAction |
                        Invoke-RemotePipelineHandler -Result ([ref]$versionInfo)
                    if ($versionInfo.MajorVersion -in @("Exchange2013", "Exchange2016", "Exchange2019")) {
                        $support = "Unsupported"
                    }
                } catch {
                    $readErrors.Add($_.Exception.Message)
                }
            }
            if ($readErrors.Count -eq 0) {
                $readErrors.Add("The binary reader did not return one complete ExSetup.exe file version.")
            }
            $reason = ($readErrors | Select-Object -Unique) -join " "
            $details = "${name}: installed binary build could not be read. Exchange Shell reports '$($exchangeServer.AdminDisplayVersion)' ($($versionInfo.FriendlyName)). Source: $source; this does not establish the installed hotfix level. Collection detail: $reason"
            Write-Warning $details
        }
        $versions.Add([PSCustomObject]@{
                Name                = $name
                Fqdn                = $exchangeServer.Fqdn
                InstalledBuild      = $installedVersion
                AdminDisplayVersion = [string]$exchangeServer.AdminDisplayVersion
                Source              = $source
                GraphSupport        = $support
                Details             = $details
            })
    }
    return [PSCustomObject]@{
        MinimumGraphBuild = $minimum.BuildVersion
        Servers           = $versions
    }
}

function Add-FreeBusyHybridFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Assessment,

        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidateSet("Pass", "Fail", "Warning", "Not verified", "Not checked")]
        [string]$Status,

        [Parameter(Mandatory = $true)]
        [string]$Details
    )

    $Assessment.Findings.Add([PSCustomObject]@{
            Name    = $Name
            Status  = $Status
            Details = $Details
        })
}

function Get-FreeBusyOverrideState {
    [CmdletBinding()]
    param(
        [object]$OverrideInformation,
        [string]$Component,
        [string]$Section
    )

    $state = "Unknown"
    $details = "Effective server settings could not be read. An AD override alone does not prove that the server has applied it."
    $updated = [DateTime]::MinValue
    $snapshotValid = $false
    if ($null -ne $OverrideInformation) {
        if ($OverrideInformation.LastUpdated -is [DateTime]) {
            $updated = $OverrideInformation.LastUpdated
            $snapshotValid = $true
        } else {
            $snapshotValid = [DateTime]::TryParse([string]$OverrideInformation.LastUpdated, [ref]$updated) -or
            [DateTime]::TryParse([string]$OverrideInformation.LastUpdated, [System.Globalization.CultureInfo]::InvariantCulture,
                [System.Globalization.DateTimeStyles]::AllowWhiteSpaces, [ref]$updated)
        }
    }
    if ($snapshotValid -and $updated -ne [DateTime]::MinValue) {
        $overrides = @($OverrideInformation.SimpleSettingOverrides | Where-Object {
                $_.ComponentName -eq $Component -and $_.SectionName -eq $Section
            })
        $accepted = @($overrides | Where-Object { $_.Status -eq "Accepted" })
        if ($overrides.Count -eq 0) {
            $state = "Not configured"
            $details = "No effective override for $Component/$Section was found on this server."
        } elseif ($accepted.Count -gt 1) {
            $state = "Conflict"
            $details = "Multiple accepted overrides for $Component/$Section were found: $($accepted.Name -join ', '). Review duplicate or conflicting settings."
        } elseif ($accepted.Count -eq 0) {
            $state = "Rejected"
            $details = "The override exists but is not accepted on this server: $($overrides.Name -join ', ')."
        } else {
            $parameters = @($accepted[0].Parameters | Where-Object { $_ -match "^\s*Enabled\s*=\s*(true|false)\s*$" })
            if ($parameters.Count -eq 1) {
                $enabled = $parameters[0] -match "=\s*true\s*$"
                $state = if ($enabled) { "Enabled" } else { "Disabled" }
                $details = "$Component/$Section is $state through accepted override '$($accepted[0].Name)'."
            } else {
                $details = "Accepted override '$($accepted[0].Name)' does not contain one unambiguous Enabled=true/false parameter."
            }
        }
    }

    return [PSCustomObject]@{
        State   = $state
        Details = $details
    }
}

function Get-FreeBusyAuthServerSelection {
    [CmdletBinding()]
    param(
        [object[]]$AuthServers,
        [string]$TenantId,
        [string[]]$TargetDomains
    )

    $candidates = @($AuthServers | Where-Object { [string]$_.Type -eq "AzureAD" })
    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $candidates = @($candidates | Where-Object { [string]$_.Realm -eq $TenantId })
    } elseif ($candidates.Count -gt 1) {
        $candidates = @($candidates | Where-Object {
                $domains = @($_.DomainName | ForEach-Object {
                        if ($null -ne $_.Domain) { [string]$_.Domain } else { [string]$_ }
                    })
                @($TargetDomains | Where-Object { $_ -in $domains }).Count -gt 0
            })
    }

    $status = "Pass"
    $details = "Selected the AzureAD AuthServer for the target tenant."
    $authServer = $null
    if ($null -eq $AuthServers) {
        $status = "Not verified"
        $details = "AuthServer information could not be collected."
    } elseif ($candidates.Count -eq 0) {
        $status = "Fail"
        $details = "No unique AzureAD AuthServer matches the target tenant/domains. Specify -TenantId for a multi-tenant configuration."
    } elseif ($candidates.Count -gt 1) {
        $status = "Fail"
        $details = "Multiple AzureAD AuthServers match. Specify -TenantId or review duplicate objects; the checker will not choose the first object."
    } else {
        $authServer = $candidates[0]
        $details = "Selected '$($authServer.Name)' (tenant $($authServer.Realm))."
    }

    return [PSCustomObject]@{
        AuthServer = $authServer
        Status     = $status
        Details    = $details
    }
}

function Get-FreeBusyHybridAssessment {
    [CmdletBinding()]
    param(
        [string]$Server,
        [string]$TenantId,
        [string[]]$TargetDomains,
        [string]$AzureEnvironment = "Global",
        [object[]]$AuthServers,
        [object]$OverrideInformation,
        [object]$ServerInformation
    )

    $cloud = Get-CloudServiceEndpoint -EndpointName $AzureEnvironment -ErrorAction Stop
    if ($null -eq $cloud -or [string]::IsNullOrWhiteSpace($cloud.GraphApiEndpoint) -or
        [string]::IsNullOrWhiteSpace($cloud.AzureADEndpoint)) {
        throw "Unable to resolve the $AzureEnvironment cloud endpoints. Verify that the FreeBusyChecker shared helpers are loaded from the standalone build or the complete repository."
    }
    $selection = Get-FreeBusyAuthServerSelection -AuthServers $AuthServers -TenantId $TenantId -TargetDomains $TargetDomains
    $dedicated = Get-FreeBusyOverrideState -OverrideInformation $OverrideInformation -Component "Global" -Section "ExchangeOnpremAsThirdPartyAppId"
    $graph = Get-FreeBusyOverrideState -OverrideInformation $OverrideInformation -Component "SettingOverride" -Section "RouteThroughMSGraph"
    $assessment = [PSCustomObject]@{
        Server               = $Server
        AuthServer           = $selection.AuthServer
        Cloud                = $cloud
        DedicatedApplication = $dedicated
        GraphRouting         = $graph
        Findings             = New-Object 'System.Collections.Generic.List[object]'
    }
    $mode = if ($graph.State -eq "Enabled") { "Microsoft Graph (configured)" } elseif ($graph.State -in @("Disabled", "Not configured") -and $dedicated.State -eq "Enabled") { "Dedicated application / EWS (configured)" } else { "Not verified" }
    $modeStatus = if ($mode -eq "Not verified") { "Not verified" } elseif ($dedicated.State -eq "Enabled") { "Pass" } else { "Fail" }
    Add-FreeBusyHybridFinding -Assessment $assessment -Name "Outbound availability path" -Status $modeStatus -Details "$mode. This describes configuration only; inspect the separate network, cloud, and availability probe results below."

    $dedicatedStatus = if ($dedicated.State -eq "Enabled") { "Pass" } elseif ($dedicated.State -eq "Unknown") { "Not verified" } else { "Fail" }
    Add-FreeBusyHybridFinding -Assessment $assessment -Name "Dedicated hybrid application override" -Status $dedicatedStatus -Details $dedicated.Details
    $graphStatus = switch ($graph.State) {
        "Enabled" { "Pass" }
        "Unknown" { "Not verified" }
        "Conflict" { "Fail" }
        default { "Warning" }
    }
    Add-FreeBusyHybridFinding -Assessment $assessment -Name "Graph routing override" -Status $graphStatus -Details $graph.Details
    if ($graph.State -eq "Enabled" -and $dedicated.State -ne "Enabled") {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Graph routing dependency" -Status "Fail" -Details "Graph routing is enabled, but the dedicated hybrid application feature is not confirmed enabled."
    }

    $cloudStatus = if ($AzureEnvironment -eq "Global") { "Pass" } elseif ($graph.State -eq "Enabled") { "Fail" } else { "Warning" }
    Add-FreeBusyHybridFinding -Assessment $assessment -Name "Graph hybrid cloud support" -Status $cloudStatus -Details "Current Microsoft guidance supports the Exchange Graph hybrid workflow in Global only. Selected cloud: $AzureEnvironment. Graph API availability in another cloud does not imply Exchange hybrid workflow support."

    $shortServer = $Server.Split(".")[0]
    $localServer = @($ServerInformation.Servers | Where-Object { $_.Name -eq $shortServer -or $_.Fqdn -eq $Server })
    if ($null -eq $ServerInformation -or $localServer.Count -ne 1) {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Local Graph workflow build" -Status "Not verified" -Details "No version result was collected for $Server. Review the collection warning. This does not mean that the server is offline."
    } elseif ($localServer[0].GraphSupport -eq "Unsupported") {
        $buildStatus = if ($graph.State -eq "Enabled") { "Fail" } else { "Warning" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Local Graph workflow build" -Status $buildStatus -Details $localServer[0].Details
    } elseif ($localServer[0].GraphSupport -eq "Supported" -and $null -ne $localServer[0].InstalledBuild) {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Local Graph workflow build" -Status "Pass" -Details $localServer[0].Details
    } else {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Local Graph workflow build" -Status "Not verified" -Details $localServer[0].Details
    }
    if ($null -ne $ServerInformation) {
        $supported = @($ServerInformation.Servers | Where-Object { $_.GraphSupport -eq "Supported" -and $null -ne $_.InstalledBuild })
        $unsupported = @($ServerInformation.Servers | Where-Object { $_.GraphSupport -eq "Unsupported" })
        $unverified = @($ServerInformation.Servers | Where-Object { $_.GraphSupport -notin @("Supported", "Unsupported") -or ($_.GraphSupport -eq "Supported" -and $null -eq $_.InstalledBuild) })
        $supportedText = if ($supported.Count) { ($supported | ForEach-Object { "$($_.Name) ($($_.InstalledBuild))" }) -join ", " } else { "none" }
        $unsupportedText = if ($unsupported.Count) { ($unsupported | ForEach-Object { $_.Details }) -join " " } else { "none" }
        $unverifiedText = if ($unverified.Count) { ($unverified | ForEach-Object { $_.Details }) -join " " } else { "none" }
        $serverStatus = if ($unsupported.Count -or $unverified.Count -or $supported.Count -eq 0) { "Warning" } else { "Pass" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Organization Graph workflow builds" -Status $serverStatus -Details "Verified Graph-capable builds: $supportedText. Unsupported: $unsupportedText. Not verified: $unverifiedText. Version collection failures do not establish that a server is offline."
    }

    Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer selection" -Status $selection.Status -Details $selection.Details
    $tenantRealms = @($AuthServers | Where-Object { [string]$_.Type -eq "AzureAD" } |
            Select-Object -ExpandProperty Realm -Unique)
    if ($tenantRealms.Count -gt 1) {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Multi-tenant Graph coverage" -Status "Warning" -Details "The Graph routing override can affect every hybrid tenant. This run validates one selected tenant only; rerun with each -TenantId and verify permissions/consent before enabling Graph organization-wide."
    }
    $authServer = $selection.AuthServer
    if ($null -ne $authServer) {
        $enabledStatus = if ($authServer.Enabled -eq $true) { "Pass" } else { "Fail" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer enabled" -Status $enabledStatus -Details "Enabled: $($authServer.Enabled); Type: $($authServer.Type)."
        $realm = [guid]::Empty
        $realmValid = [guid]::TryParse([string]$authServer.Realm, [ref]$realm) -and $realm -ne [guid]::Empty
        $realmStatus = if ($realmValid) { "Pass" } else { "Fail" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer tenant" -Status $realmStatus -Details "Realm: $($authServer.Realm)."
        $appId = [guid]::Empty
        $appValid = [guid]::TryParse([string]$authServer.ApplicationIdentifier, [ref]$appId) -and
        $appId -ne [guid]::Empty -and
        [string]$appId -notin @("00000002-0000-0ff1-ce00-000000000000", "00000003-0000-0000-c000-000000000000")
        $appStatus = if ($appValid) { "Pass" } else { "Fail" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Dedicated application identifier" -Status $appStatus -Details "ApplicationIdentifier: $($authServer.ApplicationIdentifier). This must be the dedicated app's client ID, not the Exchange or Graph resource ID. Existence and consent require the optional cloud check."
        $domains = @($authServer.DomainName | ForEach-Object {
                if ($null -ne $_.Domain) { [string]$_.Domain } else { [string]$_ }
            })
        $domainStatus = if (@($TargetDomains | Where-Object { $_ -in $domains }).Count -gt 0) { "Pass" } else { "Fail" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer target domains" -Status $domainStatus -Details "Configured domains: $($domains -join ', '). Expected target domain(s): $($TargetDomains -join ', ')."

        $graphBaseUrl = ([string]$authServer.GraphBaseUrl).TrimEnd("/")
        $baseUrlStatus = if ($graphBaseUrl -eq $assessment.Cloud.GraphApiEndpoint) { "Pass" } elseif ($graph.State -eq "Enabled") { "Fail" } else { "Warning" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer GraphBaseUrl" -Status $baseUrlStatus -Details "Configured: '$graphBaseUrl'; expected: '$($assessment.Cloud.GraphApiEndpoint)'. This property is required for Graph routing, not for the dedicated app's EWS-only workflow."

        if ($AzureEnvironment -eq "Global") {
            $issuerStatus = if ($authServer.IssuerIdentifier -eq "https://sts.windows.net/$($authServer.Realm)/") { "Pass" } else { "Fail" }
            Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer issuer" -Status $issuerStatus -Details "IssuerIdentifier: $($authServer.IssuerIdentifier). Expected https://sts.windows.net/<tenant ID>/."
        } else {
            Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer issuer" -Status "Not verified" -Details "IssuerIdentifier: $($authServer.IssuerIdentifier). Validate the issuer against your cloud's published federation metadata; worldwide issuer values are not enforced."
        }
        $authorities = @($assessment.Cloud.AzureADEndpoint)
        if ($AzureEnvironment -eq "Global") {
            $authorities += "https://login.windows.net"
        }
        $tokenPath = "(?:common|$([regex]::Escape([string]$authServer.Realm)))/oauth2/(?:v2\.0/)?token/?"
        $tokenMatches = @($authorities | Where-Object {
                $authServer.TokenIssuingEndpoint -match "^$([regex]::Escape($_))/$tokenPath$"
            }).Count -gt 0
        $metadataMatches = @($authorities | Where-Object { $authServer.AuthMetadataUrl -like "$_/*/FederationMetadata/2007-06/FederationMetadata.xml" }).Count -gt 0
        $tokenStatus = if ($tokenMatches) { "Pass" } else { "Fail" }
        $metadataStatus = if ($metadataMatches) { "Pass" } else { "Fail" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer token endpoint" -Status $tokenStatus -Details "TokenIssuingEndpoint: $($authServer.TokenIssuingEndpoint)."
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "AuthServer metadata endpoint" -Status $metadataStatus -Details "AuthMetadataUrl: $($authServer.AuthMetadataUrl)."
    }

    return $assessment
}

function Test-FreeBusyCloudCertificate {
    [CmdletBinding()]
    param(
        [object]$Assessment,
        [object]$Application,
        [string]$Thumbprint,
        [string]$Name,
        [switch]$NextCertificate
    )

    if ([string]::IsNullOrWhiteSpace($Thumbprint)) {
        $status = if ($NextCertificate) { "Not checked" } else { "Fail" }
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name $Name -Status $status -Details "No $Name thumbprint is configured in AuthConfig."
        return
    }
    $matchingKeys = @($Application.KeyCredentials | Where-Object {
            $identifier = [string]$_.customKeyIdentifier
            if ($identifier -match "^[0-9a-f]{40}$") {
                $identifier -eq $Thumbprint
            } elseif (-not [string]::IsNullOrWhiteSpace($identifier)) {
                try {
                    $bytes = [Convert]::FromBase64String($identifier)
                    ([BitConverter]::ToString($bytes).Replace("-", "")) -eq $Thumbprint
                } catch [FormatException] {
                    Write-Verbose "The application returned an invalid certificate key identifier."
                    $false
                }
            }
        })
    $validKeys = @($matchingKeys | Where-Object {
            $start = [DateTime]::MinValue
            $end = [DateTime]::MinValue
            [DateTime]::TryParse([string]$_.startDateTime, [ref]$start) -and
            [DateTime]::TryParse([string]$_.endDateTime, [ref]$end) -and
            $start.ToUniversalTime() -le [DateTime]::UtcNow -and
            $end.ToUniversalTime() -gt [DateTime]::UtcNow
        })
    $status = if ($validKeys.Count) { "Pass" } elseif ($NextCertificate) { "Warning" } else { "Fail" }
    Add-FreeBusyHybridFinding -Assessment $Assessment -Name $Name -Status $status -Details "AuthConfig thumbprint $Thumbprint has $($validKeys.Count) currently valid matching key credential(s) on the dedicated application. No certificate was uploaded or changed."
}

function Invoke-FreeBusyDirectoryGraphQuery {
    [CmdletBinding()]
    param(
        [string]$GraphApiUrl,
        [string]$Query
    )

    $base = "$($GraphApiUrl.TrimEnd('/'))/v1.0/"
    $next = [uri]("$base$Query")
    $items = New-Object 'System.Collections.Generic.List[object]'
    $visited = New-Object 'System.Collections.Generic.HashSet[string]'
    while ($null -ne $next) {
        if (-not $next.AbsoluteUri.StartsWith($base, [StringComparison]::OrdinalIgnoreCase) -or
            -not $visited.Add($next.AbsoluteUri)) {
            throw "Graph returned an unexpected or repeated pagination URL. Directory inspection was stopped."
        }
        Write-Verbose -Message "Requesting Graph directory page $($visited.Count) for $($next.AbsolutePath)..."
        $response = Invoke-MgGraphRequest -Method GET -Uri $next.AbsoluteUri -OutputType PSObject -ErrorAction Stop
        if ($null -eq $response -or $null -eq $response.PSObject.Properties["value"] -or $null -eq $response.value) {
            throw "Graph did not return the expected directory list response."
        }
        foreach ($item in $response.value) {
            $items.Add($item)
        }
        $next = $null
        if (-not [string]::IsNullOrWhiteSpace([string]$response.'@odata.nextLink')) {
            $next = [uri]$response.'@odata.nextLink'
        }
    }
    return $items
}

function Invoke-FreeBusyCloudApplicationCheck {
    [CmdletBinding()]
    param(
        [object]$Assessment,
        [object]$AuthConfiguration
    )

    $authServer = $Assessment.AuthServer
    $invalidIdentity = @($Assessment.Findings | Where-Object {
            $_.Name -in @("AuthServer tenant", "Dedicated application identifier") -and $_.Status -ne "Pass"
        }).Count -gt 0
    if ($null -eq $authServer -or $invalidIdentity) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Cloud application inspection" -Status "Not verified" -Details "A valid, unambiguous tenant and dedicated application ID are required before cloud inspection."
        return
    }
    Write-Host -Object "  Checking the current Microsoft Graph PowerShell session..."
    $requiredCommands = @("Get-MgContext", "Get-MgEnvironment", "Invoke-MgGraphRequest")
    $missingCommands = @($requiredCommands | Where-Object { $null -eq (Get-Command -Name $_ -ErrorAction SilentlyContinue) })
    if ($missingCommands.Count) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Cloud application inspection" -Status "Not verified" -Details "Optional cloud inspection requires Microsoft.Graph.Authentication. Install it separately:`nInstall-Module -Name Microsoft.Graph.Authentication -Scope CurrentUser`nSign in with Connect-MgGraph in the same Exchange Management Shell before rerunning the checker. Local checks and the certificate-based Graph probe do not require this module."
        return
    }
    $environmentName = switch ($Assessment.Cloud.GraphApiEndpoint) {
        "https://graph.microsoft.com" { "Global" }
        "https://graph.microsoft.us" { "USGov" }
        "https://dod-graph.microsoft.us" { "USGovDoD" }
        "https://microsoftgraph.chinacloudapi.cn" { "China" }
        default { $Assessment.Cloud.EnvironmentName }
    }
    $environment = Get-MgEnvironment -Name $environmentName -ErrorAction Stop
    if ($null -eq $environment -or ([string]$environment.GraphEndpoint).TrimEnd("/") -ne $Assessment.Cloud.GraphApiEndpoint) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Cloud application inspection" -Status "Not verified" -Details "The installed Graph authentication module does not expose the expected $environmentName endpoint. Update the module or use a correctly configured Graph SDK environment; no directory queries were sent."
        return
    }
    $signInCommand = 'Connect-MgGraph -TenantId "{0}" -Environment {1} -Scopes "Application.Read.All" -UseDeviceCode -ContextScope Process' -f $authServer.Realm, $environmentName
    $context = Get-MgContext -ErrorAction Stop
    if ($null -eq $context) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Cloud application inspection" -Status "Not verified" -Details "No Microsoft Graph PowerShell session is active. After the checker finishes, run this in the same Exchange Management Shell:`n$signInCommand`nComplete sign-in in your browser, then rerun FreeBusyChecker with -CheckCloudApplication. The checker does not start interactive sign-in."
        return
    }
    if ([string]$context.TenantId -ne [string]$authServer.Realm -or [string]$context.Environment -ne $environmentName) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Cloud application tenant" -Status "Fail" -Details "The existing Graph SDK session does not match the AuthServer tenant/cloud. Reconnect in the same Exchange Management Shell before rerunning the checker:`n$signInCommand`nNo application queries were performed."
        return
    }

    Write-Host -Object "  Reading the dedicated hybrid application from Microsoft Graph..."
    $directoryParams = @{ GraphApiUrl = $Assessment.Cloud.GraphApiEndpoint }
    $apps = @(Invoke-FreeBusyDirectoryGraphQuery @directoryParams -Query "applications?`$filter=appId eq '$($authServer.ApplicationIdentifier)'&`$select=id,appId,displayName,requiredResourceAccess,keyCredentials")
    if ($apps.Count -eq 0) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Dedicated cloud application" -Status "Fail" -Details "No application with the AuthServer client ID was found in the selected tenant."
        return
    }
    $application = $apps[0]
    $applicationObjectId = [guid]::Empty
    if ($apps.Count -ne 1 -or -not [guid]::TryParse([string]$application.Id, [ref]$applicationObjectId) -or
        $applicationObjectId -eq [guid]::Empty -or [string]$application.AppId -ne [string]$authServer.ApplicationIdentifier) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Dedicated cloud application" -Status "Not verified" -Details "The application query did not return one matching application. No permission or credential result is trusted."
        return
    }
    Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Dedicated cloud application" -Status "Pass" -Details "Found '$($application.DisplayName)' with client ID $($application.AppId) in tenant $($authServer.Realm)."
    Write-Host -Object "  Reading the dedicated service principal from Microsoft Graph..."
    $principals = @(Invoke-FreeBusyDirectoryGraphQuery @directoryParams -Query "servicePrincipals?`$filter=appId eq '$($authServer.ApplicationIdentifier)'&`$select=id,appId,accountEnabled")
    if ($principals.Count -ne 1 -or [string]$principals[0].appId -ne [string]$authServer.ApplicationIdentifier) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Dedicated service principal" -Status "Fail" -Details "One matching service principal was not found. Permission and admin-consent validation cannot continue."
        return
    }
    $principal = $principals[0]
    $principalStatus = if ($principal.accountEnabled -eq $true) { "Pass" } else { "Fail" }
    Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Dedicated service principal" -Status $principalStatus -Details "Service principal $($principal.id); accountEnabled: $($principal.accountEnabled)."
    Write-Host -Object "  Reading the dedicated service principal's app role assignments..."
    $grants = @(Invoke-FreeBusyDirectoryGraphQuery @directoryParams -Query "servicePrincipals/$($principal.id)/appRoleAssignments")

    $permissionSets = @(
        @{ Name = "Free/Busy Graph permissions and consent"; ApiType = "Graph"; Permissions = @("Calendars.Read"); Required = $Assessment.GraphRouting.State -eq "Enabled" }
        @{ Name = "Other hybrid Graph permissions and consent"; ApiType = "Graph"; Permissions = @("MailboxSettings.Read", "MailTips.ReadBasic.All", "ProfilePhoto.Read.All"); Required = $false }
    )
    if ($Assessment.GraphRouting.State -in @("Disabled", "Not configured") -and $Assessment.DedicatedApplication.State -eq "Enabled") {
        $permissionSets += @{ Name = "Dedicated-app EWS permissions and consent"; ApiType = "EWS"; Permissions = @("full_access_as_app"); Required = $true }
    }
    $resourcesByAppId = @{}
    foreach ($permissionSet in $permissionSets) {
        $expected = New-ApiPermissionObject -ApiType $permissionSet.ApiType -Permissions $permissionSet.Permissions -PermissionType "Application"
        $resourceAppId = $expected.FirstPartyAppId
        if (-not $resourcesByAppId.ContainsKey($resourceAppId)) {
            Write-Host -Object "  Reading $($permissionSet.ApiType) application role definitions..."
            $resourcesByAppId[$resourceAppId] = @(Invoke-FreeBusyDirectoryGraphQuery @directoryParams -Query "servicePrincipals?`$filter=appId eq '$resourceAppId'&`$select=id,appId,appRoles")
        }
        $resources = $resourcesByAppId[$resourceAppId]
        if ($resources.Count -ne 1 -or [string]$resources[0].appId -ne $expected.FirstPartyAppId) {
            Add-FreeBusyHybridFinding -Assessment $Assessment -Name $permissionSet.Name -Status "Not verified" -Details "The API resource service principal could not be uniquely resolved. No permission or consent success is assumed."
            continue
        }
        $resource = $resources[0]
        $missingPermissions = New-Object 'System.Collections.Generic.List[string]'
        $missingConsent = New-Object 'System.Collections.Generic.List[string]'
        $unresolved = New-Object 'System.Collections.Generic.List[string]'
        foreach ($permission in $permissionSet.Permissions) {
            $roles = @($resource.appRoles | Where-Object { $_.value -eq $permission -and $_.isEnabled -eq $true -and $_.allowedMemberTypes -contains "Application" })
            if ($roles.Count -ne 1) {
                $unresolved.Add($permission)
                continue
            }
            $role = $roles[0]
            $configured = @($application.requiredResourceAccess | Where-Object { $_.resourceAppId -eq $expected.FirstPartyAppId } |
                    ForEach-Object { $_.resourceAccess } | Where-Object { $_.id -eq $role.id -and $_.type -eq "Role" })
            if ($configured.Count -eq 0) { $missingPermissions.Add($permission) }
            $consented = @($grants | Where-Object { $_.principalId -eq $principal.id -and $_.resourceId -eq $resource.id -and $_.appRoleId -eq $role.id })
            if ($consented.Count -eq 0) { $missingConsent.Add($permission) }
        }
        if ($unresolved.Count) {
            Add-FreeBusyHybridFinding -Assessment $Assessment -Name $permissionSet.Name -Status "Not verified" -Details "Graph did not expose one enabled application role for: $($unresolved -join ', ')."
            continue
        }
        $valid = $missingPermissions.Count -eq 0 -and $missingConsent.Count -eq 0
        $status = if ($valid) { "Pass" } elseif ($permissionSet.Required) { "Fail" } else { "Warning" }
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name $permissionSet.Name -Status $status -Details "Expected application permissions: $($permissionSet.Permissions -join ', '). Missing configuration: $($missingPermissions -join ', '). Missing admin consent: $($missingConsent -join ', ')."
    }
    if ($null -eq $AuthConfiguration) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Cloud certificate registration" -Status "Not verified" -Details "AuthConfig could not be collected; uploaded credentials cannot be correlated with the active Exchange certificate."
    } else {
        Test-FreeBusyCloudCertificate -Assessment $Assessment -Application $application -Thumbprint $AuthConfiguration.CurrentCertificateThumbprint -Name "Current Auth certificate registration"
        Test-FreeBusyCloudCertificate -Assessment $Assessment -Application $application -Thumbprint $AuthConfiguration.NextCertificateThumbprint -Name "Next Auth certificate registration" -NextCertificate
    }
}

function Invoke-FreeBusyGraphAvailability {
    [CmdletBinding()]
    param(
        [object]$Assessment,
        [object]$AuthConfiguration,
        [string]$GraphMailbox
    )

    $authServer = $Assessment.AuthServer
    $invalidIdentity = @($Assessment.Findings | Where-Object {
            $_.Name -in @("AuthServer tenant", "Dedicated application identifier", "AuthServer enabled") -and $_.Status -ne "Pass"
        }).Count -gt 0
    if ($null -eq $authServer -or $invalidIdentity -or [string]::IsNullOrWhiteSpace($GraphMailbox) -or
        $Assessment.Cloud.EnvironmentName -ne "AzureCloud") {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Not verified" -Details "The probe requires a valid enabled AuthServer, dedicated application ID, Global cloud, and -GraphMailbox with a cloud mailbox UPN."
        return
    }
    if ($null -eq $AuthConfiguration -or [string]::IsNullOrWhiteSpace($AuthConfiguration.CurrentCertificateThumbprint)) {
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Not verified" -Details "The current Auth certificate could not be identified. No token request was made."
        return
    }
    try {
        $certificate = Get-ExchangeCertificate -Server $Assessment.Server -Thumbprint $AuthConfiguration.CurrentCertificateThumbprint -ErrorAction Stop
        if ($null -eq $certificate -or -not $certificate.HasPrivateKey -or
            $certificate.NotAfter -le (Get-Date) -or $certificate.NotBefore -gt (Get-Date)) {
            Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Fail" -Details "The current local Auth certificate must be within its validity period and have an accessible private key. No token request was made."
            return
        }
        $tokenEndpoint = "$($Assessment.Cloud.AzureADEndpoint)/$($authServer.Realm)/oauth2/v2.0/token"
        $assertionParams = @{
            CertificateThumbprint = $AuthConfiguration.CurrentCertificateThumbprint
            CertificateStore      = "LocalMachine"
            Issuer                = $authServer.ApplicationIdentifier
            Subject               = $authServer.ApplicationIdentifier
            Audience              = $tokenEndpoint
        }
        $signingErrors = New-Object 'System.Collections.Generic.List[string]'
        $assertionParams.CatchActionFunction = {
            if ($Error.Count -gt 0) { $signingErrors.Add($Error[0].Exception.Message) }
        }
        $assertion = Get-NewJsonWebToken @assertionParams
        if ([string]::IsNullOrWhiteSpace($assertion)) {
            $reason = if ($signingErrors.Count) { ($signingErrors | Select-Object -Unique) -join " " } else { "The signer returned no assertion; rerun with -Verbose and review the signing warning." }
            Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Not verified" -Details "The client assertion could not be signed with certificate $($AuthConfiguration.CurrentCertificateThumbprint) in Cert:\LocalMachine\My on $($Assessment.Server). Reason: $reason. HasPrivateKey from Exchange does not prove that the current shell account can open the key. Run elevated and verify private-key access without exporting or replacing the key. No Graph access token was acquired."
            return
        }
        $tokenParams = @{
            TenantID                       = $authServer.Realm
            ClientID                       = $authServer.ApplicationIdentifier
            Secret                         = $assertion
            Endpoint                       = $Assessment.Cloud.AzureADEndpoint
            Scope                          = "$($Assessment.Cloud.GraphApiEndpoint)/.default"
            CertificateBasedAuthentication = $true
        }
        $tokenResult = Get-NewOAuthToken @tokenParams
        if (-not $tokenResult.Successful -or [string]::IsNullOrWhiteSpace($tokenResult.OAuthToken.access_token)) {
            Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Fail" -Details "The dedicated application could not acquire a Graph token using the active Auth certificate. Check app ID, tenant, uploaded certificate, and access policies."
            return
        }
        $start = [DateTime]::UtcNow
        $requestBody = @{
            schedules                = @($GraphMailbox)
            startTime                = @{ dateTime = $start.ToString("yyyy-MM-ddTHH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture); timeZone = "UTC" }
            endTime                  = @{ dateTime = $start.AddHours(1).ToString("yyyy-MM-ddTHH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture); timeZone = "UTC" }
            availabilityViewInterval = 30
        } | ConvertTo-Json -Depth 4
        $requestParams = @{
            GraphApiUrl = $Assessment.Cloud.GraphApiEndpoint
            Query       = "users/$([uri]::EscapeDataString($GraphMailbox))/calendar/getSchedule"
            Method      = "POST"
            AccessToken = $tokenResult.OAuthToken.access_token
            Body        = $requestBody
        }
        $response = Invoke-GraphApiRequest @requestParams
        $schedule = @($response.Content.value | Where-Object { $_.scheduleId -eq $GraphMailbox })
        if (-not $response.Successful -or $schedule.Count -ne 1 -or
            $null -ne $schedule[0].error -or [string]$schedule[0].availabilityView -notmatch "^[0-4]+$") {
            Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Fail" -Details "Graph did not return one successful availability result for $GraphMailbox (HTTP $($response.StatusCode)). Check application permissions, mailbox access restrictions, and mailbox-level errors."
            return
        }
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Pass" -Details "The dedicated app and active Auth certificate returned availability for $GraphMailbox. Calendar contents and tokens are not included in this report. This validates app access, not an end-to-end Exchange-routed Free/Busy lookup."
    } catch {
        Write-Warning "The read-only Graph availability probe failed: $($_.Exception.Message)"
        Add-FreeBusyHybridFinding -Assessment $Assessment -Name "Graph availability probe" -Status "Not verified" -Details "A certificate, authentication, or Graph request failed. Review the warning; no configuration changes were made."
    }
}

function Invoke-FreeBusyHybridCheck {
    [CmdletBinding()]
    param(
        [string]$Server,
        [string]$TenantId,
        [string[]]$TargetDomains,
        [string]$AzureEnvironment = "Global",
        [switch]$CheckCloudApplication,
        [switch]$TestGraphAvailability,
        [string]$GraphMailbox
    )

    $authServers = $null
    $overrides = $null
    $servers = $null
    $authConfiguration = $null
    Write-Host -Object "  Collecting on-premises AuthServer settings..."
    try {
        $authServers = @(Get-AuthServer -ErrorAction Stop)
    } catch {
        Write-Warning "Unable to collect AuthServer settings: $($_.Exception.Message)"
    }
    Write-Host -Object "  Reading effective setting overrides on $Server..."
    try {
        $overrides = Get-ExchangeSettingOverride -Server $Server -CatchActionFunction { Write-Warning "Unable to collect effective setting overrides." }
    } catch {
        Write-Warning "Unable to read effective setting overrides: $($_.Exception.Message)"
    }
    Write-Host -Object "  Checking installed Exchange builds..."
    try {
        $servers = Get-FreeBusyExchangeVersionInformation -Server $Server
    } catch {
        Write-Warning "Unable to verify installed Exchange builds: $($_.Exception.Message)"
    }
    $assessmentParams = @{
        Server              = $Server
        TenantId            = $TenantId
        TargetDomains       = $TargetDomains
        AzureEnvironment    = $AzureEnvironment
        AuthServers         = $authServers
        OverrideInformation = $overrides
        ServerInformation   = $servers
    }
    $assessment = Get-FreeBusyHybridAssessment @assessmentParams
    if ($CheckCloudApplication -or $TestGraphAvailability) {
        Write-Host -Object "  Reading Exchange AuthConfig for optional Graph checks..."
        try {
            $authConfiguration = Get-AuthConfig -ErrorAction Stop
        } catch {
            Write-Warning "Unable to collect AuthConfig for optional Graph checks: $($_.Exception.Message)"
        }
    }
    if ($assessment.GraphRouting.State -eq "Enabled" -or $CheckCloudApplication -or $TestGraphAvailability) {
        Write-Host -Object "  Testing reachability of $($assessment.Cloud.GraphApiEndpoint)..."
        $reachable = Test-GraphApiEndpoint -GraphApiUrl $assessment.Cloud.GraphApiEndpoint
        $networkStatus = if ($reachable) { "Pass" } else { "Fail" }
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Graph endpoint reachability" -Status $networkStatus -Details "$($assessment.Cloud.GraphApiEndpoint). This is a network check only; it does not verify tokens, permissions, or Free/Busy."
    } else {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Graph endpoint reachability" -Status "Not checked" -Details "Graph routing is not confirmed enabled and no optional cloud probe was requested."
    }
    $exampleCommand = ".\FreeBusyChecker.ps1 -Org ExchangeOnPremise -Auth OAuth -SkipVersionCheck"
    if (-not [string]::IsNullOrWhiteSpace($TenantId)) {
        $exampleCommand += " -TenantId `"$TenantId`""
    }
    if ($AzureEnvironment -ne "Global") {
        $exampleCommand += " -AzureEnvironment $AzureEnvironment"
    }
    if ($CheckCloudApplication) {
        try {
            Invoke-FreeBusyCloudApplicationCheck -Assessment $assessment -AuthConfiguration $authConfiguration
        } catch {
            $exception = $_.Exception
            $listenerError = $exception
            while ($null -ne $listenerError -and
                $listenerError -isnot [System.Diagnostics.Tracing.EventSourceException] -and
                $listenerError.Message -notmatch "An error occurred when writing to a listener\b") {
                $listenerError = $listenerError.InnerException
            }
            if ($null -ne $listenerError) {
                $graphVersion = (Get-Module -Name Microsoft.Graph.Authentication).Version -join ", "
                $exoVersion = (Get-Module -Name ExchangeOnlineManagement).Version -join ", "
                if (-not $graphVersion) { $graphVersion = "not loaded" }
                if (-not $exoVersion) { $exoVersion = "not loaded" }
                $details = "Microsoft Graph PowerShell reported a client-side listener error ($($listenerError.GetBaseException().GetType().FullName)). PowerShell: $($PSVersionTable.PSVersion); Microsoft.Graph.Authentication: $graphVersion; ExchangeOnlineManagement: $exoVersion. This error does not establish a permissions problem.`nOpen a fresh Exchange Management Shell without importing or connecting to Exchange Online. Sign in with Connect-MgGraph, then rerun:`n$exampleCommand -CheckCloudApplication`nKeep your existing -OnPremisesUser and -OnlineUser options."
            } else {
                $details = "Cloud inspection failed: $($exception.Message)`nLocal findings remain available. If Graph denied the request, check that the inspection session has Application.Read.All."
            }
            Write-Warning -Message "Read-only cloud application inspection could not be completed. $details"
            Add-FreeBusyHybridFinding -Assessment $assessment -Name "Cloud application inspection" -Status "Not verified" -Details $details
        }
    } else {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Cloud application inspection" -Status "Not checked" -Details "Sign in to Microsoft Graph PowerShell in this Exchange Management Shell before rerunning FreeBusyChecker with -CheckCloudApplication.`nExample (run from the folder containing the script after sign-in):`n$exampleCommand -CheckCloudApplication`nKeep your existing -OnPremisesUser and -OnlineUser options when rerunning."
    }
    if ($TestGraphAvailability) {
        Write-Host -Object "  Testing Graph availability using the dedicated application..."
        Invoke-FreeBusyGraphAvailability -Assessment $assessment -AuthConfiguration $authConfiguration -GraphMailbox $GraphMailbox
    } else {
        Add-FreeBusyHybridFinding -Assessment $assessment -Name "Graph availability probe" -Status "Not checked" -Details "Rerun FreeBusyChecker to probe Graph using the dedicated app and active Auth certificate.`nExample (run from the folder containing the script):`n$exampleCommand -TestGraphAvailability -GraphMailbox `"user@contoso.com`"`nReplace user@contoso.com with the actual Exchange Online mailbox UPN, and keep your existing -OnPremisesUser and -OnlineUser options. Configuration readiness alone is not an end-to-end availability test."
    }
    return $assessment
}
