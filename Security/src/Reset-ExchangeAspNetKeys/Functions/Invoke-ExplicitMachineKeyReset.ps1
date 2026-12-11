# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.DESCRIPTION
    Sets explicit validationKey/decryptionKey values of Exchange applications back to AutoGenerate,IsolateApps,
    so that they use the machine-wide key again. Several applications can share one web.config (for example
    /owa, /owa/Integrated and /owa/oma); each file is changed once, at the application with the shortest path.
    With -BackupDirectory, each changed web.config is copied there first.
#>
function Invoke-ExplicitMachineKeyReset {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Application,

        [string]$BackupDirectory
    )

    $byFile = @{}
    foreach ($item in $Application) {
        $webConfig = (Join-Path $item.PhysicalPath "web.config").ToLowerInvariant()
        if (-not $byFile.ContainsKey($webConfig) -or
            $item.Application.Length -lt $byFile[$webConfig].Application.Length) {
            $byFile[$webConfig] = $item
        }
    }

    $copies = New-Object System.Collections.Generic.List[object]
    Add-Type -Path (Join-Path $env:windir "System32\inetsrv\Microsoft.Web.Administration.dll")
    $serverManager = New-Object Microsoft.Web.Administration.ServerManager
    try {
        $number = 0
        foreach ($entry in $byFile.GetEnumerator()) {
            $number++
            $item = $entry.Value
            if (-not [string]::IsNullOrEmpty($BackupDirectory) -and
                (Test-Path -LiteralPath $entry.Key)) {
                $copyName = "{0:D2}-web.config" -f $number
                Copy-Item -LiteralPath $entry.Key -Destination (Join-Path $BackupDirectory $copyName) -WhatIf:$false
                $copies.Add([PSCustomObject]@{
                        Name        = $copyName
                        Application = "$($item.Site)$($item.Application)"
                        Path        = $entry.Key
                        Sha256      = (Get-FileHash -LiteralPath $entry.Key -Algorithm SHA256).Hash
                    })
            }

            $section = $serverManager.GetWebConfiguration($item.Site, $item.Application).GetSection("system.web/machineKey")
            $section["validationKey"] = "AutoGenerate,IsolateApps"
            $section["decryptionKey"] = "AutoGenerate,IsolateApps"
            Write-Verbose "Explicit keys in '$($entry.Key)' ($($item.Site)$($item.Application)) set to AutoGenerate,IsolateApps."
        }

        $serverManager.CommitChanges()
    } finally {
        $serverManager.Dispose()
    }

    return $copies
}
