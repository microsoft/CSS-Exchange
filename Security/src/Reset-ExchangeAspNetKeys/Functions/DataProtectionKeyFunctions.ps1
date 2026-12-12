# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\Get-SafeErrorText.ps1

$Script:DataProtectionKeyFolder = Join-Path $env:windir "System32\config\systemprofile\AppData\Local\ASP.NET\DataProtection-Keys"
$Script:DataProtectionRegistryKeyStore = "HKLM:\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys\S-1-5-18\DataProtection"

<#
.DESCRIPTION
    Returns $true for the file names that ASP.NET Data Protection uses in its key folder (key-<guid>.xml and
    revocation-<date>.xml). Used to ignore other files and to reject unexpected names in a backup manifest.
#>
function Test-DataProtectionKeyFileName {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Name
    )

    return ($Name -match '^(key|revocation)-[0-9A-Za-z-]+\.xml$') -and
    ([System.IO.Path]::GetFileName($Name) -eq $Name)
}

function Get-DataProtectionKeyFile {
    [CmdletBinding()]
    param()

    if (-not (Test-Path -LiteralPath $Script:DataProtectionKeyFolder)) {
        return
    }

    Get-ChildItem -LiteralPath $Script:DataProtectionKeyFolder -File -Force -ErrorAction Stop |
        Where-Object { Test-DataProtectionKeyFileName -Name $_.Name }
}

<#
.DESCRIPTION
    Returns XML files in the key folder that do not have a Data Protection file name. ASP.NET Data Protection reads
    every *.xml file in the folder, so such a file can still hold a key. They are not deleted automatically.
#>
function Get-DataProtectionUnexpectedFile {
    [CmdletBinding()]
    param()

    if (-not (Test-Path -LiteralPath $Script:DataProtectionKeyFolder)) {
        return
    }

    # The same file name pattern that the Data Protection file system repository uses.
    Get-ChildItem -LiteralPath $Script:DataProtectionKeyFolder -Filter "*.xml" -File -Force -ErrorAction Stop |
        Where-Object { -not (Test-DataProtectionKeyFileName -Name $_.Name) }
}

# Authenticated encryptor descriptor types and XML decryptor types of ASP.NET Core Data Protection.
$Script:DataProtectionDeserializerType = @(
    "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer",
    "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.CngCbcAuthenticatedEncryptorDescriptorDeserializer",
    "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.CngGcmAuthenticatedEncryptorDescriptorDeserializer",
    "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.ManagedAuthenticatedEncryptorDescriptorDeserializer"
)
$Script:DataProtectionDecryptorType = @(
    "Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor",
    "Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiNGXmlDecryptor",
    "Microsoft.AspNetCore.DataProtection.XmlEncryption.EncryptedXmlDecryptor"
)

<#
.DESCRIPTION
    Returns $true if the key descriptor contains a secret that Data Protection can use: an encryptedSecret with a known
    decryptor type, or a masterKey, with a non-empty Base64 value.
#>
function Test-DataProtectionKeySecret {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [System.Xml.XmlNode]$Descriptor
    )

    if ($null -eq $Descriptor) {
        return $false
    }

    $secret = $Descriptor.SelectSingleNode("descriptor/*[local-name()='encryptedSecret' or local-name()='masterKey']")
    if ($null -eq $secret) {
        return $false
    }

    if ($secret.LocalName -eq "encryptedSecret" -and
        $Script:DataProtectionDecryptorType -notcontains $secret.GetAttribute("decryptorType").Split(",")[0].Trim()) {
        return $false
    }

    foreach ($value in @($secret.SelectNodes(".//*[local-name()='value']"))) {
        $text = $value.InnerText.Trim()
        if ($text.Length -gt 0) {
            try {
                if ([Convert]::FromBase64String($text).Length -gt 0) {
                    return $true
                }
            } catch {
                Write-Verbose "A Data Protection key secret is not valid Base64."
            }
        }
    }

    return $false
}
<#
.DESCRIPTION
    Reads a Data Protection XML file. Type is key, revocation, unreadable or other. For a key, Usable is $true only for
    a complete, unexpired record of the ASP.NET Data Protection authenticated encryptor with a protected secret. For a
    revocation, RevokedId is a key id or "*" (all keys created up to RevocationDate). Values from the file are returned
    only after they were parsed as a GUID or a date.
#>
function Get-DataProtectionKeyRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.IO.FileInfo]$File
    )

    $record = [PSCustomObject]@{
        Name           = $File.Name
        Type           = "other"
        Id             = $null
        Created        = $null
        Expiration     = $null
        RevocationDate = $null
        RevokedId      = $null
        Usable         = $false
        Reason         = $null
    }

    try {
        $xml = New-Object System.Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.Load($File.FullName)
    } catch {
        $record.Type = "unreadable"
        $record.Reason = "could not be read ($(Get-SafeErrorText $_))"
        return $record
    }

    $root = $xml.DocumentElement
    $culture = [System.Globalization.CultureInfo]::InvariantCulture
    if ($root.LocalName -eq "revocation") {
        $record.Type = "revocation"
        $date = [DateTimeOffset]::MinValue
        $node = $root.SelectSingleNode("revocationDate")
        $keyNode = $root.SelectSingleNode("key")
        $idText = if ($null -ne $keyNode) { $keyNode.GetAttribute("id") } else { "" }
        $id = [guid]::Empty
        if ($null -eq $node -or -not [DateTimeOffset]::TryParse($node.InnerText, $culture, [System.Globalization.DateTimeStyles]::None, [ref]$date)) {
            $record.Reason = "revocation without a valid date"
        } elseif ($idText -eq "*") {
            $record.RevocationDate = $date
            $record.RevokedId = "*"
        } elseif ([guid]::TryParse($idText, [ref]$id)) {
            $record.RevocationDate = $date
            $record.RevokedId = $id.ToString()
        } else {
            $record.Reason = "revocation without a valid key id"
        }

        return $record
    }

    if ($root.LocalName -ne "key") {
        $record.Reason = "not a key record"
        return $record
    }

    $record.Type = "key"
    $id = [guid]::Empty
    if (-not [guid]::TryParse($root.GetAttribute("id"), [ref]$id)) {
        $record.Reason = "no valid key id"
        return $record
    }

    $record.Id = $id.ToString()
    $dates = @{}
    foreach ($name in "creationDate", "activationDate", "expirationDate") {
        $value = [DateTimeOffset]::MinValue
        $node = $root.SelectSingleNode($name)
        if ($null -eq $node -or
            -not [DateTimeOffset]::TryParse($node.InnerText, $culture, [System.Globalization.DateTimeStyles]::None, [ref]$value)) {
            $record.Reason = "no valid $name"
            return $record
        }

        $dates[$name] = $value
    }

    $record.Created = $dates["creationDate"]
    $record.Expiration = $dates["expirationDate"].UtcDateTime
    $descriptor = $root.SelectSingleNode("descriptor")
    $deserializer = if ($null -ne $descriptor) { $descriptor.GetAttribute("deserializerType").Split(",")[0].Trim() } else { "" }
    if ($root.GetAttribute("version") -ne "1" -or $Script:DataProtectionDeserializerType -notcontains $deserializer -or
        -not (Test-DataProtectionKeySecret -Descriptor $descriptor)) {
        $record.Reason = "incomplete key record"
    } elseif ($dates["expirationDate"] -le [DateTimeOffset]::UtcNow -or $dates["activationDate"] -gt $dates["expirationDate"]) {
        $record.Reason = "expired"
    } else {
        $record.Usable = $true
    }

    return $record
}

<#
.DESCRIPTION
    Reads every XML file in the key folder, as ASP.NET Data Protection does, whatever its name.
#>
function Get-DataProtectionRing {
    [CmdletBinding()]
    param()

    if (-not (Test-Path -LiteralPath $Script:DataProtectionKeyFolder)) {
        return
    }

    Get-ChildItem -LiteralPath $Script:DataProtectionKeyFolder -Filter "*.xml" -File -Force -ErrorAction Stop |
        ForEach-Object { Get-DataProtectionKeyRecord -File $_ }
}
function Write-DataProtectionKeyFileInformation {
    [CmdletBinding()]
    param()

    if (-not (Test-Path -LiteralPath $Script:DataProtectionKeyFolder)) {
        Write-Host "Data Protection key folder does not exist yet: '$Script:DataProtectionKeyFolder'."
        return
    }

    $files = @(Get-DataProtectionKeyFile)
    Write-Host "Data Protection key folder: '$Script:DataProtectionKeyFolder' ($($files.Count) key file(s))."
    foreach ($file in $files) {
        $record = Get-DataProtectionKeyRecord -File $file
        if ($record.Usable) {
            $details = "key id={0}; expires {1:o}" -f $record.Id, $record.Expiration
        } elseif ($null -ne $record.Id) {
            $details = "key id={0}; {1}" -f $record.Id, $record.Reason
        } else {
            $details = $record.Reason
        }

        Write-Host ("  {0} | {1} bytes | {2}" -f $file.Name, $file.Length, $details)
    }

    foreach ($file in @(Get-DataProtectionUnexpectedFile)) {
        Write-Warning "'$($file.Name)' in the Data Protection key folder is not named like a key file, but ASP.NET Data Protection reads it. Move it out of the folder after checking what it is."
    }
}
function Test-DataProtectionRegistryKeyStore {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if (Test-Path -Path $Script:DataProtectionRegistryKeyStore) {
        Write-Host "A Data Protection key store exists in the registry ('$Script:DataProtectionRegistryKeyStore'). This script only manages the key folder." -ForegroundColor Red
        return $true
    }

    return $false
}

<#
.DESCRIPTION
    Compares the key ring with the key ids that existed before a reset, as ASP.NET Data Protection reads it (every XML
    file, revocations applied). Unreadable lists files that make the whole ring unreadable for Data Protection.
    Old lists records with an old key id. New lists usable, unrevoked keys created since then.
#>
function Get-DataProtectionKeyResetState {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [string[]]$OldId = @()
    )

    $records = @(Get-DataProtectionRing)
    $revocations = @($records | Where-Object { $_.Type -eq "revocation" -and $null -ne $_.RevokedId })
    foreach ($record in $records | Where-Object { $_.Type -eq "key" -and $_.Usable }) {
        foreach ($revocation in $revocations) {
            if ($revocation.RevokedId -eq $record.Id -or
                ($revocation.RevokedId -eq "*" -and $record.Created -le $revocation.RevocationDate)) {
                $record.Usable = $false
                $record.Reason = "revoked"
            }
        }
    }

    foreach ($record in $records | Where-Object { $_.Type -eq "key" -and -not $_.Usable }) {
        Write-Warning "'$($record.Name)' is not a usable Data Protection key ($($record.Reason))."
    }

    return [PSCustomObject]@{
        Unreadable = @($records | Where-Object { $_.Type -eq "unreadable" })
        Old        = @($records | Where-Object { $null -ne $_.Id -and $OldId -contains $_.Id })
        New        = @($records | Where-Object { $_.Usable -and $OldId -notcontains $_.Id })
    }
}
