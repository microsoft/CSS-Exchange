# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\ErrorTextFunctions.ps1

$Script:DataProtectionKeyFolder = Join-Path $env:windir "System32\config\SystemProfile\AppData\Local\ASP.NET\DataProtection-Keys"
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
    Returns $true if a deserializerType or decryptorType value names one of the given types as ASP.NET resolves it:
    the type name is case-sensitive, and the assembly, if given, must be a valid assembly identity of
    Microsoft.AspNetCore.DataProtection (any version).
#>
function Test-DataProtectionTypeName {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowEmptyString()]
        [string]$Value,

        [string[]]$Allowed
    )

    $parts = $Value.Split(",", 2)
    if ($Allowed -cnotcontains $parts[0].Trim()) {
        return $false
    }

    if ($parts.Count -eq 1) {
        return $true
    }

    # Data Protection cannot resolve a malformed identity, for example "Version=not-a-version".
    try {
        return ((New-Object System.Reflection.AssemblyName($parts[1].Trim())).Name -eq "Microsoft.AspNetCore.DataProtection")
    } catch {
        return $false
    }
}

<#
.DESCRIPTION
    Returns the first child element with the given local name and namespace (both case-sensitive), or $null.
#>
function Get-DataProtectionChildElement {
    [CmdletBinding()]
    [OutputType([System.Xml.XmlElement])]
    param(
        [System.Xml.XmlNode]$Node,

        [string]$Name,

        [string]$Namespace = ""
    )

    if ($null -eq $Node) {
        return $null
    }

    @($Node.ChildNodes | Where-Object { $_.NodeType -eq "Element" -and $_.LocalName -ceq $Name -and $_.NamespaceURI -ceq $Namespace }) |
        Select-Object -First 1
}

<#
.DESCRIPTION
    Returns $true if the key descriptor contains a secret that Data Protection can use, in the structure that ASP.NET
    reads: a masterKey with a value child, or an encryptedSecret with a known decryptor type and its encrypted
    value (encryptedKey/value for DPAPI and DPAPI-NG, EncryptedData/CipherData/CipherValue for EncryptedXml), with a
    non-empty Base64 value.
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

    $inner = Get-DataProtectionChildElement -Node $Descriptor -Name "descriptor"
    $value = $null
    $masterKey = Get-DataProtectionChildElement -Node $inner -Name "masterKey"
    $encrypted = Get-DataProtectionChildElement -Node $inner -Name "encryptedSecret" -Namespace "http://schemas.asp.net/2015/03/dataProtection"
    if ($null -ne $masterKey) {
        $value = Get-DataProtectionChildElement -Node $masterKey -Name "value"
    } elseif ($null -ne $encrypted) {
        $decryptor = $encrypted.GetAttribute("decryptorType")
        if (-not (Test-DataProtectionTypeName -Value $decryptor -Allowed $Script:DataProtectionDecryptorType)) {
            return $false
        }

        if ($decryptor.Split(",")[0].Trim() -ceq "Microsoft.AspNetCore.DataProtection.XmlEncryption.EncryptedXmlDecryptor") {
            $xmlEnc = "http://www.w3.org/2001/04/xmlenc#"
            $cipherData = Get-DataProtectionChildElement -Node (Get-DataProtectionChildElement -Node $encrypted -Name "EncryptedData" -Namespace $xmlEnc) -Name "CipherData" -Namespace $xmlEnc
            $value = Get-DataProtectionChildElement -Node $cipherData -Name "CipherValue" -Namespace $xmlEnc
        } else {
            $value = Get-DataProtectionChildElement -Node (Get-DataProtectionChildElement -Node $encrypted -Name "encryptedKey") -Name "value"
        }
    }

    if ($null -eq $value) {
        return $false
    }

    $text = $value.InnerText.Trim()
    if ($text.Length -gt 0) {
        try {
            return ([Convert]::FromBase64String($text).Length -gt 0)
        } catch {
            Write-Verbose "A Data Protection key secret is not valid Base64."
        }
    }

    return $false
}

<#
.DESCRIPTION
    Converts a date as ASP.NET Data Protection reads it from its XML files (XML Schema format). Returns $null otherwise.
#>
function ConvertFrom-DataProtectionDate {
    [CmdletBinding()]
    [OutputType([System.DateTimeOffset])]
    param(
        [System.Xml.XmlNode]$Node
    )

    if ($null -eq $Node) {
        return $null
    }

    try {
        return [System.Xml.XmlConvert]::ToDateTimeOffset($Node.InnerText)
    } catch {
        return $null
    }
}

<#
.DESCRIPTION
    Returns $true if the key descriptor names the algorithms that its deserializer type needs. The names of the
    AuthenticatedEncryptor algorithms are enum names, which ASP.NET Data Protection parses case-sensitively.
#>
function Test-DataProtectionDescriptorAlgorithm {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [System.Xml.XmlNode]$Descriptor,

        [string]$DeserializerType
    )

    $inner = if ($null -ne $Descriptor) { $Descriptor.SelectSingleNode("descriptor") } else { $null }
    if ($null -eq $inner) {
        return $false
    }

    $value = {
        param($Element, $Attribute)
        $node = $inner.SelectSingleNode($Element)
        if ($null -eq $node) { "" } else { $node.GetAttribute($Attribute).Trim() }
    }
    $keyLength = 0
    $hasKeyLength = [int]::TryParse((& $value "encryption" "keyLength"), [ref]$keyLength) -and $keyLength -gt 0
    # AES supports only 128-, 192- and 256-bit keys (CNG algorithm "AES", or a managed Aes type).
    $encryptionName = (& $value "encryption" "algorithm").Split(",")[0].Trim()
    if ($hasKeyLength -and $encryptionName -match '^(AES|(.*\.)?Aes(CryptoServiceProvider|Managed|Cng)?)$' -and $keyLength -notin 128, 192, 256) {
        return $false
    }

    switch ($DeserializerType.Split(".")[-1]) {
        "AuthenticatedEncryptorDescriptorDeserializer" {
            $encryption = & $value "encryption" "algorithm"
            if (-not ($encryption -cin "AES_128_CBC", "AES_192_CBC", "AES_256_CBC", "AES_128_GCM", "AES_192_GCM", "AES_256_GCM")) {
                return $false
            }

            # GCM needs no separate validation algorithm.
            return ($encryption -clike "*_GCM") -or ((& $value "validation" "algorithm") -cin "HMACSHA256", "HMACSHA512")
        }
        "CngCbcAuthenticatedEncryptorDescriptorDeserializer" {
            return $hasKeyLength -and (& $value "encryption" "algorithm") -ne "" -and (& $value "hash" "algorithm") -ne ""
        }
        "CngGcmAuthenticatedEncryptorDescriptorDeserializer" {
            return $hasKeyLength -and (& $value "encryption" "algorithm") -ne ""
        }
        "ManagedAuthenticatedEncryptorDescriptorDeserializer" {
            return $hasKeyLength -and (& $value "encryption" "algorithm") -ne "" -and (& $value "validation" "algorithm") -ne ""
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
        $record.Reason = "could not be read ($(Get-SafeErrorText -ErrorRecord $_))"
        return $record
    }

    # Data Protection only reads elements named exactly "key" or "revocation", without a namespace.
    $root = $xml.DocumentElement
    $plainName = if ([string]::IsNullOrEmpty($root.NamespaceURI)) { $root.Name } else { "" }
    if ($plainName -ceq "revocation") {
        # As in ASP.NET Data Protection, a revocation that cannot be processed stops the whole key ring from loading.
        # The date is read only for a revocation of all keys.
        $record.Type = "revocation"
        $date = ConvertFrom-DataProtectionDate -Node $root.SelectSingleNode("revocationDate")
        $hasDate = $null -ne $date
        $keyNode = $root.SelectSingleNode("key")
        $idText = if ($null -ne $keyNode) { $keyNode.GetAttribute("id") } else { "" }
        $id = [guid]::Empty
        if ($idText -eq "*") {
            if ($hasDate) {
                $record.RevocationDate = $date
                $record.RevokedId = "*"
            } else {
                $record.Type = "unreadable"
                $record.Reason = "revocation of all keys without a valid date"
            }
        } elseif ([guid]::TryParse($idText, [ref]$id)) {
            $record.RevokedId = $id.ToString()
            if ($hasDate) {
                $record.RevocationDate = $date
            }
        } else {
            $record.Type = "unreadable"
            $record.Reason = "revocation without a valid key id"
        }

        return $record
    }

    if ($plainName -cne "key") {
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
        $value = ConvertFrom-DataProtectionDate -Node $root.SelectSingleNode($name)
        if ($null -eq $value) {
            $record.Reason = "no valid $name"
            return $record
        }

        $dates[$name] = $value
    }

    $record.Created = $dates["creationDate"]
    $record.Expiration = $dates["expirationDate"].UtcDateTime
    $descriptor = $root.SelectSingleNode("descriptor")
    $deserializerValue = if ($null -ne $descriptor) { $descriptor.GetAttribute("deserializerType") } else { "" }
    $deserializer = $deserializerValue.Split(",")[0].Trim()
    if ($root.GetAttribute("version") -ne "1" -or
        -not (Test-DataProtectionTypeName -Value $deserializerValue -Allowed $Script:DataProtectionDeserializerType) -or
        -not (Test-DataProtectionDescriptorAlgorithm -Descriptor $descriptor -DeserializerType $deserializer) -or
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

    return (Test-Path -Path $Script:DataProtectionRegistryKeyStore)
}

<#
.DESCRIPTION
    Returns a message for each condition under which replacing or restoring the Data Protection key folder is not
    safe or cannot be verified. Reset, restore and -Check use the same conditions.
#>
function Get-DataProtectionBlocker {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Inventory = @()
    )

    if (Test-DataProtectionRegistryKeyStore) {
        "A Data Protection key store exists in the registry ('$Script:DataProtectionRegistryKeyStore'). This script only manages the key folder."
    }

    $other = @($Inventory | Where-Object { $_.Category -eq "OtherDataProtection" })
    if ($other.Count -gt 0) {
        "These applications also use ASP.NET Data Protection, but are not Exchange applications, use a data protector type that this script does not know, or do not run as LocalSystem in a 64-bit pool: {0}. Their keys may be in the same folder or in another one. Check with their owner first, or use -Scope MachineKey." -f (($other | ForEach-Object { "$($_.Site)$($_.Application) (identity $($_.Identity))" }) -join ", ")
    }

    # Applications that call Data Protection directly (for example ASP.NET Core) do not show it in machineKey. As
    # 64-bit LocalSystem they would use the same key folder by default.
    # Whatever their category: a non-Exchange application in an Exchange pool or with explicit machine keys can still
    # call Data Protection. Exchange setup puts the root of Default Web Site into an Exchange pool.
    $localSystem = @($Inventory | Where-Object {
            ($_.Category -eq "OtherMachineKeyLsa" -or
            ($_.IsExchange -eq $false -and $_.Identity -eq "LocalSystem" -and -not $_.Is32Bit -and $_.Category -ne "OtherDataProtection")) -and
            -not ($_.Site -eq "Default Web Site" -and $_.Application -eq "/" -and $_.Pool -like "MSExchange*")
        })
    if ($localSystem.Count -gt 0) {
        "These non-Exchange applications run as LocalSystem in a 64-bit pool. If they use ASP.NET Data Protection (for example ASP.NET Core applications), their keys are in the same folder and would be replaced too: {0}. Check with their owner first, or use -Scope MachineKey." -f (($localSystem | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")
    }

    $unexpectedFiles = @(Get-DataProtectionUnexpectedFile)
    if ($unexpectedFiles.Count -gt 0) {
        "The Data Protection key folder contains XML files that are not named like key files, but are read as keys: {0}. Check them and move them out of '{1}'." -f (($unexpectedFiles | ForEach-Object { $_.Name }) -join ", "), $Script:DataProtectionKeyFolder
    }

    # A file named like a key file is deleted by a reset, so it must be a key or a revocation that can be read.
    $notKeys = @(Get-DataProtectionKeyFile | ForEach-Object { Get-DataProtectionKeyRecord -File $_ } |
            Where-Object { $_.Type -in "unreadable", "other" -or ($_.Type -eq "key" -and -not $_.Usable -and $_.Reason -ne "expired") })
    if ($notKeys.Count -gt 0) {
        "These files in the Data Protection key folder are named like key files, but are not complete Data Protection keys or revocations that can be read: {0}. Check them and move them out of '{1}'." -f (($notKeys | ForEach-Object { "$($_.Name) ($($_.Reason))" }) -join ", "), $Script:DataProtectionKeyFolder
    }

    $customStartup = @($Inventory | Where-Object { $_.Category -eq "DataProtection" -and $null -ne $_.StartupType })
    if ($customStartup.Count -gt 0) {
        "Applications with a custom aspnet:dataProtectionStartupType may keep their keys elsewhere: {0}." -f (($customStartup | ForEach-Object { "$($_.Site)$($_.Application)" }) -join ", ")
    }
}

<#
.DESCRIPTION
    Compares the key ring with the key ids that existed before a reset, as ASP.NET Data Protection reads it (every XML
    file, revocations applied). Unreadable lists files that make the whole ring unreadable for Data Protection.
    Old lists records with an old key id. New lists usable, unrevoked keys created since then; with NotBefore, only keys
    created after that time (a key from an earlier reset that was copied back is not new).
#>
function Get-DataProtectionKeyResetState {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [string[]]$OldId = @(),

        [Nullable[DateTimeOffset]]$NotBefore = $null
    )

    $records = @(Get-DataProtectionRing)
    # ASP.NET Data Protection refuses a key ring in which two key records have the same id.
    $parsedKeys = @($records | Where-Object { $_.Type -eq "key" -and $null -ne $_.Id -and $null -ne $_.Created })
    foreach ($group in @($parsedKeys | Group-Object -Property Id | Where-Object { $_.Count -gt 1 })) {
        foreach ($record in $group.Group) {
            $record.Type = "unreadable"
            $record.Usable = $false
            $record.Reason = "the same key id is in more than one file"
        }
    }

    $revocations = @($records | Where-Object { $_.Type -eq "revocation" -and $null -ne $_.RevokedId })
    foreach ($record in $records | Where-Object { $_.Type -eq "key" -and $_.Usable }) {
        foreach ($revocation in $revocations) {
            if ($revocation.RevokedId -eq $record.Id -or
                ($revocation.RevokedId -eq "*" -and $record.Created -lt $revocation.RevocationDate)) {
                $record.Usable = $false
                $record.Reason = "revoked"
            }
        }
    }

    if ($null -ne $NotBefore) {
        foreach ($record in $records | Where-Object { $_.Type -eq "key" -and $_.Usable -and $OldId -notcontains $_.Id -and $_.Created -lt $NotBefore }) {
            $record.Usable = $false
            $record.Reason = "created before the reset"
        }
    }

    foreach ($record in $records | Where-Object { $_.Type -eq "key" -and -not $_.Usable }) {
        Write-Warning "'$($record.Name)' is not a usable Data Protection key ($($record.Reason))."
    }

    return [PSCustomObject]@{
        Unreadable = @($records | Where-Object { $_.Type -eq "unreadable" })
        # Data Protection still uses an old key for data protected with it, also when it has expired.
        Old        = @($records | Where-Object { $null -ne $_.Id -and ($OldId -contains $_.Id -or
                    ($null -ne $NotBefore -and $_.Type -eq "key" -and $null -ne $_.Created -and $_.Created -lt $NotBefore)) })
        New        = @($records | Where-Object { $_.Usable -and $OldId -notcontains $_.Id })
    }
}
