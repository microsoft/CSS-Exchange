# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

BeforeAll {
    $Script:parentPath = Split-Path -Parent $PSScriptRoot
    . $Script:parentPath\Invoke-AspNetKeyAction.ps1
}

Describe "Get-AspNetKeyCategory" {
    BeforeAll {
        $Script:compatType = "Microsoft.AspNetCore.DataProtection.SystemWeb.CompatibilityDataProtector, Microsoft.AspNetCore.DataProtection.SystemWeb, Version=2.1.1.0, Culture=neutral, PublicKeyToken=adb9793829ddae60"
    }

    It "Classifies an AutoGenerate LocalSystem Exchange application as MachineKeyLsa" {
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "MachineKeyLsa"
    }

    It "Classifies a 32-bit or non-LocalSystem AutoGenerate application as OtherIdentity" {
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $true |
            Should -Be "OtherIdentity"
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "" -IsAutoGenerate $true -Identity "ApplicationPoolIdentity" -Is32Bit $false |
            Should -Be "OtherIdentity"
    }

    It "Accepts only the Data Protection compatibility data protector, with or without version" {
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType $Script:compatType -IsAutoGenerate $false -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "DataProtection"
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "Microsoft.AspNetCore.DataProtection.SystemWeb.CompatibilityDataProtector, Microsoft.AspNetCore.DataProtection.SystemWeb" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "DataProtection"
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "Contoso.CustomProtector, Contoso" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "OtherDataProtection"
    }

    It "Separates non-Exchange applications" {
        Get-AspNetKeyCategory -IsExchangeApplication $false -DataProtectorType $Script:compatType -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "OtherDataProtection"
        Get-AspNetKeyCategory -IsExchangeApplication $false -DataProtectorType "" -IsAutoGenerate $false -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "OtherExplicit"
        Get-AspNetKeyCategory -IsExchangeApplication $false -DataProtectorType "" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "OtherMachineKeyLsa"
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "" -IsAutoGenerate $false -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "Explicit"
    }

    It "Lists an application in an Exchange pool with Exchange, but never as Explicit" {
        Get-AspNetKeyCategory -IsExchangeApplication $false -IsInExchangePool $true -DataProtectorType "" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "MachineKeyLsa"
        Get-AspNetKeyCategory -IsExchangeApplication $false -IsInExchangePool $true -DataProtectorType "" -IsAutoGenerate $false -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "OtherExplicit"
    }
}

Describe "Test-ExchangeApplication" {
    It "Treats the Exchange Back End site and the Exchange installation folder as Exchange" {
        $installPath = "C:\Program Files\Microsoft\Exchange Server\V15\"
        Test-ExchangeApplication -SiteName "Exchange Back End" -PhysicalPath "C:\Windows\System32\RpcProxy" -ExchangeInstallPath $installPath | Should -BeTrue
        Test-ExchangeApplication -SiteName "Default Web Site" -PhysicalPath "C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa" -ExchangeInstallPath $installPath | Should -BeTrue
    }

    It "Does not treat other folders on Default Web Site as Exchange" {
        $installPath = "C:\Program Files\Microsoft\Exchange Server\V15"
        Test-ExchangeApplication -SiteName "Default Web Site" -PhysicalPath "C:\WebSites\Contoso" -ExchangeInstallPath $installPath | Should -BeFalse
        Test-ExchangeApplication -SiteName "Default Web Site" -PhysicalPath "C:\Program Files\Microsoft\Exchange Server\V15-Contoso\app" -ExchangeInstallPath $installPath | Should -BeFalse
        Test-ExchangeApplication -SiteName "Default Web Site" -PhysicalPath "C:\WebSites\Contoso" -ExchangeInstallPath "" | Should -BeFalse
    }
}
Describe "Test-DataProtectionKeyFileName" {
    It "Accepts Data Protection key and revocation files" {
        Test-DataProtectionKeyFileName -Name "key-4ac3f11b-8d46-41ec-b0c1-8ed433c87e5f.xml" | Should -BeTrue
        Test-DataProtectionKeyFileName -Name "revocation-20261211T101010Z.xml" | Should -BeTrue
    }

    It "Rejects other files and path traversal" {
        Test-DataProtectionKeyFileName -Name "notes.xml" | Should -BeFalse
        Test-DataProtectionKeyFileName -Name "..\..\key-1.xml" | Should -BeFalse
        Test-DataProtectionKeyFileName -Name "key-1.xml.bak" | Should -BeFalse
        Test-DataProtectionKeyFileName -Name "" | Should -BeFalse
    }
}

Describe "Get-CombinedExitCode" {
    It "Returns the most severe code" {
        Get-CombinedExitCode -ExitCode @() | Should -Be 0
        Get-CombinedExitCode -ExitCode @(0, 2) | Should -Be 2
        Get-CombinedExitCode -ExitCode @(2, 3) | Should -Be 3
        Get-CombinedExitCode -ExitCode @(3, 1, 2) | Should -Be 1
    }
}

Describe "Get-SafeErrorText" {
    It "Does not return the content of an XML file that failed to load" {
        $file = Join-Path $TestDrive "key-broken.xml"
        Set-Content -Path $file -Value '<key id="SECRET-MARKER-1234"'
        try {
            $xml = New-Object System.Xml.XmlDocument
            $xml.Load($file)
        } catch {
            $text = Get-SafeErrorText -ErrorRecord $_
        }

        $text | Should -Match "^XML error at line \d+, position \d+$"
        $text | Should -Not -Match "SECRET-MARKER"
    }

    It "Returns only the exception type for conversion errors" {
        try {
            [xml]'<key id="SECRET-MARKER-1234"' | Out-Null
        } catch {
            $text = Get-SafeErrorText -ErrorRecord $_
        }

        $text | Should -Not -Match "SECRET-MARKER"
    }
}

Describe "Test-RestrictedAccess" {
    It "Accepts a folder created by Add-RestrictedDirectory" {
        $path = Join-Path $TestDrive "restricted"
        Add-RestrictedDirectory -Path $path
        try {
            Test-RestrictedAccess -Path $path | Should -BeTrue
        } finally {
            # The owner can always change the permissions; give access back so that Pester can remove TestDrive.
            icacls.exe $path /grant "*$([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value):(OI)(CI)F" | Out-Null
        }
    }

    It "Rejects a folder with inherited permissions" {
        $path = Join-Path $TestDrive "normal"
        New-Item -Path $path -ItemType Directory | Out-Null
        Test-RestrictedAccess -Path $path | Should -BeFalse
    }

    It "Refuses to reuse an existing folder" {
        $path = Join-Path $TestDrive "existing"
        New-Item -Path $path -ItemType Directory | Out-Null
        { Add-RestrictedDirectory -Path $path } | Should -Throw
    }
}

Describe "Get-DataProtectionKeyRecord" {
    BeforeAll {
        function Get-TestKeyXml {
            param([string]$Id, [string]$Expiration = "2099-01-01T00:00:00Z", [string]$Deserializer = "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection", [switch]$NoSecret)
            $secret = if ($NoSecret) { "" } else { '<encryptedSecret decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection" xmlns="http://schemas.asp.net/2015/03/dataProtection"><encryptedKey><value>AAAA</value></encryptedKey></encryptedSecret>' }
            '<?xml version="1.0" encoding="utf-8"?><key id="{0}" version="1"><creationDate>2026-12-11T17:35:32Z</creationDate><activationDate>2026-12-11T17:35:32Z</activationDate><expirationDate>{1}</expirationDate><descriptor deserializerType="{2}"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" />{3}</descriptor></descriptor></key>' -f $Id, $Expiration, $Deserializer, $secret
        }
    }

    It "Accepts a complete, unexpired key record" {
        $file = Join-Path $TestDrive "key-valid.xml"
        Set-Content -Path $file -Value (Get-TestKeyXml -Id "4ac3f11b-8d46-41ec-b0c1-8ed433c87e5f")
        $record = Get-DataProtectionKeyRecord -File (Get-Item $file)
        $record.Usable | Should -BeTrue
        $record.Id | Should -Be "4ac3f11b-8d46-41ec-b0c1-8ed433c87e5f"
    }

    It "Does not accept a record with only a key id, another descriptor type, no secret, or expired" {
        $guidOnly = Join-Path $TestDrive "key-guid-only.xml"
        Set-Content -Path $guidOnly -Value '<key id="33333333-3333-3333-3333-333333333333" version="1" />'
        $record = Get-DataProtectionKeyRecord -File (Get-Item $guidOnly)
        $record.Usable | Should -BeFalse
        $record.Id | Should -Be "33333333-3333-3333-3333-333333333333"

        $otherType = Join-Path $TestDrive "key-other-type.xml"
        Set-Content -Path $otherType -Value (Get-TestKeyXml -Id "55555555-5555-5555-5555-555555555555" -Deserializer "Contoso.Deserializer, Contoso")
        (Get-DataProtectionKeyRecord -File (Get-Item $otherType)).Usable | Should -BeFalse

        $noSecret = Join-Path $TestDrive "key-no-secret.xml"
        Set-Content -Path $noSecret -Value (Get-TestKeyXml -Id "77777777-7777-7777-7777-777777777777" -NoSecret)
        (Get-DataProtectionKeyRecord -File (Get-Item $noSecret)).Usable | Should -BeFalse

        $expired = Join-Path $TestDrive "key-expired.xml"
        Set-Content -Path $expired -Value (Get-TestKeyXml -Id "66666666-6666-6666-6666-666666666666" -Expiration "2020-01-01T00:00:00Z")
        (Get-DataProtectionKeyRecord -File (Get-Item $expired)).Reason | Should -Be "expired"
    }

    It "Never returns text from a malformed or unexpected record" {
        $broken = Join-Path $TestDrive "key-broken.xml"
        Set-Content -Path $broken -Value '<key id="SECRET-MARKER-1234"'
        $record = Get-DataProtectionKeyRecord -File (Get-Item $broken)
        $record.Type | Should -Be "unreadable"
        ($record | Out-String) | Should -Not -Match "SECRET-MARKER"

        $badId = Join-Path $TestDrive "key-bad-id.xml"
        Set-Content -Path $badId -Value '<key id="SECRET-MARKER-1234" version="1"><expirationDate>SECRET-MARKER-5678</expirationDate></key>'
        ($badId | Get-Item | ForEach-Object { Get-DataProtectionKeyRecord -File $_ } | Out-String) | Should -Not -Match "SECRET-MARKER"
    }
}

Describe "Data Protection key folder" {
    BeforeAll {
        $Script:validKey = '<key id="{0}" version="1"><creationDate>{1}</creationDate><activationDate>{1}</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection" /></descriptor></descriptor></key>'
        $Script:oldId = "11111111-1111-1111-1111-111111111111"
        $Script:newId = "33333333-3333-3333-3333-333333333333"
    }

    BeforeEach {
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
    }

    It "Reports XML files that Data Protection reads although they are not named like key files" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-$Script:oldId.xml") -Value ($Script:validKey -f $Script:oldId, "2026-12-01T00:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "old-key-backup.xml") -Value ($Script:validKey -f "22222222-2222-2222-2222-222222222222", "2026-12-01T00:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "readme.txt") -Value "text"
        @(Get-DataProtectionUnexpectedFile).Name | Should -Be @("old-key-backup.xml")
        @(Get-DataProtectionKeyFile).Name | Should -Be @("key-$Script:oldId.xml")
    }

    It "Finds an old key in any XML file and ignores unusable new records" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-20261211T000000Z.xml") -Value ($Script:validKey -f $Script:oldId, "2026-12-01T00:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-new.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-guid-only.xml") -Value '<key id="44444444-4444-4444-4444-444444444444" version="1" />'
        $state = Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue
        @($state.Old).Id | Should -Be @($Script:oldId)
        @($state.New).Id | Should -Be @($Script:newId)
    }

    It "Reports a file that Data Protection cannot read" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-new.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-broken.xml") -Value '<key id="44444444'
        @((Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue).Unreadable).Name | Should -Be @("key-broken.xml")
    }

    It "Does not count a revoked new key" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-new.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-all.xml") -Value '<revocation version="1"><revocationDate>2026-12-11T21:00:00Z</revocationDate><key id="*" /><reason>test</reason></revocation>'
        @((Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue).New).Count | Should -Be 0

        Remove-Item (Join-Path $Script:DataProtectionKeyFolder "revocation-all.xml")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-one.xml") -Value "<revocation version=`"1`"><revocationDate>2026-12-01T00:00:00Z</revocationDate><key id=`"$Script:newId`" /></revocation>"
        @((Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue).New).Count | Should -Be 0
    }

    It "Reports pending when only unusable records are new" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-guid-only.xml") -Value '<key id="44444444-4444-4444-4444-444444444444" version="1" />'
        $state = Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue
        @($state.New).Count | Should -Be 0
        @($state.Old).Count | Should -Be 0
    }
}

Describe "Test-TrustedFolderTree" {
    It "Requires the folder and every item in it to be restricted" {
        Mock Get-ChildItem { @([PSCustomObject]@{ FullName = "C:\Backup\manifest.json" }, [PSCustomObject]@{ FullName = "C:\Backup\DataProtection-Keys\key-1.xml" }) }
        Mock Test-RestrictedAccess { $true }
        Test-TrustedFolderTree -Path "C:\Backup" | Should -BeTrue

        Mock Test-RestrictedAccess { $Path -ne "C:\Backup\DataProtection-Keys\key-1.xml" }
        Test-TrustedFolderTree -Path "C:\Backup" | Should -BeFalse

        Mock Test-RestrictedAccess { $Path -ne "C:\Backup" }
        Test-TrustedFolderTree -Path "C:\Backup" | Should -BeFalse
    }
}

Describe "Invoke-WithIisStopped" {
    BeforeEach {
        Mock Get-IisServiceState { @{ WAS = "Running"; W3SVC = "Running" } }
        Mock Get-ManagedAvailabilityRunningService { "MSExchangeHM", "MSExchangeHMRecovery" }
        Mock Suspend-ManagedAvailability { }
        Mock Resume-ManagedAvailability { }
        Mock Invoke-IisStop { }
        Mock Write-Host { }
    }

    It "Starts IIS and every Managed Availability service that was running" {
        $Script:serviceStatus = "Stopped"
        Mock Get-Service { [PSCustomObject]@{ Name = $Name; Status = $Script:serviceStatus } }
        Mock Invoke-IisStart { $Script:serviceStatus = "Running" }
        { Invoke-WithIisStopped -ScriptBlock { } } | Should -Not -Throw
        Should -Invoke Invoke-IisStart -Times 1 -Exactly
        Should -Invoke Resume-ManagedAvailability -Times 1 -Exactly -ParameterFilter { $Name -contains "MSExchangeHM" -and $Name -contains "MSExchangeHMRecovery" }
    }

    It "Does not change keys and still resumes Managed Availability if suspending it fails" {
        Mock Get-Service { [PSCustomObject]@{ Name = $Name; Status = "Running" } }
        Mock Suspend-ManagedAvailability { throw "suspend failed" }
        $Script:changed = $false
        { Invoke-WithIisStopped -ScriptBlock { $Script:changed = $true } } | Should -Throw "suspend failed"
        $Script:changed | Should -BeFalse
        Should -Invoke Resume-ManagedAvailability -Times 1 -Exactly -ParameterFilter { $Name -contains "MSExchangeHMRecovery" }
    }

    It "Fails when IIS cannot be started again, and still starts Managed Availability" {
        Mock Get-Service { [PSCustomObject]@{ Name = $Name; Status = "Stopped" } }
        Mock Invoke-IisStart { throw "start failed" }
        Mock Start-Service { throw "start failed" }
        { Invoke-WithIisStopped -ScriptBlock { } } | Should -Throw "*could not be started again*"
        Should -Invoke Resume-ManagedAvailability -Times 1 -Exactly
    }

    It "Still starts Managed Availability when the IIS state cannot be read during cleanup" {
        Mock Get-Service { throw "service query failed" }
        { Invoke-WithIisStopped -ScriptBlock { } } | Should -Throw
        Should -Invoke Resume-ManagedAvailability -Times 1 -Exactly
    }

    It "Passes on the error of the change after IIS was started again" {
        $Script:serviceStatus = "Stopped"
        Mock Get-Service { [PSCustomObject]@{ Name = $Name; Status = $Script:serviceStatus } }
        Mock Invoke-IisStart { $Script:serviceStatus = "Running" }
        { Invoke-WithIisStopped -ScriptBlock { throw "change failed" } } | Should -Throw "change failed"
        Should -Invoke Invoke-IisStart -Times 1 -Exactly
    }

    It "Fails when Managed Availability cannot be started again" {
        Mock Get-Service { [PSCustomObject]@{ Name = $Name; Status = "Running" } }
        Mock Resume-ManagedAvailability { "MSExchangeHM could not be started again." }
        { Invoke-WithIisStopped -ScriptBlock { } } | Should -Throw "*could not be started again*"
    }
}

Describe "Invoke-AspNetKeyCheck" {
    It "Does not use a record of the last reset that others can change" {
        Mock Get-AspNetLsaKeyFingerprint { "0000000000000000 (1024 bytes)" }
        Mock Write-DataProtectionKeyFileInformation { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Mock Get-DataProtectionUnexpectedFile { }
        Mock Test-RestrictedAccess { $false }
        Mock Write-Host { }
        Mock Get-Content { throw "the state file must not be read" }
        Set-Content -Path (Join-Path $TestDrive $Script:StateFileName) -Value "{}"
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $TestDrive | Should -Be 1
    }
}

Describe "Invoke-AspNetKeyRestore" {
    It "Does not repeat values from a rejected backup manifest" {
        $backup = Join-Path $TestDrive "backup"
        New-Item -Path $backup -ItemType Directory | Out-Null
        [PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            CreatedUtc   = "SECRET-MARKER-1"
            Scope        = "SECRET-MARKER-2"
            MachineKey   = [PSCustomObject]@{ SecretName = "SECRET-MARKER-3"; Data = "AAAA"; Fingerprint = "x" }
        } | ConvertTo-Json | Set-Content -Path (Join-Path $backup "manifest.json")
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        $Script:shown = New-Object System.Collections.Generic.List[string]
        Mock Write-Host { $Script:shown.Add([string]$Object) }
        $message = $null
        try { Invoke-AspNetKeyRestore -Path $backup -WarmUpPath @("/owa/healthcheck.htm") } catch { $message = $_.Exception.Message }
        $message | Should -Match "unexpected value in MachineKey.SecretName"
        (($Script:shown -join "`n") + $message) | Should -Not -Match "SECRET-MARKER"
    }
}

Describe "Get-ErrorMessageText" {
    It "Returns the message of errors raised by the script" {
        try { throw "Nothing was changed." } catch { $text = Get-ErrorMessageText -ErrorRecord $_ }
        $text | Should -Be "Nothing was changed."
    }

    It "Does not return the message of other errors" {
        try { [xml]'<key id="SECRET-MARKER-1234"' | Out-Null } catch { $text = Get-ErrorMessageText -ErrorRecord $_ }
        $text | Should -Match "^Unexpected error: "
        $text | Should -Not -Match "SECRET-MARKER"
    }
}
