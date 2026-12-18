# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

BeforeAll {
    $Script:parentPath = Split-Path -Parent $PSScriptRoot
    . $Script:parentPath\AspNetKeyActionFunctions.ps1
}

Describe "Get-AspNetKeyCategory" {
    BeforeAll {
        $Script:compatType = "Microsoft.AspNetCore.DataProtection.SystemWeb.CompatibilityDataProtector, Microsoft.AspNetCore.DataProtection.SystemWeb, Version=2.1.1.0, Culture=neutral, PublicKeyToken=adb9793829ddae60"
    }

    It "Classifies an AutoGenerate LocalSystem Exchange application as MachineKeyLsa" {
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "MachineKeyLsa"
    }

    It "Classifies a 32-bit or non-LocalSystem AutoGenerate non-Exchange application as OtherIdentity" {
        Get-AspNetKeyCategory -IsExchangeApplication $false -DataProtectorType "" -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $true |
            Should -Be "OtherIdentity"
        Get-AspNetKeyCategory -IsExchangeApplication $false -DataProtectorType "" -IsAutoGenerate $true -Identity "ApplicationPoolIdentity" -Is32Bit $false |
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

    It "Does not count an Exchange Data Protection application under another identity or in a 32-bit pool, whose keys are elsewhere" {
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType $Script:compatType -IsAutoGenerate $true -Identity "ApplicationPoolIdentity" -Is32Bit $false |
            Should -Be "OtherDataProtection"
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType $Script:compatType -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $true |
            Should -Be "OtherDataProtection"
    }

    It "Flags an Exchange application with a separate auto-generated key, except the Exchange Back End root" {
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "" -IsAutoGenerate $true -Identity "ApplicationPoolIdentity" -Is32Bit $false -SiteName "Exchange Back End" -ApplicationPath "/" |
            Should -Be "OtherIdentity"
        Get-AspNetKeyCategory -IsExchangeApplication $true -DataProtectorType "" -IsAutoGenerate $true -Identity "ApplicationPoolIdentity" -Is32Bit $false -SiteName "Exchange Back End" -ApplicationPath "/owa" |
            Should -Be "ExchangeOtherIdentity"
        Get-AspNetKeyCategory -IsExchangeApplication $false -DataProtectorType "" -IsAutoGenerate $true -Identity "ApplicationPoolIdentity" -Is32Bit $false -SiteName "Default Web Site" -ApplicationPath "/contoso" |
            Should -Be "OtherIdentity"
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
        Get-AspNetKeyCategory -IsExchangeApplication $false -IsInExchangePool $true -DataProtectorType $Script:compatType -IsAutoGenerate $true -Identity "LocalSystem" -Is32Bit $false |
            Should -Be "OtherDataProtection"
    }
}

Describe "Test-ExchangeApplication" {
    It "Treats the Exchange installation folder and the RPC proxy of the Exchange Back End site as Exchange" {
        $installPath = "C:\Program Files\Microsoft\Exchange Server\V15\"
        Test-ExchangeApplication -SiteName "Exchange Back End" -PhysicalPath (Join-Path $env:windir "System32\RpcProxy") -ExchangeInstallPath $installPath | Should -BeTrue
        Test-ExchangeApplication -SiteName "Default Web Site" -PhysicalPath "C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa" -ExchangeInstallPath $installPath | Should -BeTrue
    }

    It "Does not treat another application on the Exchange Back End site as Exchange" {
        $installPath = "C:\Program Files\Microsoft\Exchange Server\V15\"
        Test-ExchangeApplication -SiteName "Exchange Back End" -PhysicalPath "C:\WebSites\Contoso" -ExchangeInstallPath $installPath | Should -BeFalse
        Test-ExchangeApplication -SiteName "Default Web Site" -PhysicalPath (Join-Path $env:windir "System32\RpcProxy") -ExchangeInstallPath $installPath | Should -BeFalse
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
        Get-CombinedExitCode -ExitCode @(4, 2) | Should -Be 2
        Get-CombinedExitCode -ExitCode @(0, 4) | Should -Be 4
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

    It "Keeps the Windows error of an LSA call" {
        try { throw (New-Object System.ComponentModel.Win32Exception 5, "LsaOpenPolicy failed (NTSTATUS 0xC0000022)") } catch { $text = Get-SafeErrorText -ErrorRecord $_ }
        $text | Should -Be "LsaOpenPolicy failed (NTSTATUS 0xC0000022) (error 5)"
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
            $secret = if ($NoSecret) { "" } else { '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret>' }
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

        $fakeType = Join-Path $TestDrive "key-fake-type.xml"
        Set-Content -Path $fakeType -Value (Get-TestKeyXml -Id "88888888-8888-8888-8888-888888888888" -Deserializer "Microsoft.AspNetCore.DataProtection.Contoso.Deserializer, Microsoft.AspNetCore.DataProtection")
        (Get-DataProtectionKeyRecord -File (Get-Item $fakeType)).Usable | Should -BeFalse

        $emptySecret = Join-Path $TestDrive "key-empty-secret.xml"
        Set-Content -Path $emptySecret -Value ((Get-TestKeyXml -Id "99999999-9999-9999-9999-999999999999").Replace("<value>AAAA</value>", "<value></value>"))
        (Get-DataProtectionKeyRecord -File (Get-Item $emptySecret)).Usable | Should -BeFalse

        $otherDecryptor = Join-Path $TestDrive "key-other-decryptor.xml"
        Set-Content -Path $otherDecryptor -Value ((Get-TestKeyXml -Id "aaaaaaaa-9999-9999-9999-999999999999").Replace("XmlEncryption.DpapiXmlDecryptor", "XmlEncryption.ContosoDecryptor"))
        (Get-DataProtectionKeyRecord -File (Get-Item $otherDecryptor)).Usable | Should -BeFalse

        $expired = Join-Path $TestDrive "key-expired.xml"
        Set-Content -Path $expired -Value (Get-TestKeyXml -Id "66666666-6666-6666-6666-666666666666" -Expiration "2020-01-01T00:00:00Z")
        (Get-DataProtectionKeyRecord -File (Get-Item $expired)).Reason | Should -Be "expired"
    }

    It "Requires the algorithms that the descriptor type needs, with the exact names" {
        $cases = @(
            @{ Name = "no-encryption"; Xml = (Get-TestKeyXml -Id "12121212-1212-1212-1212-121212121212").Replace('<encryption algorithm="AES_256_CBC" />', ""); Usable = $false },
            @{ Name = "no-validation"; Xml = (Get-TestKeyXml -Id "13131313-1313-1313-1313-131313131313").Replace('<validation algorithm="HMACSHA256" />', ""); Usable = $false },
            @{ Name = "lower-case"; Xml = (Get-TestKeyXml -Id "14141414-1414-1414-1414-141414141414").Replace("AES_256_CBC", "aes_256_cbc"); Usable = $false },
            @{ Name = "gcm"; Xml = (Get-TestKeyXml -Id "15151515-1515-1515-1515-151515151515").Replace('AES_256_CBC" /><validation algorithm="HMACSHA256" />', 'AES_256_GCM" />'); Usable = $true },
            @{ Name = "cng-cbc"; Xml = (Get-TestKeyXml -Id "16161616-1616-1616-1616-161616161616" -Deserializer "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.CngCbcAuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection").Replace('<encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" />', '<encryption algorithm="AES" keyLength="256" /><hash algorithm="SHA256" />'); Usable = $true },
            @{ Name = "cng-cbc-no-hash"; Xml = (Get-TestKeyXml -Id "17171717-1717-1717-1717-171717171717" -Deserializer "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.CngCbcAuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection").Replace('<encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" />', '<encryption algorithm="AES" keyLength="256" />'); Usable = $false },
            @{ Name = "cng-cbc-aes-key-length-1"; Xml = (Get-TestKeyXml -Id "18181818-1818-1818-1818-181818181818" -Deserializer "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.CngCbcAuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection").Replace('<encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" />', '<encryption algorithm="AES" keyLength="1" /><hash algorithm="SHA256" />'); Usable = $false },
            @{ Name = "managed-aes-key-length-64"; Xml = (Get-TestKeyXml -Id "19191919-1919-1919-1919-191919191919" -Deserializer "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.ManagedAuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection").Replace('<encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" />', '<encryption algorithm="System.Security.Cryptography.Aes" keyLength="64" /><validation algorithm="System.Security.Cryptography.HMACSHA256" />'); Usable = $false },
            @{ Name = "managed-aes-key-length-192"; Xml = (Get-TestKeyXml -Id "1a1a1a1a-1a1a-1a1a-1a1a-1a1a1a1a1a1a" -Deserializer "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.ManagedAuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection").Replace('<encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" />', '<encryption algorithm="System.Security.Cryptography.Aes" keyLength="192" /><validation algorithm="System.Security.Cryptography.HMACSHA256" />'); Usable = $true }
        )
        foreach ($case in $cases) {
            $file = Join-Path $TestDrive "key-$($case.Name).xml"
            Set-Content -Path $file -Value $case.Xml
            (Get-DataProtectionKeyRecord -File (Get-Item $file)).Usable | Should -Be $case.Usable -Because $case.Name
        }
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

Describe "Get-DataProtectionKeyRecord root element" {
    It "Reads only the exact, unqualified key element, as Data Protection does" {
        $complete = '<key id="11111111-1111-1111-1111-111111111111" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>'
        $file = Join-Path $TestDrive "key-root.xml"
        Set-Content -Path $file -Value $complete
        (Get-DataProtectionKeyRecord -File (Get-Item $file)).Usable | Should -BeTrue
        Set-Content -Path $file -Value ($complete -replace '^<key ', '<Key ' -replace '</key>$', '</Key>')
        (Get-DataProtectionKeyRecord -File (Get-Item $file)).Type | Should -Be "other"
        Set-Content -Path $file -Value ($complete -replace '^<key ', '<p:key xmlns:p="urn:test" ' -replace '</key>$', '</p:key>')
        (Get-DataProtectionKeyRecord -File (Get-Item $file)).Type | Should -Be "other"
        # ASP.NET only decrypts encryptedSecret in the Data Protection namespace.
        Set-Content -Path $file -Value ($complete -replace ' xmlns="http://schemas.asp.net/2015/03/dataProtection"', '')
        (Get-DataProtectionKeyRecord -File (Get-Item $file)).Usable | Should -BeFalse
    }
}

Describe "Data Protection key folder" {
    BeforeAll {
        $Script:validKey = '<key id="{0}" version="1"><creationDate>{1}</creationDate><activationDate>{1}</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>'
        $Script:oldId = "11111111-1111-1111-1111-111111111111"
        $Script:newId = "33333333-3333-3333-3333-333333333333"
    }

    BeforeEach {
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
    }

    It "Does not count a key created before the reset as new" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-new.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        $state = Get-DataProtectionKeyResetState -OldId @($Script:oldId) -NotBefore ([DateTimeOffset]"2026-12-12T00:00:00Z") -WarningAction SilentlyContinue
        @($state.New).Count | Should -Be 0
        # Data Protection still uses it for data protected with it, so it counts as an old key.
        @($state.Old).Id | Should -Be @($Script:newId)
        @((Get-DataProtectionKeyResetState -OldId @($Script:oldId) -NotBefore ([DateTimeOffset]"2026-12-11T00:00:00Z") -WarningAction SilentlyContinue).New).Id | Should -Be @($Script:newId)
    }

    It "Stops for files named like key files that are not keys or cannot be read, and for non-Exchange LocalSystem applications" {
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-$Script:oldId.xml") -Value ($Script:validKey -f $Script:oldId, "2026-12-01T00:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-notes.xml") -Value "<notes>text</notes>"
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-broken.xml") -Value '<key id="44444444'
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-text.xml") -Value '<key>important notes</key>'
        $inventory = @(
            [PSCustomObject]@{ Category = "OtherMachineKeyLsa"; Site = "Default Web Site"; Application = "/contoso" },
            [PSCustomObject]@{ Category = "MachineKeyLsa"; IsExchange = $false; Identity = "LocalSystem"; Is32Bit = $false; Site = "Default Web Site"; Application = "/vendor" },
            [PSCustomObject]@{ Category = "MachineKeyLsa"; IsExchange = $true; Identity = "LocalSystem"; Is32Bit = $false; Site = "Default Web Site"; Application = "/owa" },
            [PSCustomObject]@{ Category = "MachineKeyLsa"; IsExchange = $false; Identity = "LocalSystem"; Is32Bit = $false; Site = "Default Web Site"; Application = "/"; Pool = "MSExchangeOWAAppPool" }
        )
        $messages = @(Get-DataProtectionBlocker -Inventory $inventory)
        $messages.Count | Should -Be 2
        $messages[0] | Should -BeLike "These non-Exchange applications run as LocalSystem*: Default Web Site/contoso, Default Web Site/vendor. Check*"
        $messages[1] | Should -BeLike "*named like key files, but are not complete*key-broken.xml*key-notes.xml (not a key record)*key-text.xml (no valid key id)*"
        $messages[1] | Should -Not -BeLike "*key-$Script:oldId.xml*"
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

    It "Treats revocations as ASP.NET Data Protection does: a revocation it cannot process breaks the ring" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-new.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-all.xml") -Value '<revocation version="1"><revocationDate>not a date</revocationDate><key id="*" /></revocation>'
        $state = Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue
        @($state.Unreadable).Name | Should -Be @("revocation-all.xml")

        Remove-Item (Join-Path $Script:DataProtectionKeyFolder "revocation-all.xml")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-bad-id.xml") -Value '<revocation version="1"><revocationDate>2026-12-01T00:00:00Z</revocationDate><key id="not-a-guid" /></revocation>'
        @((Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue).Unreadable).Name | Should -Be @("revocation-bad-id.xml")

        # The date of a revocation of one key is not used, so the key is revoked without it.
        Remove-Item (Join-Path $Script:DataProtectionKeyFolder "revocation-bad-id.xml")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-one.xml") -Value "<revocation version=`"1`"><revocationDate>not a date</revocationDate><key id=`"$Script:newId`" /></revocation>"
        $state = Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue
        @($state.Unreadable).Count | Should -Be 0
        @($state.New).Count | Should -Be 0
    }

    It "Reads revocation dates as XML dates and revokes only keys created before the date" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-new.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-all.xml") -Value '<revocation version="1"><revocationDate>2026-12-11T20:00:00Z</revocationDate><key id="*" /></revocation>'
        @((Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue).New).Id | Should -Be @($Script:newId)

        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "revocation-all.xml") -Value '<revocation version="1"><revocationDate>12/11/2026 21:00:00</revocationDate><key id="*" /></revocation>'
        @((Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue).Unreadable).Name | Should -Be @("revocation-all.xml")
    }

    It "Reports two key records with the same id as a ring that cannot be loaded" {
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-new.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-copy.xml") -Value ($Script:validKey -f $Script:newId, "2026-12-11T20:00:00Z")
        $state = Get-DataProtectionKeyResetState -OldId @($Script:oldId) -WarningAction SilentlyContinue
        @($state.Unreadable).Count | Should -Be 2
        @($state.New).Count | Should -Be 0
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

    It "Starts IIS and Managed Availability when the IIS state cannot be read during cleanup" {
        Mock Get-Service { throw "service query failed" }
        Mock Invoke-IisStart { }
        { Invoke-WithIisStopped -ScriptBlock { } } | Should -Throw
        Should -Invoke Invoke-IisStart -Times 1 -Exactly
        Should -Invoke Resume-ManagedAvailability -Times 1 -Exactly
    }

    It "Passes on the error of the change after IIS was started again" {
        $Script:serviceStatus = "Stopped"
        Mock Get-Service { [PSCustomObject]@{ Name = $Name; Status = $Script:serviceStatus } }
        Mock Invoke-IisStart { $Script:serviceStatus = "Running" }
        { Invoke-WithIisStopped -ScriptBlock { throw "change failed" } } | Should -Throw "change failed"
        Should -Invoke Invoke-IisStart -Times 1 -Exactly
    }

    It "Fails when Managed Availability cannot be started again, and names the service" {
        Mock Get-Service { [PSCustomObject]@{ Name = $Name; Status = "Running" } }
        Mock Resume-ManagedAvailability { "MSExchangeHM could not be started again." }
        { Invoke-WithIisStopped -ScriptBlock { } } | Should -Throw "*could not be started again: MSExchangeHM. IIS:*"
    }
}

Describe "Invoke-AspNetKeyCheck" {
    BeforeEach {
        Mock Get-AspNetLsaKeyFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Write-DataProtectionKeyFileInformation { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Mock Get-DataProtectionUnexpectedFile { }
        Mock Test-RestrictedAccess { $true }
        Mock Test-TrustedParentFolder { $true }
        Mock Get-AspNetKeyOperationId { "aaaaaaaa-0000-0000-0000-000000000001" }
        Mock Write-Host { }
        Mock Write-Warning { }
        $Script:checkState = Join-Path $TestDrive ("state-" + [guid]::NewGuid())
        New-Item -Path $Script:checkState -ItemType Directory | Out-Null
        $Script:explicitInventory = @([PSCustomObject]@{ Category = "Explicit" }, [PSCustomObject]@{ Category = "MachineKeyLsa" })
    }

    It "Does not use a record of the last reset that others can change" {
        Mock Test-RestrictedAccess { $false }
        Mock Get-Content { throw "the state file must not be read" }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value "{}"
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
    }

    It "Returns 1 when a run is recorded on this server but its record is not in this state path" {
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        Should -Invoke Write-Host -ParameterFilter { $Object -like "A reset or restore was recorded on this server, but its record is not in*-StatePath of that run*" }
    }

    It "Returns 4 when no reset is recorded, also with explicit keys" {
        Mock Get-AspNetKeyOperationId { $null }
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 4
        Invoke-AspNetKeyCheck -Inventory $Script:explicitInventory -StatePath $Script:checkState | Should -Be 4
    }

    It "Returns 1 for a record with an unknown scope or without its baseline" {
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "Scope": "Contoso", "ResetUtc": "2026-12-12T00:00:00Z" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
    }

    It "Tells the admin to run the reset again for a record without a completion field" {
        $Script:shown = New-Object System.Collections.Generic.List[string]
        Mock Write-Host { $Script:shown.Add([string]$Object) }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "Scope": "MachineKey", "ResetUtc": "2026-12-11T21:00:00Z", "OldFingerprint": "0000000000000000 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        ($Script:shown -join "`n") | Should -Match "does not say whether the reset completed.*Run the reset again to create a new record"
    }

    It "Returns 1 when the last reset did not complete" {
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": false, "OldFingerprint": "0000000000000000 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
    }

    It "Ignores explicit keys after a Data Protection reset, but not after a machine-wide key reset" {
        Mock Get-DataProtectionKeyResetState { [PSCustomObject]@{ Unreadable = @(); Old = @(); New = @([PSCustomObject]@{ Id = "33333333-3333-3333-3333-333333333333" }) } }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "DataProtection", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldDataProtectionKeyIds": ["11111111-1111-1111-1111-111111111111"] }'
        Invoke-AspNetKeyCheck -Inventory $Script:explicitInventory -StatePath $Script:checkState | Should -Be 0

        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)", "NewFingerprint": "1111111111111111 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory $Script:explicitInventory -StatePath $Script:checkState | Should -Be 3
    }

    It "Counts a Data Protection registry key store only for a recorded Data Protection reset" {
        Mock Test-DataProtectionRegistryKeyStore { $true }
        Mock Get-AspNetKeyOperationId { $null }
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 4
        Mock Get-AspNetKeyOperationId { "aaaaaaaa-0000-0000-0000-000000000001" }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)", "NewFingerprint": "1111111111111111 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 0

        Mock Get-DataProtectionKeyResetState { [PSCustomObject]@{ Unreadable = @(); Old = @(); New = @([PSCustomObject]@{ Id = "33333333-3333-3333-3333-333333333333" }) } }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "DataProtection", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldDataProtectionKeyIds": [] }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "DataProtection" }) -StatePath $Script:checkState | Should -Be 3
    }

    It "Returns 1 when the machine-wide key is missing after a completed reset, and 2 only for a pending Data Protection key" {
        Mock Get-AspNetLsaKeyFingerprint { $null }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)", "NewFingerprint": "1111111111111111 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        Should -Invoke Write-Host -ParameterFilter { $Object -like "*there is no machine-wide key*Run the reset again." }

        Mock Get-AspNetLsaKeyFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Get-DataProtectionKeyResetState { [PSCustomObject]@{ Unreadable = @(); Old = @(); New = @() } }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "All", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)", "NewFingerprint": "1111111111111111 (1024 bytes)", "OldDataProtectionKeyIds": [] }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "DataProtection"; StartupType = $null }) -StatePath $Script:checkState | Should -Be 2
    }

    It "Returns 1 when the reset did not record the new machine-wide key" {
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)", "NewFingerprint": null }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        Should -Invoke Write-Host -ParameterFilter { $Object -like "*was not created during the reset*Run the reset again." }
    }

    It "Returns 1 when the machine-wide key is not the key that the reset created" {
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)", "NewFingerprint": "2222222222222222 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        Should -Invoke Write-Host -ParameterFilter { $Object -like "*is not the key this reset created*" }

        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)", "NewFingerprint": "1111111111111111 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 0
    }

    It "Uses only the record of the last run on this server" {
        $Script:shown = New-Object System.Collections.Generic.List[string]
        Mock Write-Host { $Script:shown.Add([string]$Object) }
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        ($Script:shown -join "`n") | Should -Match "earlier build.*Run the reset again"

        $Script:shown.Clear()
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "OperationId": "bbbbbbbb-0000-0000-0000-000000000002", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        ($Script:shown -join "`n") | Should -Match "not the record of the last reset or restore"
    }

    It "Does not verify a record of another server or a restore of old keys" {
        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value '{ "ComputerName": "OTHER-SERVER", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "0000000000000000 (1024 bytes)" }'
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1

        Set-Content -Path (Join-Path $Script:checkState $Script:StateFileName) -Value ('{ "ComputerName": "' + $env:COMPUTERNAME + '", "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": false, "Restored": true, "OldFingerprint": null }')
        Invoke-AspNetKeyCheck -Inventory @([PSCustomObject]@{ Category = "MachineKeyLsa" }) -StatePath $Script:checkState | Should -Be 1
        Should -Invoke Write-Host -ParameterFilter { $Object -like "A restore of old keys from a backup was started*" }
    }
}

Describe "Test-AspNetKeyResetRecord" {
    It "Accepts records written by the script, also without a previous key" {
        Test-AspNetKeyResetRecord -Record ('{ "Scope": "All", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": "F2A498E38FC0DE8E (1024 bytes)", "OldDataProtectionKeyIds": ["11111111-1111-1111-1111-111111111111"] }' | ConvertFrom-Json) | Should -BeTrue
        Test-AspNetKeyResetRecord -Record ('{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": null }' | ConvertFrom-Json) | Should -BeTrue
        Test-AspNetKeyResetRecord -Record ('{ "OperationId": "aaaaaaaa-0000-0000-0000-000000000001", "Scope": "DataProtection", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldDataProtectionKeyIds": [] }' | ConvertFrom-Json) | Should -BeTrue
    }

    It "Reads records of earlier builds that wrote InProgress" {
        $done = '{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "InProgress": false, "OldFingerprint": null }' | ConvertFrom-Json
        Test-AspNetKeyResetRecord -Record $done | Should -BeTrue
        $done.Completed | Should -BeTrue
        $open = '{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "InProgress": true, "OldFingerprint": null }' | ConvertFrom-Json
        Test-AspNetKeyResetRecord -Record $open | Should -BeTrue
        $open.Completed | Should -BeFalse
        Test-AspNetKeyResetRecord -Record ('{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "OldFingerprint": null }' | ConvertFrom-Json) | Should -BeFalse
    }

    It "Rejects values in a format the script never writes" {
        Test-AspNetKeyResetRecord -Record ('{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldFingerprint": 17 }' | ConvertFrom-Json) | Should -BeFalse
        Test-AspNetKeyResetRecord -Record ('{ "Scope": "DataProtection", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": true, "OldDataProtectionKeyIds": ["x"] }' | ConvertFrom-Json) | Should -BeFalse
        Test-AspNetKeyResetRecord -Record ('{ "Scope": "MachineKey", "ResetUtc": "2026-12-12T00:00:00Z", "Completed": "yes", "OldFingerprint": null }' | ConvertFrom-Json) | Should -BeFalse
        Test-AspNetKeyResetRecord -Record ('{ "Scope": "MachineKey", "ResetUtc": "yesterday", "Completed": true, "OldFingerprint": null }' | ConvertFrom-Json) | Should -BeFalse
    }
}

Describe "Save-AspNetKeyJson" {
    It "Replaces an existing record without leaving a temporary file" {
        Mock Test-RestrictedAccess { $true }
        $path = Join-Path $TestDrive "state.json"
        # A file left at the old fixed temporary name is neither written to nor used.
        Set-Content -Path "$path.new" -Value "other"
        Save-AspNetKeyJson -Path $path -InputObject ([PSCustomObject]@{ Scope = "MachineKey"; Completed = $false })
        Save-AspNetKeyJson -Path $path -InputObject ([PSCustomObject]@{ Scope = "MachineKey"; Completed = $true })
        (Get-Content -Path $path -Raw | ConvertFrom-Json).Completed | Should -BeTrue
        (Get-Content -Path "$path.new" -Raw).Trim() | Should -Be "other"
        @(Get-ChildItem -Path $TestDrive -Filter "state.json.*.new").Count | Should -Be 0
    }

    It "Does not replace an existing record that other accounts can change" {
        $path = Join-Path $TestDrive "state-open.json"
        Set-Content -Path $path -Value '{ "Completed": true }'
        Mock Test-RestrictedAccess { $false }
        { Save-AspNetKeyJson -Path $path -InputObject ([PSCustomObject]@{ Completed = $false }) } | Should -Throw "*can be changed by accounts other than SYSTEM and Administrators, so it was not replaced*"
        (Get-Content -Path $path -Raw | ConvertFrom-Json).Completed | Should -BeTrue
        @(Get-ChildItem -Path $TestDrive -Filter "state-open.json.*.new").Count | Should -Be 0
    }
}
Describe "Resume-ManagedAvailability" {
    BeforeAll {
        # A service whose state moves on each Refresh(); Start() fails while the next start failure count is not 0.
        function Get-TestServiceObject {
            param([string[]]$States, [int]$StartFailures = 0)
            $service = [PSCustomObject]@{ Name = "MSExchangeHM"; Status = $States[0]; Queue = [System.Collections.Generic.Queue[string]]::new([string[]]$States); Failures = $StartFailures; Starts = 0 }
            $service | Add-Member -MemberType ScriptMethod -Name Refresh -Value { if ($this.Queue.Count -gt 0) { $this.Status = $this.Queue.Dequeue() } }
            $service | Add-Member -MemberType ScriptMethod -Name Start -Value {
                if ($this.Status -ne "Stopped") { throw "cannot start a service that is $($this.Status)" }
                $this.Starts++
                if ($this.Failures -gt 0) { $this.Failures--; throw (New-Object System.ComponentModel.Win32Exception 1053, "The service did not respond to the start or control request in a timely fashion") }
            }
            return $service
        }
    }

    BeforeEach {
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Start-Sleep { }
    }

    It "Waits for a service that is still stopping before it starts it" {
        $Script:service = Get-TestServiceObject -States "StopPending", "StopPending", "Stopped", "StartPending", "Running"
        Mock Get-Service { $Script:service }
        @(Resume-ManagedAvailability -Name "MSExchangeHM" -PollSeconds 0).Count | Should -Be 0
        $Script:service.Starts | Should -Be 1
        Should -Invoke Write-Host -ParameterFilter { $Object -like "*MSExchangeHM is running again*" }
    }

    It "Only warns about a service that is still starting at the end" {
        $Script:service = Get-TestServiceObject -States "Stopped", "StartPending"
        Mock Get-Service { $Script:service }
        @(Resume-ManagedAvailability -Name "MSExchangeHM" -PollSeconds 0 -TimeoutSeconds 1).Count | Should -Be 0
        Should -Invoke Write-Warning -ParameterFilter { $Message -like "*MSExchangeHM is still starting*Get-Service MSExchangeHM*" }
    }

    It "Starts a service again after a failed start" {
        $Script:service = Get-TestServiceObject -States "Stopped", "Stopped", "StartPending", "Running" -StartFailures 1
        Mock Get-Service { $Script:service }
        @(Resume-ManagedAvailability -Name "MSExchangeHM" -PollSeconds 0 -RetryDelaySeconds 0).Count | Should -Be 0
        $Script:service.Starts | Should -Be 2
    }

    It "Reports a service that stays stopped, with the error of the last start" {
        $Script:service = Get-TestServiceObject -States "Stopped" -StartFailures 5
        Mock Get-Service { $Script:service }
        $messages = @(Resume-ManagedAvailability -Name "MSExchangeHM" -PollSeconds 0 -RetryDelaySeconds 0 -MaxStartAttempts 3)
        $Script:service.Starts | Should -Be 3
        $messages.Count | Should -Be 1
        $messages[0] | Should -BeLike "MSExchangeHM could not be started again (The service did not respond*). Start it with: Start-Service MSExchangeHM"
    }

    It "Still starts the next service when the output about the first one fails" {
        Mock Write-Host { throw "There is not enough space on the disk." }
        $Script:services = @{
            MSExchangeHM         = Get-TestServiceObject -States "Stopped", "Running"
            MSExchangeHMRecovery = Get-TestServiceObject -States "Stopped", "Running"
        }
        Mock Get-Service { $Script:services[$Name] }
        @(Resume-ManagedAvailability -Name "MSExchangeHM", "MSExchangeHMRecovery" -PollSeconds 0).Count | Should -Be 0
        $Script:services["MSExchangeHM"].Starts | Should -Be 1
        $Script:services["MSExchangeHMRecovery"].Starts | Should -Be 1
    }
}
Describe "Invoke-IisWarmUp" {
    BeforeEach {
        Mock Get-Command { [PSCustomObject]@{ Source = "curl.exe" } } -ParameterFilter { $Name -eq "curl.exe" }
        Mock Test-ExchangeServerWideOffline { $false }
        Mock Start-Sleep { }
        Mock Write-Host { }
        Mock Write-Warning { }
    }

    It "Requests a page again while its connection is reset, and counts it as 200 once it answers" {
        $Script:answers = [System.Collections.Generic.Queue[object]]::new()
        $Script:answers.Enqueue([PSCustomObject]@{ Code = "000 (curl exit code 56: connection reset)"; Retry = $true })
        $Script:answers.Enqueue([PSCustomObject]@{ Code = "000 (curl exit code 7: could not connect)"; Retry = $true })
        $Script:answers.Enqueue([PSCustomObject]@{ Code = "200"; Retry = $false })
        Mock Get-IisWarmUpStatus { $Script:answers.Dequeue() } -ParameterFilter { $Url -like "*healthcheck.htm" }
        Mock Get-IisWarmUpStatus { [PSCustomObject]@{ Code = "000 (curl exit code 56: connection reset)"; Retry = $true } } -ParameterFilter { $Url -notlike "*healthcheck.htm" }
        Invoke-IisWarmUp -Path "/owa/healthcheck.htm"
        Should -Invoke Get-IisWarmUpStatus -Times 3 -Exactly -ParameterFilter { $Url -like "*healthcheck.htm" }
        Should -Invoke Write-Warning -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like "All 1 health check pages returned 200*" }
    }

    It "Does not repeat a request that timed out, and warns" {
        Mock Get-IisWarmUpStatus { [PSCustomObject]@{ Code = "000 (curl exit code 28: timed out)"; Retry = $false } }
        Invoke-IisWarmUp -Path "/owa/healthcheck.htm"
        Should -Invoke Get-IisWarmUpStatus -Times 1 -Exactly
        Should -Invoke Write-Warning -ParameterFilter { $Message -like "/owa/healthcheck.htm returned 000 (curl exit code 28: timed out)*" }
    }

    It "Stops trying after the retry time and warns" {
        Mock Get-IisWarmUpStatus { [PSCustomObject]@{ Code = "000 (curl exit code 56: connection reset)"; Retry = $true } }
        Invoke-IisWarmUp -Path "/owa/healthcheck.htm" -RetrySeconds 0
        Should -Invoke Write-Warning -ParameterFilter { $Message -like "*connection reset*" }
    }

    It "Counts the application's answer when only the health check page is reset" {
        Mock Get-IisWarmUpStatus { [PSCustomObject]@{ Code = "000 (curl exit code 56: connection reset)"; Retry = $true } } -ParameterFilter { $Url -like "*healthcheck.htm" }
        Mock Get-IisWarmUpStatus { [PSCustomObject]@{ Code = "302"; Retry = $false } } -ParameterFilter { $Url -eq "https://localhost/owa/" }
        Invoke-IisWarmUp -Path "/owa/healthcheck.htm"
        Should -Invoke Write-Warning -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like "All 1 Exchange applications answered*" }
    }

    It "Opens the applications directly in maintenance mode" {
        Mock Test-ExchangeServerWideOffline { $true }
        Mock Get-IisWarmUpStatus { [PSCustomObject]@{ Code = "401"; Retry = $false } }
        Invoke-IisWarmUp -Path "/ews/healthcheck.htm", "/owa/healthcheck.htm"
        Should -Invoke Get-IisWarmUpStatus -Times 0 -Exactly -ParameterFilter { $Url -like "*healthcheck.htm" }
        Should -Invoke Write-Warning -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like "This server is in maintenance mode*" }
        Should -Invoke Write-Host -ParameterFilter { $Object -like "All 2 Exchange applications answered*" }
    }
}

Describe "Test-ExchangeServerWideOffline" {
    It "Reads the local component state: Inactive from any requester means maintenance mode" {
        Mock Get-ItemProperty { [PSCustomObject]@{ Functional = "1:1:639326138626005699"; Maintenance = "1:0:639328572330450655"; PSPath = "x" } }
        Test-ExchangeServerWideOffline | Should -BeTrue
        Mock Get-ItemProperty { [PSCustomObject]@{ Functional = "1:1:639326138626005699"; Maintenance = "1:1:639328572330450655"; PSPath = "x" } }
        Test-ExchangeServerWideOffline | Should -BeFalse
        Mock Get-ItemProperty { $null }
        Test-ExchangeServerWideOffline | Should -BeFalse
    }
}
Describe "Invoke-AspNetKeyReset" {
    It "Stops a Data Protection reset when no Exchange application uses Data Protection" {
        Mock Write-Host { }
        Mock Test-IisRunning { throw "must not get this far" }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" })
            Scope      = "DataProtection"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 3
        Should -Invoke Write-Host -ParameterFilter { $Object -like "No Exchange application on this server uses Data Protection*" }
    }

    It "Stops before any change when only non-Exchange applications use Data Protection, whatever their identity" {
        Mock Write-Host { }
        Mock Test-IisRunning { throw "must stop before the IIS check" }
        foreach ($identity in "ApplicationPoolIdentity", "LocalSystem") {
            foreach ($scope in "All", "DataProtection") {
                $params = @{
                    Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "OtherDataProtection"; Identity = $identity; Site = "Default Web Site"; Application = "/contoso" })
                    Scope      = $scope
                    BackupPath = $TestDrive
                    StatePath  = $TestDrive
                    WarmUpPath = @("/owa/healthcheck.htm")
                }
                Invoke-AspNetKeyReset @params | Should -Be 3
            }
        }

        Should -Invoke Write-Host -Times 4 -Exactly -ParameterFilter { $Object -like "No Exchange application on this server uses Data Protection, but these applications do: Default Web Site/contoso*" }
    }

    It "Names Exchange applications with an unsupported Data Protection configuration instead of advising -Scope MachineKey" {
        Mock Write-Host { }
        Mock Test-IisRunning { throw "must stop before the IIS check" }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "OtherDataProtection"; IsExchange = $true; Identity = "ApplicationPoolIdentity"; Site = "Default Web Site"; Application = "/ecp" })
            Scope      = "All"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 3
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like "These Exchange applications use Data Protection in a configuration that this script does not support*Default Web Site/ecp*" }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like "*-Scope MachineKey*" }
    }

    It "Keeps the safety stop for an unknown data protector type next to an Exchange Data Protection application" {
        Mock Write-Host { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Mock Show-Disclaimer { throw "must stop before the confirmation" }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "DataProtection"; Identity = "LocalSystem"; StartupType = $null }, [PSCustomObject]@{ Category = "OtherDataProtection"; Identity = "ApplicationPoolIdentity"; Site = "Default Web Site"; Application = "/contoso" })
            Scope      = "All"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 3
        Should -Invoke Write-Host -ParameterFilter { $Object -like "These applications also use ASP.NET Data Protection*Default Web Site/contoso (identity ApplicationPoolIdentity)*" }
        Should -Invoke Write-Host -Times 0 -ParameterFilter { $Object -like "No Exchange application on this server uses Data Protection*" }
    }

    It "Stops before the confirmation when the health check pages could not be opened after the change" {
        Mock Write-Host { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Get-Command { } -ParameterFilter { $Name -eq "curl.exe" }
        Mock Add-LoopbackRequestType { throw "Cannot add type. Compilation errors occurred." }
        Mock Show-Disclaimer { throw "must stop before the confirmation" }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" })
            Scope      = "MachineKey"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 3
        Should -Invoke Write-Host -ParameterFilter { $Object -like "curl.exe was not found*Nothing was changed." }
    }

    It "Stops a machine-wide key reset when an Exchange application keeps a separate auto-generated key" {
        Mock Write-Host { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Show-Disclaimer { throw "must stop before the confirmation" }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "ExchangeOtherIdentity"; Site = "Exchange Back End"; Application = "/owa"; Identity = "ApplicationPoolIdentity" })
            Scope      = "MachineKey"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 3
        Should -Invoke Write-Host -ParameterFilter { $Object -like "These Exchange applications do not run as LocalSystem*Exchange Back End/owa*" }
    }

    It "Returns 3 for -WhatIf, which changes nothing" {
        Mock Write-Host { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Save-AspNetKeyJson { throw "must not write anything" }
        $WhatIfPreference = $true
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" })
            Scope      = "MachineKey"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 3
    }

    It "Finishes the Data Protection backup before it deletes the machine-wide key" {
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-11111111-1111-1111-1111-111111111111.xml") -Value '<key id="11111111-1111-1111-1111-111111111111" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>'
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Get-AspNetLsaKeyFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Export-AspNetLsaKey { [PSCustomObject]@{ Fingerprint = "1111111111111111 (1024 bytes)" } }
        Mock Initialize-RestrictedDirectory { }
        Mock Add-RestrictedDirectory { New-Item -Path $Path -ItemType Directory | Out-Null }
        Mock Save-AspNetKeyJson { }
        Mock Save-AspNetKeyOperationId { }
        Mock Invoke-WithIisStopped { & $ScriptBlock }
        Mock Copy-Item { throw "There is not enough space on the disk." }
        Mock Clear-AspNetLsaKey { throw "must not delete the machine-wide key" }
        $params = @{
            Inventory     = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "DataProtection"; Identity = "LocalSystem"; StartupType = $null })
            Scope         = "All"
            BackupOldKeys = $true
            BackupPath    = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
            StatePath     = $TestDrive
            WarmUpPath    = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 1
        Should -Invoke Clear-AspNetLsaKey -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like "Reset failed: There is not enough space on the disk.*" }

        # A machine-wide key that appeared after the backup was taken is not deleted.
        Mock Copy-Item { }
        Mock Export-AspNetLsaKey { $null }
        $Script:fingerprints = [System.Collections.Generic.Queue[object]]::new([object[]]@($null, "2222222222222222 (1024 bytes)"))
        Mock Get-AspNetLsaKeyFingerprint { $Script:fingerprints.Dequeue() }
        $params.BackupPath = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
        Invoke-AspNetKeyReset @params | Should -Be 1
        Should -Invoke Clear-AspNetLsaKey -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like "Reset failed: The machine-wide key changed while IIS was stopping (before: none, now: 2222222222222222 (1024 bytes)). No key was deleted.*" }
    }

    It "Checks the key files again after IIS has stopped and deletes nothing if an unexpected one appeared" {
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-11111111-1111-1111-1111-111111111111.xml") -Value ('<key id="{0}" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>' -f "11111111-1111-1111-1111-111111111111")
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Get-AspNetLsaKeyFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Initialize-RestrictedDirectory { }
        Mock Save-AspNetKeyJson { }
        Mock Save-AspNetKeyOperationId { }
        Mock Clear-AspNetLsaKey { throw "must not delete the machine-wide key" }
        Mock Invoke-WithIisStopped {
            Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-text.xml") -Value '<key>important notes</key>'
            & $ScriptBlock
        }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "DataProtection"; Identity = "LocalSystem"; StartupType = $null })
            Scope      = "All"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 1
        Should -Invoke Clear-AspNetLsaKey -Times 0 -Exactly
        @(Get-ChildItem $Script:DataProtectionKeyFolder).Name | Sort-Object | Should -Be @("key-11111111-1111-1111-1111-111111111111.xml", "key-text.xml")
        Should -Invoke Write-Host -ParameterFilter { $Object -like "Reset failed: Files that are not complete Data Protection keys appeared*key-text.xml*No key was deleted.*" }
    }

    It "Stops a machine-wide key reset for an Exchange application listed as OtherDataProtection with explicit keys or another identity" {
        Mock Write-Host { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Show-Disclaimer { throw "must stop before the confirmation" }
        foreach ($item in @(
                [PSCustomObject]@{ Category = "OtherDataProtection"; IsExchange = $true; HasExplicitKeys = $true; Identity = "LocalSystem"; Is32Bit = $false; Site = "Default Web Site"; Application = "/ecp" },
                [PSCustomObject]@{ Category = "OtherDataProtection"; IsExchange = $true; HasExplicitKeys = $false; Identity = "ApplicationPoolIdentity"; Is32Bit = $false; Site = "Default Web Site"; Application = "/ecp" })) {
            $params = @{
                Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, $item)
                Scope      = "MachineKey"
                BackupPath = $TestDrive
                StatePath  = $TestDrive
                WarmUpPath = @("/owa/healthcheck.htm")
            }
            Invoke-AspNetKeyReset @params | Should -Be 3
        }

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like "1 application(s) have explicit keys in web.config*Default Web Site/ecp*" }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like "These Exchange applications do not run as LocalSystem*Default Web Site/ecp (identity ApplicationPoolIdentity)*" }
    }

    It "Stops for explicit keys of an Exchange Data Protection application" {
        Mock Write-Host { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Show-Disclaimer { throw "must stop before the confirmation" }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "DataProtection"; HasExplicitKeys = $true; Identity = "LocalSystem"; Is32Bit = $false; Site = "Default Web Site"; Application = "/ecp"; StartupType = $null })
            Scope      = "MachineKey"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 3
        Should -Invoke Write-Host -ParameterFilter { $Object -like "1 application(s) have explicit keys in web.config*Default Web Site/ecp*AutoGenerate,IsolateApps*" }
    }
}
Describe "Invoke-AspNetKeyRestore" {
    It "Does not repeat values from a rejected backup manifest" {
        $backup = Join-Path $TestDrive "backup"
        New-Item -Path $backup -ItemType Directory | Out-Null
        [PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            Complete     = $true
            CreatedUtc   = "SECRET-MARKER-1"
            Scope        = "SECRET-MARKER-2"
            MachineKey   = [PSCustomObject]@{ SecretName = "SECRET-MARKER-3"; Data = "AAAA"; Fingerprint = "x" }
        } | ConvertTo-Json | Set-Content -Path (Join-Path $backup "manifest.json")
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        $Script:shown = New-Object System.Collections.Generic.List[string]
        Mock Write-Host { $Script:shown.Add([string]$Object) }
        $message = $null
        try { Invoke-AspNetKeyRestore -Path $backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") } catch { $message = $_.Exception.Message }
        $message | Should -Match "unexpected value in MachineKey.SecretName"
        (($Script:shown -join "`n") + $message) | Should -Not -Match "SECRET-MARKER"
    }
}

Describe "Invoke-AspNetKeyRestore safety checks" {
    BeforeAll {
        $Script:restoreKey = '<key id="{0}" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>'
    }

    It "Checks the current key folder before it restores Data Protection keys" {
        $backup = Join-Path $TestDrive "backup-dp"
        New-Item -Path (Join-Path $backup "DataProtection-Keys") -ItemType Directory | Out-Null
        $keyFile = Join-Path $backup "DataProtection-Keys\key-11111111-1111-1111-1111-111111111111.xml"
        Set-Content -Path $keyFile -Value ($Script:restoreKey -f "11111111-1111-1111-1111-111111111111")
        [PSCustomObject]@{
            ComputerName        = $env:COMPUTERNAME
            Complete            = $true
            CreatedUtc          = "2026-12-12T00:00:00Z"
            Scope               = "DataProtection"
            MachineKey          = $null
            DataProtectionFiles = @([PSCustomObject]@{ Name = "key-11111111-1111-1111-1111-111111111111.xml"; Sha256 = (Get-FileHash $keyFile -Algorithm SHA256).Hash })
        } | ConvertTo-Json | Set-Content -Path (Join-Path $backup "manifest.json")
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        Mock Write-Host { }
        Mock Get-DataProtectionBlocker { "The Data Protection key folder contains XML files that are not named like key files" }
        Mock Invoke-WithIisStopped { throw "must not stop IIS" }
        Mock Save-AspNetKeyJson { throw "must not write a record" }
        Invoke-AspNetKeyRestore -Path $backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") | Should -Be 3
        Should -Invoke Write-Host -ParameterFilter { $Object -eq "Nothing was restored." }
    }

    It "Rejects backup files that Data Protection could not load as a key ring, although their hashes match" {
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        Mock Write-Host { }
        Mock Invoke-WithIisStopped { throw "must not stop IIS" }
        $cases = @(
            @{ Files = @{ "key-11111111-1111-1111-1111-111111111111.xml" = "<notes>text</notes>" }; Expected = "*not complete Data Protection keys or revocations that can be read: key-11111111-1111-1111-1111-111111111111.xml*Nothing was restored." },
            @{ Files = @{ "key-11111111-1111-1111-1111-111111111111.xml" = '<key id="44444444'; }; Expected = "*not complete Data Protection keys or revocations*Nothing was restored." },
            @{ Files = @{ "key-11111111-1111-1111-1111-111111111111.xml" = '<key id="11111111-1111-1111-1111-111111111111" version="1" />' }; Expected = "*not complete Data Protection keys*(no valid creationDate)*Nothing was restored." },
            @{ Files = @{ "key-11111111-1111-1111-1111-111111111111.xml" = ($Script:restoreKey -f "11111111-1111-1111-1111-111111111111"); "key-22222222-2222-2222-2222-222222222222.xml" = ($Script:restoreKey -f "11111111-1111-1111-1111-111111111111") }; Expected = "*same Data Protection key id in more than one file (11111111-1111-1111-1111-111111111111)*" }
        )
        foreach ($case in $cases) {
            $backup = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
            New-Item -Path (Join-Path $backup "DataProtection-Keys") -ItemType Directory | Out-Null
            $entries = foreach ($name in $case.Files.Keys) {
                $file = Join-Path $backup "DataProtection-Keys\$name"
                Set-Content -Path $file -Value $case.Files[$name]
                [PSCustomObject]@{ Name = $name; Sha256 = (Get-FileHash $file -Algorithm SHA256).Hash }
            }
            [PSCustomObject]@{ ComputerName = $env:COMPUTERNAME; Complete = $true; CreatedUtc = "2026-12-12T00:00:00Z"; Scope = "DataProtection"; MachineKey = $null; DataProtectionFiles = @($entries) } |
                ConvertTo-Json | Set-Content -Path (Join-Path $backup "manifest.json")
            { Invoke-AspNetKeyRestore -Path $backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") } | Should -Throw $case.Expected
        }
    }
}

Describe "Test-TrustedParentFolder" {
    It "Rejects a path below a folder that other accounts can change" {
        $parent = Join-Path $TestDrive "parent"
        Add-SecuredDirectory -Path $parent
        try {
            Test-TrustedParentFolder -Path (Join-Path $parent "State") | Should -BeTrue

            # BUILTIN\Users may modify the parent, so they could rename or replace the State folder.
            icacls.exe $parent /grant "*S-1-5-32-545:(M)" | Out-Null
            Test-TrustedParentFolder -Path (Join-Path $parent "State") | Should -BeFalse
            Get-UntrustedFolderMessage -Path (Join-Path $parent "State") | Should -BeLike "*a folder above it*"
        } finally {
            icacls.exe $parent /grant "*$([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value):(OI)(CI)F" | Out-Null
        }
    }

    It "Checks an existing folder again before it is used" {
        $existing = Join-Path $TestDrive "existing"
        New-Item -Path $existing -ItemType Directory | Out-Null
        { Initialize-RestrictedDirectory -Path $existing } | Should -Throw "*can be accessed by accounts other than SYSTEM and Administrators*"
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

Describe "Test-ExchangeServerSeBuild" {
    It "Accepts Exchange Server SE builds" {
        Test-ExchangeServerSeBuild -Build "15.02.2562.017" | Should -BeTrue
        Test-ExchangeServerSeBuild -Build "15.02.2956.006" | Should -BeTrue
    }

    It "Rejects Exchange 2019, Exchange 2016 and unreadable builds" {
        Test-ExchangeServerSeBuild -Build "15.02.1748.010" | Should -BeFalse
        Test-ExchangeServerSeBuild -Build "15.01.2507.039" | Should -BeFalse
        Test-ExchangeServerSeBuild -Build "" | Should -BeFalse
        Test-ExchangeServerSeBuild -Build "unknown" | Should -BeFalse
    }
}

Describe "Get-ExchangeServerRole" {
    It "Returns only the role keys" {
        New-Item -Path "TestRegistry:\v15\MailboxRole" -Force | Out-Null
        New-Item -Path "TestRegistry:\v15\AdminToolsRole" -Force | Out-Null
        New-Item -Path "TestRegistry:\v15\Setup" -Force | Out-Null
        $roles = Get-ExchangeServerRole -Path "TestRegistry:\v15"
        $roles | Should -Contain "MailboxRole"
        $roles | Should -Contain "AdminToolsRole"
        $roles | Should -Not -Contain "Setup"
    }

    It "Throws when the registry key cannot be read, instead of returning no roles" {
        Mock Get-ChildItem { Write-Error "Requested registry access is not allowed." }
        { Get-ExchangeServerRole -Path "TestRegistry:\v15" } | Should -Throw "*not allowed*"
    }
}

Describe "LoopbackRequestV2" {
    BeforeAll {
        Add-LoopbackRequestType
    }

    It "Refuses a request to a non-loopback address" {
        { [CssExchange.AspNetKeys.LoopbackRequestV2]::GetStatusCode("https://example.com/", 1000, 0) } |
            Should -Throw "*loopback*"
    }

    It "Returns the status code of a redirect without following it, also with an explicit SSL 3.0 and TLS 1.0 setting" {
        $listener = $null
        for ($attempt = 0; $null -eq $listener -and $attempt -lt 10; $attempt++) {
            $port = Get-Random -Minimum 49152 -Maximum 65000
            $candidate = New-Object System.Net.HttpListener
            $candidate.Prefixes.Add("http://localhost:$port/")
            try {
                $candidate.Start()
                $listener = $candidate
            } catch {
                $candidate.Close()
            }
        }
        $listener | Should -Not -BeNullOrEmpty
        $server = [PowerShell]::Create().AddScript({
                param($Listener)
                for ($i = 0; $i -lt 2; $i++) {
                    $context = $Listener.GetContext()
                    $context.Response.StatusCode = 302
                    $context.Response.RedirectLocation = "http://localhost:1/"
                    $context.Response.Close()
                }
            }).AddArgument($listener)
        $handle = $server.BeginInvoke()
        try {
            [CssExchange.AspNetKeys.LoopbackRequestV2]::GetStatusCode("http://localhost:$port/", 10000, 0) | Should -Be 302
            # 48 + 192 = SSL 3.0 and TLS 1.0, the Windows PowerShell 5.1 default without the .NET strong crypto settings.
            [CssExchange.AspNetKeys.LoopbackRequestV2]::GetStatusCode("http://localhost:$port/", 10000, 240) | Should -Be 302
            $handle.AsyncWaitHandle.WaitOne(10000) | Should -BeTrue
        } finally {
            $listener.Stop()
            $server.Dispose()
        }
    }
}

Describe "Add-SecuredDirectory" {
    It "Fails when a folder above the new folder can be changed by other accounts after it was created" {
        Mock Test-TrustedParentFolder { $false }
        # Access for the current user, so that the test drive can be removed without elevation.
        Mock Get-RestrictedSecurity {
            $security = New-Object System.Security.AccessControl.DirectorySecurity
            $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule([System.Security.Principal.WindowsIdentity]::GetCurrent().User, "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")))
            $security
        }
        { Add-SecuredDirectory -Path (Join-Path $TestDrive "created") } | Should -Throw "*may have been created by another account*"
    }
}

Describe "Invoke-AspNetKeyRestore order" {
    It "Does not import the machine-wide key when the Data Protection files cannot be restored" {
        $key = '<key id="11111111-1111-1111-1111-111111111111" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>'
        $backup = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
        New-Item -Path (Join-Path $backup "DataProtection-Keys") -ItemType Directory | Out-Null
        $file = Join-Path $backup "DataProtection-Keys\key-11111111-1111-1111-1111-111111111111.xml"
        Set-Content -Path $file -Value $key
        [PSCustomObject]@{
            ComputerName        = $env:COMPUTERNAME
            Complete            = $true
            CreatedUtc          = "2026-12-12T00:00:00Z"
            Scope               = "All"
            MachineKey          = [PSCustomObject]@{ SecretName = $Script:AspNetLsaSecretName; Data = "AAAA"; Fingerprint = "1111111111111111 (1024 bytes)" }
            DataProtectionFiles = @([PSCustomObject]@{ Name = "key-11111111-1111-1111-1111-111111111111.xml"; Sha256 = (Get-FileHash $file -Algorithm SHA256).Hash })
        } | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $backup "manifest.json")
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        Mock Write-Host { }
        Mock Get-AspNetLsaBackupFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Get-DataProtectionBlocker { }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Initialize-RestrictedDirectory { }
        Mock Save-AspNetKeyJson { }
        Mock Save-AspNetKeyOperationId { }
        Mock Invoke-WithIisStopped { & $ScriptBlock }
        Mock Copy-Item { throw "There is not enough space on the disk." }
        Mock Import-AspNetLsaKey { throw "must not import the machine-wide key" }
        Invoke-AspNetKeyRestore -Path $backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") | Should -Be 1
        Should -Invoke Import-AspNetLsaKey -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like "Restore failed: Restoring the Data Protection keys failed, and the Data Protection keys were put back as they were before the restore*" }
    }
}

Describe "Get-IisServiceStateTextSafe" {
    It "Returns a text instead of an error when the service state cannot be read" {
        Mock Get-IisServiceStateText { throw "The RPC server is unavailable." }
        Get-IisServiceStateTextSafe | Should -Be "state unknown"
    }
}

Describe "Invoke-AspNetKeyRestore machine-wide key failure" {
    It "Puts the Data Protection keys back when the machine-wide key cannot be imported" {
        $backup = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
        New-Item -Path (Join-Path $backup "DataProtection-Keys") -ItemType Directory | Out-Null
        $file = Join-Path $backup "DataProtection-Keys\key-22222222-2222-2222-2222-222222222222.xml"
        Set-Content -Path $file -Value ('<key id="{0}" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>' -f "22222222-2222-2222-2222-222222222222")
        [PSCustomObject]@{
            ComputerName        = $env:COMPUTERNAME
            Complete            = $true
            CreatedUtc          = "2026-12-12T00:00:00Z"
            Scope               = "All"
            MachineKey          = [PSCustomObject]@{ SecretName = $Script:AspNetLsaSecretName; Data = "AAAA"; Fingerprint = "1111111111111111 (1024 bytes)" }
            DataProtectionFiles = @([PSCustomObject]@{ Name = "key-22222222-2222-2222-2222-222222222222.xml"; Sha256 = (Get-FileHash $file -Algorithm SHA256).Hash })
        } | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $backup "manifest.json")
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-33333333-3333-3333-3333-333333333333.xml") -Value ('<key id="{0}" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>' -f "33333333-3333-3333-3333-333333333333")
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        Mock Write-Host { }
        Mock Get-AspNetLsaBackupFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Get-DataProtectionBlocker { }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Initialize-RestrictedDirectory { }
        Mock Save-AspNetKeyJson { }
        Mock Save-AspNetKeyOperationId { }
        Mock Invoke-WithIisStopped { & $ScriptBlock }
        Mock Import-AspNetLsaKey { throw "LsaStorePrivateData failed" }
        Invoke-AspNetKeyRestore -Path $backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") | Should -Be 1
        @(Get-ChildItem $Script:DataProtectionKeyFolder).Name | Should -Be @("key-33333333-3333-3333-3333-333333333333.xml")
        Should -Invoke Write-Host -ParameterFilter { $Object -like "Restore failed: Restoring the machine-wide key failed, and the Data Protection keys were put back as they were before the restore: *" }

        # A rollback that cannot remove the restored file says so instead of reporting the old state.
        $original = Get-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-33333333-3333-3333-3333-333333333333.xml") -Raw
        Remove-Item -Path (Join-Path $Script:DataProtectionKeyFolder "*") -Force
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-33333333-3333-3333-3333-333333333333.xml") -Value $original -NoNewline
        Mock Remove-Item { throw "Access is denied." } -ParameterFilter { $LiteralPath -like "*key-22222222-2222-2222-2222-222222222222.xml" }
        Invoke-AspNetKeyRestore -Path $backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") | Should -Be 1
        Should -Invoke Write-Host -ParameterFilter { $Object -like "Restore failed: Restoring the machine-wide key failed, and the Data Protection key folder could NOT be put back completely (restored file '*key-22222222-2222-2222-2222-222222222222.xml' is still active)*" }
    }
}

Describe "Invoke-AspNetKeyRestore incomplete backup and output failure" {
    BeforeEach {
        $Script:backup = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
        New-Item -Path (Join-Path $Script:backup "DataProtection-Keys") -ItemType Directory | Out-Null
        $file = Join-Path $Script:backup "DataProtection-Keys\key-22222222-2222-2222-2222-222222222222.xml"
        Set-Content -Path $file -Value ('<key id="{0}" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>' -f "22222222-2222-2222-2222-222222222222")
        $Script:manifest = [ordered]@{
            ComputerName        = $env:COMPUTERNAME
            CreatedUtc          = "2026-12-12T00:00:00Z"
            Scope               = "All"
            Complete            = $true
            MachineKey          = [PSCustomObject]@{ SecretName = $Script:AspNetLsaSecretName; Data = "AAAA"; Fingerprint = "1111111111111111 (1024 bytes)" }
            DataProtectionFiles = @([PSCustomObject]@{ Name = "key-22222222-2222-2222-2222-222222222222.xml"; Sha256 = (Get-FileHash $file -Algorithm SHA256).Hash })
        }
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-33333333-3333-3333-3333-333333333333.xml") -Value ('<key id="{0}" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>' -f "33333333-3333-3333-3333-333333333333")
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        Mock Write-Host { }
        Mock Get-AspNetLsaBackupFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Get-DataProtectionBlocker { }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Initialize-RestrictedDirectory { }
        Mock Save-AspNetKeyJson { }
        Mock Save-AspNetKeyOperationId { }
        Mock Invoke-WithIisStopped { & $ScriptBlock }
        Mock Import-AspNetLsaKey { throw "must not import the machine-wide key" }
    }

    It "Refuses a backup that the reset did not complete" {
        $Script:manifest.Complete = $false
        $Script:manifest | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $Script:backup "manifest.json")
        { Invoke-AspNetKeyRestore -Path $Script:backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") } | Should -Throw "This backup is incomplete*Nothing was restored."
        Should -Invoke Invoke-WithIisStopped -Times 0 -Exactly
    }

    It "Rolls the Data Protection files back when the output after the copy fails" {
        $Script:manifest | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $Script:backup "manifest.json")
        Mock Write-Host { throw "There is not enough space on the disk." } -ParameterFilter { $Object -like "Restored *Data Protection key file(s)." }
        Invoke-AspNetKeyRestore -Path $Script:backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") | Should -Be 1
        Should -Invoke Import-AspNetLsaKey -Times 0 -Exactly
        @(Get-ChildItem $Script:DataProtectionKeyFolder).Name | Should -Be @("key-33333333-3333-3333-3333-333333333333.xml")
    }
}

Describe "Invoke-AspNetKeyReset verification" {
    BeforeEach {
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        $Script:savedState = $null
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Initialize-RestrictedDirectory { }
        Mock Save-AspNetKeyOperationId { }
        Mock Save-AspNetKeyJson { $Script:savedState = $InputObject }
        Mock Invoke-WithIisStopped { & $ScriptBlock }
        Mock Clear-AspNetLsaKey { }
        Mock Invoke-IisWarmUp { }
        Mock Confirm-NoStaleW3wpProcess { }
        Mock Invoke-AppPoolRecycle { }
    }

    It "Returns <ExitCode> and records Completed = <Completed> when <Case>" -TestCases @(
        @{ Case = "both stores are replaced"; After = "2222"; Stable = "2222"; KeyState = "new"; ExitCode = 0; Completed = $true }
        @{ Case = "no new machine-wide key is created"; After = $null; Stable = $null; KeyState = "new"; ExitCode = 1; Completed = $false }
        @{ Case = "the machine-wide key did not change"; After = "1111"; Stable = "1111"; KeyState = "new"; ExitCode = 1; Completed = $false }
        @{ Case = "the machine-wide key changes after the recycle"; After = "2222"; Stable = "3333"; KeyState = "new"; ExitCode = 1; Completed = $false }
        @{ Case = "a key file cannot be read"; After = "2222"; Stable = "2222"; KeyState = "unreadable"; ExitCode = 1; Completed = $false }
        @{ Case = "an old Data Protection key is present again"; After = "2222"; Stable = "2222"; KeyState = "old"; ExitCode = 1; Completed = $false }
        @{ Case = "the new Data Protection key is pending"; After = "2222"; Stable = "2222"; KeyState = "pending"; ExitCode = 2; Completed = $true }
    ) {
        param($Case, $After, $Stable, $KeyState, $ExitCode, $Completed)
        $Script:fingerprints = [System.Collections.Generic.Queue[object]]::new([object[]]@("1111", "1111", $Stable))
        Mock Get-AspNetLsaKeyFingerprint { $Script:fingerprints.Dequeue() }
        $Script:after = $After
        Mock Wait-AspNetLsaKey { $Script:after }
        $Script:keyState = switch ($KeyState) {
            "new" { [PSCustomObject]@{ Unreadable = @(); Old = @(); New = @([PSCustomObject]@{ Id = "44444444-4444-4444-4444-444444444444" }) } }
            "unreadable" { [PSCustomObject]@{ Unreadable = @([PSCustomObject]@{ Name = "key-x.xml" }); Old = @(); New = @() } }
            "old" { [PSCustomObject]@{ Unreadable = @(); Old = @([PSCustomObject]@{ Id = "11111111-1111-1111-1111-111111111111" }); New = @() } }
            "pending" { [PSCustomObject]@{ Unreadable = @(); Old = @(); New = @() } }
        }
        Mock Get-DataProtectionKeyResetState { $Script:keyState }
        $params = @{
            Inventory  = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "DataProtection"; Identity = "LocalSystem"; StartupType = $null })
            Scope      = "All"
            BackupPath = $TestDrive
            StatePath  = $TestDrive
            WarmUpPath = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be $ExitCode
        $Script:savedState.Completed | Should -Be $Completed
        $Script:savedState.OldFingerprint | Should -Be "1111"
        $Script:savedState.NewFingerprint | Should -Be $After
    }
}

Describe "Invoke-AspNetKeyRestore key folder check after IIS has stopped" {
    It "Moves and restores nothing if a file that is not a key appeared in the key folder" {
        $key = '<key id="{0}" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>'
        $backup = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
        New-Item -Path (Join-Path $backup "DataProtection-Keys") -ItemType Directory | Out-Null
        $file = Join-Path $backup "DataProtection-Keys\key-22222222-2222-2222-2222-222222222222.xml"
        Set-Content -Path $file -Value ($key -f "22222222-2222-2222-2222-222222222222")
        [PSCustomObject]@{
            ComputerName        = $env:COMPUTERNAME
            CreatedUtc          = "2026-12-12T00:00:00Z"
            Scope               = "DataProtection"
            Complete            = $true
            DataProtectionFiles = @([PSCustomObject]@{ Name = "key-22222222-2222-2222-2222-222222222222.xml"; Sha256 = (Get-FileHash $file -Algorithm SHA256).Hash })
        } | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $backup "manifest.json")
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-33333333-3333-3333-3333-333333333333.xml") -Value ($key -f "33333333-3333-3333-3333-333333333333")
        Mock Test-TrustedFolderTree { $true }
        Mock Test-IisRunning { $true }
        Mock Write-Host { }
        Mock Get-DataProtectionBlocker { }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Initialize-RestrictedDirectory { }
        Mock Save-AspNetKeyJson { }
        Mock Save-AspNetKeyOperationId { }
        Mock Invoke-WithIisStopped {
            Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-text.xml") -Value '<key>important notes</key>'
            & $ScriptBlock
        }
        Mock Copy-Item { throw "must not restore anything" }
        Invoke-AspNetKeyRestore -Path $backup -StatePath $TestDrive -WarmUpPath @("/owa/healthcheck.htm") | Should -Be 1
        @(Get-ChildItem $Script:DataProtectionKeyFolder).Name | Sort-Object | Should -Be @("key-33333333-3333-3333-3333-333333333333.xml", "key-text.xml")
        Should -Invoke Copy-Item -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like "*Files that are not complete Data Protection keys appeared*key-text.xml*Nothing was restored.*" }
    }
}

Describe "Test-TrustedFolderTree links" {
    It "Rejects a folder tree that contains a link" {
        $tree = Join-Path $TestDrive ("tree-" + [guid]::NewGuid())
        New-Item -Path (Join-Path $tree "target") -ItemType Directory | Out-Null
        Mock Test-TrustedParentFolder { $true }
        Mock Test-RestrictedAccess { $true }
        Test-TrustedFolderTree -Path $tree | Should -BeTrue
        New-Item -Path (Join-Path $tree "DataProtection-Keys") -ItemType Junction -Value (Join-Path $tree "target") | Out-Null
        Test-TrustedFolderTree -Path $tree | Should -BeFalse
    }
}

Describe "Get-DataProtectionKeyRecord secret structure and types" {
    BeforeAll {
        $Script:dp = "Microsoft.AspNetCore.DataProtection"
        $Script:dpapi = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection, Version=2.1.1.0"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret>'
        function Get-TestRecord {
            param([string]$Secret, [string]$Deserializer = "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection")
            $file = Join-Path $TestDrive ("key-" + [guid]::NewGuid() + ".xml")
            Set-Content -Path $file -Value ('<key id="66666666-6666-6666-6666-666666666666" version="1"><creationDate>2026-12-11T17:35:32Z</creationDate><activationDate>2026-12-11T17:35:32Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="{0}"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" />{1}</descriptor></descriptor></key>' -f $Deserializer, $Secret)
            Get-DataProtectionKeyRecord -File (Get-Item $file)
        }
    }

    It "Accepts <Case>" -TestCases @(
        @{ Case = "a DPAPI secret with any assembly version"; Secret = "dpapi" }
        @{ Case = "a master key"; Secret = '<masterKey xmlns:p4="http://schemas.asp.net/2015/03/dataProtection" p4:requiresEncryption="true"><value>AAAA</value></masterKey>' }
        @{ Case = "an EncryptedXml secret"; Secret = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.EncryptedXmlDecryptor, Microsoft.AspNetCore.DataProtection"><EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#"><CipherData><CipherValue>AAAA</CipherValue></CipherData></EncryptedData></encryptedSecret>' }
    ) {
        param($Case, $Secret)
        if ($Secret -eq "dpapi") { $Secret = $Script:dpapi }
        (Get-TestRecord -Secret $Secret).Usable | Should -BeTrue
    }

    It "Does not accept <Case>" -TestCases @(
        @{ Case = "a value in the Data Protection namespace"; Secret = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey><value>AAAA</value></encryptedKey></encryptedSecret>' }
        @{ Case = "a value that is not a direct child"; Secret = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><x><value>AAAA</value></x></encryptedKey></encryptedSecret>' }
        @{ Case = "a namespace that differs in case"; Secret = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/DataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret>' }
        @{ Case = "a decryptor in another assembly"; Secret = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Missing.Assembly"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret>' }
        @{ Case = "a decryptor type that differs in case"; Secret = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DPAPIXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret>' }
        @{ Case = "a descriptor type in another assembly"; Secret = "dpapi"; Deserializer = "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Missing.Assembly" }
        @{ Case = "a descriptor type that differs in case"; Secret = "dpapi"; Deserializer = "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeSerializer, Microsoft.AspNetCore.DataProtection" }
        @{ Case = "a decryptor with a malformed assembly version"; Secret = '<encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection, Version=not-a-version"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret>' }
        @{ Case = "a descriptor type with a malformed assembly version"; Secret = "dpapi"; Deserializer = "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection, Version=not-a-version" }
    ) {
        param($Case, $Secret, $Deserializer)
        if ($Secret -eq "dpapi") { $Secret = $Script:dpapi }
        $params = @{ Secret = $Secret }
        if ($Deserializer) { $params.Deserializer = $Deserializer }
        $record = Get-TestRecord @params
        $record.Usable | Should -BeFalse
        $record.Reason | Should -Be "incomplete key record"
    }
}

Describe "Invoke-AspNetKeyReset duplicate key ids with a backup" {
    It "Deletes nothing when two key files have the same key id" {
        $Script:DataProtectionKeyFolder = Join-Path $TestDrive ("keys-" + [guid]::NewGuid())
        New-Item -Path $Script:DataProtectionKeyFolder -ItemType Directory | Out-Null
        $key = '<key id="11111111-1111-1111-1111-111111111111" version="1"><creationDate>2026-12-01T00:00:00Z</creationDate><activationDate>2026-12-01T00:00:00Z</activationDate><expirationDate>2099-01-01T00:00:00Z</expirationDate><descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection"><descriptor><encryption algorithm="AES_256_CBC" /><validation algorithm="HMACSHA256" /><encryptedSecret xmlns="http://schemas.asp.net/2015/03/dataProtection" decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.DpapiXmlDecryptor, Microsoft.AspNetCore.DataProtection"><encryptedKey xmlns=""><value>AAAA</value></encryptedKey></encryptedSecret></descriptor></descriptor></key>'
        Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-11111111-1111-1111-1111-111111111111.xml") -Value $key
        Mock Write-Host { }
        Mock Write-Warning { }
        Mock Write-ManagedAvailabilityState { }
        Mock Test-IisRunning { $true }
        Mock Get-UntrustedFolderMessage { }
        Mock Test-DataProtectionRegistryKeyStore { $false }
        Mock Test-IisWarmUpAvailable { $true }
        Mock Show-Disclaimer { }
        Mock Get-AspNetLsaKeyFingerprint { "1111111111111111 (1024 bytes)" }
        Mock Export-AspNetLsaKey { [PSCustomObject]@{ Fingerprint = "1111111111111111 (1024 bytes)" } }
        Mock Initialize-RestrictedDirectory { }
        Mock Add-RestrictedDirectory { New-Item -Path $Path -ItemType Directory | Out-Null }
        Mock Save-AspNetKeyJson { }
        Mock Save-AspNetKeyOperationId { }
        Mock Clear-AspNetLsaKey { throw "must not delete the machine-wide key" }
        Mock Invoke-WithIisStopped {
            Set-Content -Path (Join-Path $Script:DataProtectionKeyFolder "key-copy.xml") -Value $key
            & $ScriptBlock
        }
        $params = @{
            Inventory     = @([PSCustomObject]@{ Category = "MachineKeyLsa" }, [PSCustomObject]@{ Category = "DataProtection"; Identity = "LocalSystem"; StartupType = $null })
            Scope         = "All"
            BackupOldKeys = $true
            BackupPath    = Join-Path $TestDrive ("backup-" + [guid]::NewGuid())
            StatePath     = $TestDrive
            WarmUpPath    = @("/owa/healthcheck.htm")
        }
        Invoke-AspNetKeyReset @params | Should -Be 1
        Should -Invoke Clear-AspNetLsaKey -Times 0 -Exactly
        @(Get-ChildItem $Script:DataProtectionKeyFolder).Count | Should -Be 2
        Should -Invoke Write-Host -ParameterFilter { $Object -like "Reset failed: The key folder contains the same Data Protection key id in more than one file*No key was deleted.*" }
    }
}
