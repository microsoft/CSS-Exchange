# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

[CmdletBinding()]
param()

BeforeAll {
    . $PSScriptRoot\..\AzureFunctions\Get-NewJsonWebToken.ps1

    $Script:rsa = [System.Security.Cryptography.RSA]::Create(2048)
    for ($index = 0; $index -lt 64; $index++) {
        $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            "CN=FreeBusy-Graph-Test-$index",
            $Script:rsa,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $certificate = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-1), [DateTimeOffset]::UtcNow.AddDays(1))
        if ([Convert]::ToBase64String($certificate.GetCertHash()).Contains("+")) {
            $Script:certificate = $certificate
            break
        }
        $certificate.Dispose()
    }
    if ($null -eq $Script:certificate) {
        throw "Unable to generate an in-memory test certificate with a Base64 plus character."
    }
    $Script:publicCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Script:certificate.RawData)
}

AfterAll {
    if ($null -ne $Script:certificate) {
        $Script:certificate.Dispose()
    }
    $Script:rsa.Dispose()
    $Script:publicCertificate.Dispose()
}

Describe "Certificate-based OAuth client assertions" {
    BeforeEach {
        Mock Get-Item { $Script:certificate }
    }

    It "base64url-encodes the certificate thumbprint and signs a verifiable assertion" {
        $token = Get-NewJsonWebToken -CertificateThumbprint $Script:certificate.Thumbprint -CertificateStore "LocalMachine" `
            -Issuer "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" -Subject "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" `
            -Audience "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token"
        $parts = $token.Split(".")
        $headerBytes = [Convert]::FromBase64String($parts[0].Replace("-", "+").Replace("_", "/").PadRight([int]([Math]::Ceiling($parts[0].Length / 4) * 4), "="))
        $header = [System.Text.Encoding]::UTF8.GetString($headerBytes) | ConvertFrom-Json
        $expectedThumbprint = [Convert]::ToBase64String($Script:certificate.GetCertHash()).TrimEnd("=").Replace("+", "-").Replace("/", "_")

        $header.x5t | Should -BeExactly $expectedThumbprint
        $header.x5t | Should -Not -Match "[+/=]"
        Should -Invoke Get-Item -Times 1 -ParameterFilter { $LiteralPath -eq "Cert:\LocalMachine\My\$($Script:certificate.Thumbprint)" }

        $signature = [Convert]::FromBase64String($parts[2].Replace("-", "+").Replace("_", "/").PadRight([int]([Math]::Ceiling($parts[2].Length / 4) * 4), "="))
        $signedData = [System.Text.Encoding]::ASCII.GetBytes("$($parts[0]).$($parts[1])")
        $Script:rsa.VerifyData(
            $signedData,
            $signature,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        ) | Should -BeTrue
    }

    It "preserves missing-certificate errors without returning an assertion" {
        Mock Get-Item { throw "Certificate was not found in the selected store" }
        $failures = New-Object 'System.Collections.Generic.List[string]'
        $callback = { $failures.Add($Error[0].Exception.Message) }
        $token = Get-NewJsonWebToken -CertificateThumbprint $Script:certificate.Thumbprint -CertificateStore "LocalMachine" `
            -CatchActionFunction $callback -WarningAction SilentlyContinue

        $token | Should -BeNullOrEmpty
        $failures.Count | Should -Be 1
        $failures[0] | Should -Match "not found"
    }

    It "preserves supported signing algorithm <Algorithm>" -ForEach @(
        @{ Algorithm = "RS384"; Hash = [System.Security.Cryptography.HashAlgorithmName]::SHA384 }
        @{ Algorithm = "RS512"; Hash = [System.Security.Cryptography.HashAlgorithmName]::SHA512 }
    ) {
        $token = Get-NewJsonWebToken -CertificateThumbprint $Script:certificate.Thumbprint -SigningAlgorithm $Algorithm
        $parts = $token.Split(".")
        $signature = [Convert]::FromBase64String($parts[2].Replace("-", "+").Replace("_", "/").PadRight([int]([Math]::Ceiling($parts[2].Length / 4) * 4), "="))
        $inputBytes = [System.Text.Encoding]::ASCII.GetBytes("$($parts[0]).$($parts[1])")

        $Script:rsa.VerifyData($inputBytes, $signature, $Hash, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1) |
            Should -BeTrue
    }

    It "reports a certificate without a private key instead of silently returning null" {
        Mock Get-Item { $Script:publicCertificate }
        $failures = New-Object 'System.Collections.Generic.List[string]'
        $token = Get-NewJsonWebToken -CertificateThumbprint $Script:certificate.Thumbprint -CertificateStore "LocalMachine" `
            -CatchActionFunction { $failures.Add($Error[0].Exception.Message) } -WarningAction SilentlyContinue

        $token | Should -BeNullOrEmpty
        $failures[0] | Should -Match "does not have a private key"
    }

    It "does not return a previous successful assertion after a subsequent read failure" {
        $first = Get-NewJsonWebToken -CertificateThumbprint $Script:certificate.Thumbprint
        $first | Should -Not -BeNullOrEmpty
        Mock Get-Item { throw "Private key access denied" }
        $second = Get-NewJsonWebToken -CertificateThumbprint $Script:certificate.Thumbprint -WarningAction SilentlyContinue

        $second | Should -BeNullOrEmpty
    }
}
