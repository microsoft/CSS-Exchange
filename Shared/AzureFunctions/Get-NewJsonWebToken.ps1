# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

. $PSScriptRoot\..\Invoke-CatchActionError.ps1

function Get-NewJsonWebToken {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$CertificateThumbprint,

        [ValidateSet("CurrentUser", "LocalMachine")]
        [Parameter(Mandatory = $false)]
        [string]$CertificateStore = "CurrentUser",

        [Parameter(Mandatory = $false)]
        [string]$Issuer,

        [Parameter(Mandatory = $false)]
        [string]$Audience,

        [Parameter(Mandatory = $false)]
        [string]$Subject,

        [Parameter(Mandatory = $false)]
        [int]$TokenLifetimeInSeconds = 3600,

        [ValidateSet("RS256", "RS384", "RS512")]
        [Parameter(Mandatory = $false)]
        [string]$SigningAlgorithm = "RS256",

        [Parameter(Mandatory = $false)]
        [ScriptBlock]$CatchActionFunction
    )

    <#
        Shared function to create a signed Json Web Token (JWT) by using a certificate.
        It is also possible to use a secret key to sign the token, but that is not supported in this function.
        The function returns the token as a string if successful, otherwise it returns $null.
        https://www.rfc-editor.org/rfc/rfc7519
        https://learn.microsoft.com/azure/active-directory/develop/active-directory-certificate-credentials
        https://learn.microsoft.com/azure/active-directory/develop/v2-oauth2-client-creds-grant-flow
    #>

    begin {
        Write-Verbose "Calling $($MyInvocation.MyCommand)"
        $token = $null
        $privateKey = $null
    }
    process {
        try {
            $certificatePath = "Cert:\$CertificateStore\My\$($CertificateThumbprint.Trim())"
            [System.Security.Cryptography.X509Certificates.X509Certificate2]$certificate = Get-Item -LiteralPath $certificatePath -ErrorAction Stop
            if ($null -eq $certificate) {
                throw "Certificate $CertificateThumbprint was not found in $CertificateStore\My."
            }
            if (-not $certificate.HasPrivateKey) {
                throw "Certificate $CertificateThumbprint in $CertificateStore\My does not have a private key."
            }
            $privateKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
            if ($null -eq $privateKey) {
                throw "Certificate $CertificateThumbprint does not provide an RSA private key for $SigningAlgorithm."
            }
            $x5t = [Convert]::ToBase64String($certificate.GetCertHash()).TrimEnd("=").Replace("+", "-").Replace("/", "_")
            $header = [ordered]@{ alg = $SigningAlgorithm; typ = "JWT"; x5t = $x5t }
            $payload = @{
                iat = [Math]::Round((Get-Date).ToUniversalTime().Subtract((Get-Date -Date "01/01/1970")).TotalSeconds)
                exp = [Math]::Round((Get-Date).ToUniversalTime().Subtract((Get-Date -Date "01/01/1970")).TotalSeconds) + $TokenLifetimeInSeconds
            }
            if (-not [string]::IsNullOrEmpty($Issuer)) { $payload.Add("iss", $Issuer) }
            if (-not [string]::IsNullOrEmpty($Audience)) { $payload.Add("aud", $Audience) }
            if (-not [string]::IsNullOrEmpty($Subject)) { $payload.Add("sub", $Subject) }
            $headerJson = $header | ConvertTo-Json -Compress
            $payloadJson = $payload | ConvertTo-Json -Compress
            $headerBase64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($headerJson)).TrimEnd("=").Replace("+", "-").Replace("/", "_")
            $payloadBase64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($payloadJson)).TrimEnd("=").Replace("+", "-").Replace("/", "_")
            $signatureInput = [System.Text.Encoding]::ASCII.GetBytes("$headerBase64.$payloadBase64")
            $hashAlgorithm = switch ($SigningAlgorithm) {
                "RS384" { [Security.Cryptography.HashAlgorithmName]::SHA384 }
                "RS512" { [Security.Cryptography.HashAlgorithmName]::SHA512 }
                default { [Security.Cryptography.HashAlgorithmName]::SHA256 }
            }
            $signature = $privateKey.SignData($signatureInput, $hashAlgorithm, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $signatureBase64 = [Convert]::ToBase64String($signature).TrimEnd("=").Replace("+", "-").Replace("/", "_")
            $token = "$headerBase64.$payloadBase64.$signatureBase64"
        } catch {
            Write-Warning "Unable to sign a JWT with certificate $CertificateThumbprint in $CertificateStore\My. $($_.Exception.Message)"
            Invoke-CatchActionError -CatchActionFunction $CatchActionFunction
        } finally {
            if ($null -ne $privateKey) {
                $privateKey.Dispose()
            }
        }
    }
    end {
        return $token
    }
}
