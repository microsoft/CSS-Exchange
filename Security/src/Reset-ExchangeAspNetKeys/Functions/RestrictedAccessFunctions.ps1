# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.DESCRIPTION
    Returns a security descriptor that grants Full Control to SYSTEM and Administrators only, without inheritance.
#>
function Get-RestrictedSecurity {
    [CmdletBinding()]
    param(
        [switch]$Directory
    )

    if ($Directory) {
        $security = New-Object System.Security.AccessControl.DirectorySecurity
        $inheritance = "ContainerInherit,ObjectInherit"
    } else {
        $security = New-Object System.Security.AccessControl.FileSecurity
        $inheritance = "None"
    }

    $security.SetAccessRuleProtection($true, $false)
    foreach ($sid in "S-1-5-18", "S-1-5-32-544") {
        $identity = New-Object System.Security.Principal.SecurityIdentifier $sid
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity, "FullControl", $inheritance, "None", "Allow")
        $security.AddAccessRule($rule)
    }

    return $security
}

<#
.DESCRIPTION
    Creates a folder that has the restricted access from the moment it exists.
#>
function Add-SecuredDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $security = Get-RestrictedSecurity -Directory
    if ($PSVersionTable.PSEdition -eq "Desktop") {
        [System.IO.Directory]::CreateDirectory($Path, $security) | Out-Null
    } else {
        [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo $Path), $security)
    }
}
<#
.DESCRIPTION
    Returns $true if only SYSTEM and Administrators have access to the item, the owner is SYSTEM, Administrators or
    the current user, and (unless -AllowInherited) inheritance is disabled.
#>
function Test-RestrictedAccess {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [switch]$AllowInherited
    )

    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    if (-not $AllowInherited -and -not $acl.AreAccessRulesProtected) {
        return $false
    }

    $trustedOwner = @("S-1-5-18", "S-1-5-32-544", [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    if ($trustedOwner -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) {
        return $false
    }

    $allowed = @("S-1-5-18", "S-1-5-32-544")
    foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq "Allow" -and $allowed -notcontains $rule.IdentityReference.Value) {
            return $false
        }
    }

    return $true
}

<#
.DESCRIPTION
    Returns $true if the folder and everything in it pass Test-RestrictedAccess. Items in the folder may inherit
    their permissions from it.
#>
function Test-TrustedFolderTree {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-RestrictedAccess -Path $Path)) {
        return $false
    }

    foreach ($item in @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction Stop)) {
        if (-not (Test-RestrictedAccess -Path $item.FullName -AllowInherited)) {
            Write-Verbose "'$($item.FullName)' has other permissions or another owner."
            return $false
        }
    }

    return $true
}

<#
.DESCRIPTION
    Returns a message if the folder exists and is not restricted to SYSTEM and Administrators. Returns nothing if the
    folder does not exist yet (it is then created with restricted access) or is restricted.
#>
function Get-UntrustedFolderMessage {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if ((Test-Path -LiteralPath $Path) -and -not (Test-RestrictedAccess -Path $Path)) {
        return "The folder '$Path' exists, but it can be accessed by accounts other than SYSTEM and Administrators or has another owner. Restrict it or use a different -BackupPath or -StatePath."
    }
}
<#
.DESCRIPTION
    Creates a new folder that only SYSTEM and Administrators can access. The folder is created with this access
    and verified before anything is written to it. Existing folders are never changed.
#>
function Add-RestrictedDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (Test-Path -LiteralPath $Path) {
        throw "Folder '$Path' already exists."
    }

    Add-SecuredDirectory -Path $Path
    if (-not (Test-RestrictedAccess -Path $Path)) {
        throw "Could not restrict access to '$Path' to SYSTEM and Administrators. Nothing was written to it."
    }

    Write-Verbose "Created '$Path' (SYSTEM and Administrators only)."
}

<#
.DESCRIPTION
    Creates a folder with access for SYSTEM and Administrators only if it does not exist. An existing folder must
    already be restricted.
#>
function Initialize-RestrictedDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        Add-SecuredDirectory -Path $Path
        if (-not (Test-RestrictedAccess -Path $Path)) {
            throw "Could not restrict access to '$Path' to SYSTEM and Administrators."
        }
    }
}

<#
.DESCRIPTION
    Restricts an existing file to SYSTEM and Administrators and verifies the result.
#>
function Protect-RestrictedFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (Test-Path -LiteralPath $Path) {
        Set-Acl -LiteralPath $Path -AclObject (Get-RestrictedSecurity) -WhatIf:$false -ErrorAction Stop
        if (-not (Test-RestrictedAccess -Path $Path)) {
            throw "Could not restrict access to '$Path' to SYSTEM and Administrators."
        }
    }
}
