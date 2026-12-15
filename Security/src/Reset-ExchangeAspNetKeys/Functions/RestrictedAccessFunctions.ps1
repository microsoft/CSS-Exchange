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
    # PowerShell 4.0 has no PSEdition; it runs on .NET Framework like Windows PowerShell 5.1.
    if ($PSVersionTable.PSEdition -eq "Core") {
        [System.IO.FileSystemAclExtensions]::Create((New-Object System.IO.DirectoryInfo $Path), $security)
    } else {
        [System.IO.Directory]::CreateDirectory($Path, $security) | Out-Null
    }

    # Missing folders above it are created too; another account could have created one of them first.
    if (-not (Test-TrustedParentFolder -Path $Path)) {
        throw "A folder above '$Path' is a link or can be changed by accounts other than SYSTEM and Administrators (it may have been created by another account). Nothing was written to it."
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
    Returns $true if neither the path nor a folder above it is a link (reparse point), and no folder above it,
    including the drive or share root, can be deleted, renamed or have its permissions changed by accounts other than SYSTEM,
    Administrators, TrustedInstaller and the current user. Otherwise such an account could replace a folder in the
    path after it was checked. The permissions of the path itself are checked by Test-RestrictedAccess.
#>
function Test-TrustedParentFolder {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $trusted = @("S-1-5-18", "S-1-5-32-544", "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
        [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
    # Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership and GENERIC_ALL.
    $replaceRights = 0x10000 -bor 0x40 -bor 0x40000 -bor 0x80000 -bor 0x10000000
    $fullPath = [System.IO.Path]::GetFullPath($Path).TrimEnd("\")
    if ((Test-Path -LiteralPath $fullPath) -and
        ((Get-Item -LiteralPath $fullPath -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        Write-Verbose "'$fullPath' is a link."
        return $false
    }

    $parent = [System.IO.Path]::GetDirectoryName($fullPath)
    # Up to and including the root: delete-child permission on any parent allows replacing the folder below it.
    while (-not [string]::IsNullOrEmpty($parent)) {
        if (Test-Path -LiteralPath $parent) {
            if ((Get-Item -LiteralPath $parent -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                Write-Verbose "'$parent' is a link."
                return $false
            }

            $acl = Get-Acl -LiteralPath $parent -ErrorAction Stop
            if ($trusted -notcontains $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value) {
                Write-Verbose "'$parent' has another owner."
                return $false
            }

            foreach ($rule in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
                if ($rule.AccessControlType -eq "Allow" -and $trusted -notcontains $rule.IdentityReference.Value -and
                    -not ($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -and
                    ([long]$rule.FileSystemRights -band $replaceRights)) {
                    Write-Verbose "'$parent' can be changed by $($rule.IdentityReference.Value)."
                    return $false
                }
            }
        }

        $parent = [System.IO.Path]::GetDirectoryName($parent)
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

    if (-not ((Test-TrustedParentFolder -Path $Path) -and (Test-RestrictedAccess -Path $Path))) {
        return $false
    }

    foreach ($item in @(Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction Stop)) {
        # A link could point to a target that other accounts can change.
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            Write-Verbose "'$($item.FullName)' is a link."
            return $false
        }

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

    if (-not (Test-TrustedParentFolder -Path $Path)) {
        return "The folder '$Path' is a link, or a folder above it is a link or can be changed by accounts other than SYSTEM and Administrators. Use a -BackupPath or -StatePath whose parent folders only administrators can change."
    }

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

    if (-not (Test-TrustedParentFolder -Path $Path)) {
        throw "A folder above '$Path' is a link or can be changed by accounts other than SYSTEM and Administrators. Nothing was written to it."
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
    already be restricted; it is checked again here, because it may have been created after the checks at the start.
#>
function Initialize-RestrictedDirectory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-TrustedParentFolder -Path $Path)) {
        throw "The folder '$Path' is a link, or a folder above it is a link or can be changed by accounts other than SYSTEM and Administrators. Nothing was written to it."
    }

    if (-not (Test-Path -LiteralPath $Path)) {
        Add-SecuredDirectory -Path $Path
    }

    if (-not (Test-RestrictedAccess -Path $Path)) {
        throw "The folder '$Path' can be accessed by accounts other than SYSTEM and Administrators or has another owner. Nothing was written to it."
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
