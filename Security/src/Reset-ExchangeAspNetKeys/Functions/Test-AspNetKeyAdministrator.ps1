# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.DESCRIPTION
    Returns $true if the current process runs elevated as a member of BUILTIN\Administrators, checked by the group's
    well-known SID.
#>
function Test-AspNetKeyAdministrator {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.SecurityIdentifier]"S-1-5-32-544")
}
