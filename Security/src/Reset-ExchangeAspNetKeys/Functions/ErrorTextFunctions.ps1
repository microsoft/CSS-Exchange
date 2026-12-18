# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.DESCRIPTION
    Returns an error description that never contains the input that caused the error.
    Conversion and XML errors can quote the content of the file that was read, which may contain keys.
#>
function Get-SafeErrorText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$ErrorRecord
    )

    $exception = $ErrorRecord.Exception
    while ($null -ne $exception.InnerException) {
        $exception = $exception.InnerException
    }

    if ($exception -is [System.Xml.XmlException]) {
        return "XML error at line $($exception.LineNumber), position $($exception.LinePosition)"
    }

    # Windows API errors, for example from the LSA functions, name only the API and its status.
    if ($exception -is [System.ComponentModel.Win32Exception]) {
        return "$($exception.Message) (error $($exception.NativeErrorCode))"
    }

    return $exception.GetType().FullName
}

<#
.DESCRIPTION
    Returns the message of errors raised by this script and of file system errors, whose text names only a path.
    For any other error, returns Get-SafeErrorText, because its message could quote the input that caused it.
#>
function Get-ErrorMessageText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$ErrorRecord
    )

    $exception = $ErrorRecord.Exception
    # throw "message" in this script creates a RuntimeException without an inner exception. Conversion errors are
    # also RuntimeExceptions, but they wrap the original error and quote the value.
    if (($exception.GetType() -eq [System.Management.Automation.RuntimeException] -and $null -eq $exception.InnerException) -or
        $exception -is [System.IO.IOException] -or
        $exception -is [System.UnauthorizedAccessException]) {
        return $exception.Message
    }

    return "Unexpected error: $(Get-SafeErrorText -ErrorRecord $ErrorRecord)"
}
