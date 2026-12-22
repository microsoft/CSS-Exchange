# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

# Returns one result per running instance, or nothing if the process is not running.
function Get-ProcessUnexpectedModule {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProcessName,

        [Parameter(Mandatory = $true)]
        [string[]]$CompanyNameAllowList
    )

    # Match by name, because Path is empty when the process cannot be opened.
    foreach ($process in @(Get-Process -Name $ProcessName -ErrorAction SilentlyContinue)) {
        $result = [PSCustomObject]@{
            Process = "$ProcessName PID($($process.Id))"
            Checked = $false
            Reason  = $null
            Modules = @()
        }

        try {
            # The Modules property silently returns null when the list cannot be read. The getter method throws.
            $modules = @($process.get_Modules())

            if ($modules.Count -eq 0) {
                $result.Reason = "The module list is empty."
            } else {
                $result.Checked = $true
                $result.Modules = @($modules |
                        Where-Object { $_.FileVersionInfo.CompanyName -notin $CompanyNameAllowList } |
                        ForEach-Object {
                            "PROCESS: $($result.Process) UNEXPECTED MODULE: $($_.ModuleName) COMPANY: $($_.FileVersionInfo.CompanyName)`n`tPATH: $($_.FileName)`n`tFileVersion: $($_.FileVersionInfo.FileVersion)"
                        })
            }
        } catch {
            $result.Reason = "Unable to read the module list ($($_.Exception.Message)). Process protection, such as LSA protection (RunAsPPL), or security software can block access."
        }

        $result
    }
}
