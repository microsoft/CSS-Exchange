# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

<#
.DESCRIPTION
    Functions for the machine-wide auto-generated ASP.NET key. Applications that run as LocalSystem with
    machineKey AutoGenerate,IsolateApps derive their keys from one master key that ASP.NET stores in the
    LSA secret 'L$ASP.NETAutoGenKeysV44.0.30319.0'. The secret value is never returned to PowerShell;
    only a short SHA-256 fingerprint and, for backups, a DPAPI-protected copy.
#>

$Script:AspNetLsaSecretName = 'L$ASP.NETAutoGenKeysV44.0.30319.0'

function Add-AspNetLsaSecretType {
    [CmdletBinding()]
    param()

    if ($null -ne ('CssExchange.AspNetKeys.LsaSecret' -as [type])) {
        return
    }

    $source = @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace CssExchange.AspNetKeys
{
    public static class LsaSecret
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct LSA_UNICODE_STRING
        {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LSA_OBJECT_ATTRIBUTES
        {
            public int Length;
            public IntPtr RootDirectory;
            public IntPtr ObjectName;
            public uint Attributes;
            public IntPtr SecurityDescriptor;
            public IntPtr SecurityQualityOfService;
        }

        private const uint POLICY_GET_PRIVATE_INFORMATION = 0x00000004;
        private const uint POLICY_CREATE_SECRET = 0x00000020;
        private const uint STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Exchange-AspNetAutoGenKey-Backup-v1");

        [DllImport("advapi32.dll")]
        private static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES objectAttributes, uint desiredAccess, out IntPtr policyHandle);

        [DllImport("advapi32.dll")]
        private static extern uint LsaRetrievePrivateData(IntPtr policyHandle, ref LSA_UNICODE_STRING keyName, out IntPtr privateData);

        [DllImport("advapi32.dll")]
        private static extern uint LsaStorePrivateData(IntPtr policyHandle, ref LSA_UNICODE_STRING keyName, IntPtr privateData);

        [DllImport("advapi32.dll")]
        private static extern uint LsaClose(IntPtr handle);

        [DllImport("advapi32.dll")]
        private static extern uint LsaFreeMemory(IntPtr buffer);

        [DllImport("advapi32.dll")]
        private static extern int LsaNtStatusToWinError(uint status);

        private static IntPtr OpenPolicy()
        {
            LSA_OBJECT_ATTRIBUTES attributes = new LSA_OBJECT_ATTRIBUTES();
            attributes.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
            IntPtr handle;
            uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, POLICY_GET_PRIVATE_INFORMATION | POLICY_CREATE_SECRET, out handle);
            if (status != 0)
            {
                throw new Win32Exception(LsaNtStatusToWinError(status), "LsaOpenPolicy failed (NTSTATUS 0x" + status.ToString("X8") + ")");
            }

            return handle;
        }

        private static LSA_UNICODE_STRING ToLsaString(string value, out IntPtr allocated)
        {
            allocated = Marshal.StringToHGlobalUni(value);
            LSA_UNICODE_STRING result = new LSA_UNICODE_STRING();
            result.Buffer = allocated;
            result.Length = (ushort)(value.Length * 2);
            result.MaximumLength = (ushort)((value.Length + 1) * 2);
            return result;
        }

        private static byte[] Retrieve(string name)
        {
            IntPtr policy = OpenPolicy();
            IntPtr nameBuffer;
            LSA_UNICODE_STRING lsaName = ToLsaString(name, out nameBuffer);
            IntPtr data = IntPtr.Zero;
            try
            {
                uint status = LsaRetrievePrivateData(policy, ref lsaName, out data);
                if (status == STATUS_OBJECT_NAME_NOT_FOUND)
                {
                    return null;
                }

                if (status != 0)
                {
                    throw new Win32Exception(LsaNtStatusToWinError(status), "LsaRetrievePrivateData failed (NTSTATUS 0x" + status.ToString("X8") + ")");
                }

                LSA_UNICODE_STRING secret = (LSA_UNICODE_STRING)Marshal.PtrToStructure(data, typeof(LSA_UNICODE_STRING));
                byte[] bytes = new byte[secret.Length];
                Marshal.Copy(secret.Buffer, bytes, 0, secret.Length);
                for (int i = 0; i < secret.Length; i++)
                {
                    Marshal.WriteByte(secret.Buffer, i, 0);
                }

                return bytes;
            }
            finally
            {
                if (data != IntPtr.Zero)
                {
                    LsaFreeMemory(data);
                }

                Marshal.FreeHGlobal(nameBuffer);
                LsaClose(policy);
            }
        }

        private static void Store(string name, byte[] value)
        {
            IntPtr policy = OpenPolicy();
            IntPtr nameBuffer;
            LSA_UNICODE_STRING lsaName = ToLsaString(name, out nameBuffer);
            IntPtr valueBuffer = IntPtr.Zero;
            IntPtr valueStruct = IntPtr.Zero;
            try
            {
                if (value != null)
                {
                    valueBuffer = Marshal.AllocHGlobal(value.Length);
                    Marshal.Copy(value, 0, valueBuffer, value.Length);
                    LSA_UNICODE_STRING lsaValue = new LSA_UNICODE_STRING();
                    lsaValue.Buffer = valueBuffer;
                    lsaValue.Length = (ushort)value.Length;
                    lsaValue.MaximumLength = (ushort)value.Length;
                    valueStruct = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(LSA_UNICODE_STRING)));
                    Marshal.StructureToPtr(lsaValue, valueStruct, false);
                }

                uint status = LsaStorePrivateData(policy, ref lsaName, valueStruct);
                if (status != 0 && !(value == null && status == STATUS_OBJECT_NAME_NOT_FOUND))
                {
                    throw new Win32Exception(LsaNtStatusToWinError(status), "LsaStorePrivateData failed (NTSTATUS 0x" + status.ToString("X8") + ")");
                }
            }
            finally
            {
                if (valueBuffer != IntPtr.Zero)
                {
                    for (int i = 0; i < value.Length; i++)
                    {
                        Marshal.WriteByte(valueBuffer, i, 0);
                    }

                    Marshal.FreeHGlobal(valueBuffer);
                }

                if (valueStruct != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(valueStruct);
                }

                Marshal.FreeHGlobal(nameBuffer);
                LsaClose(policy);
            }
        }

        private static string Fingerprint(byte[] value)
        {
            using (SHA256 sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(value);
                return BitConverter.ToString(hash, 0, 8).Replace("-", string.Empty) + " (" + value.Length + " bytes)";
            }
        }

        public static string GetFingerprint(string name)
        {
            byte[] value = Retrieve(name);
            if (value == null)
            {
                return null;
            }

            try
            {
                return Fingerprint(value);
            }
            finally
            {
                Array.Clear(value, 0, value.Length);
            }
        }

        public static byte[] ExportProtected(string name, out string fingerprint)
        {
            fingerprint = null;
            byte[] value = Retrieve(name);
            if (value == null)
            {
                return null;
            }

            try
            {
                fingerprint = Fingerprint(value);
                return ProtectedData.Protect(value, Entropy, DataProtectionScope.LocalMachine);
            }
            finally
            {
                Array.Clear(value, 0, value.Length);
            }
        }

        public static string GetProtectedFingerprint(byte[] protectedValue)
        {
            byte[] value = ProtectedData.Unprotect(protectedValue, Entropy, DataProtectionScope.LocalMachine);
            try
            {
                return Fingerprint(value);
            }
            finally
            {
                Array.Clear(value, 0, value.Length);
            }
        }

        public static string ImportProtected(string name, byte[] protectedValue)
        {
            byte[] value = ProtectedData.Unprotect(protectedValue, Entropy, DataProtectionScope.LocalMachine);
            try
            {
                string fingerprint = Fingerprint(value);
                Store(name, value);
                return fingerprint;
            }
            finally
            {
                Array.Clear(value, 0, value.Length);
            }
        }

        public static void Delete(string name)
        {
            Store(name, null);
        }
    }
}
'@

    Add-Type -TypeDefinition $source -Language CSharp -ReferencedAssemblies "System.Security"
}

function Get-AspNetLsaKeyFingerprint {
    [CmdletBinding()]
    param()

    return [CssExchange.AspNetKeys.LsaSecret]::GetFingerprint($Script:AspNetLsaSecretName)
}

<#
.DESCRIPTION
    Returns the current key protected with DPAPI (machine scope) and its fingerprint, or $null if there is no key.
#>
function Export-AspNetLsaKey {
    [CmdletBinding()]
    param()

    $fingerprint = $null
    $protected = [CssExchange.AspNetKeys.LsaSecret]::ExportProtected($Script:AspNetLsaSecretName, [ref]$fingerprint)
    if ($null -eq $protected) {
        return $null
    }

    return [PSCustomObject]@{
        SecretName  = $Script:AspNetLsaSecretName
        Fingerprint = $fingerprint
        Protection  = "DPAPI LocalMachine"
        Data        = [Convert]::ToBase64String($protected)
    }
}

function Get-AspNetLsaBackupFingerprint {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Data
    )

    return [CssExchange.AspNetKeys.LsaSecret]::GetProtectedFingerprint([Convert]::FromBase64String($Data))
}

function Import-AspNetLsaKey {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Data
    )

    return [CssExchange.AspNetKeys.LsaSecret]::ImportProtected($Script:AspNetLsaSecretName, [Convert]::FromBase64String($Data))
}

function Clear-AspNetLsaKey {
    [CmdletBinding()]
    param()

    [CssExchange.AspNetKeys.LsaSecret]::Delete($Script:AspNetLsaSecretName)
    if ($null -ne (Get-AspNetLsaKeyFingerprint)) {
        throw "The LSA secret still exists after deletion."
    }
}
