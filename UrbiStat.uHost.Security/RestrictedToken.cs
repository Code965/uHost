// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// The restricted token with which IIS Express can be started (policy <c>RestrictIisExpressToken</c>). Profile
    /// measured in the isolation lab (WINDOWS_ISOLATION.md §2.2): every privilege except SeChangeNotify is removed and
    /// Windows performs a second access check against the restricting SIDs only — RESTRICTED, Everyone, Users,
    /// Authenticated Users, Interactive (needed by HTTP.sys) and the logon-session SID (needed by ASP.NET named
    /// objects). Files granted only to the user (profile, Documents, .ssh, browser data) fail that check; folders the
    /// site needs are granted explicitly to RESTRICTED by <see cref="RestrictedIisExpressFolders"/>.
    /// The token is derived from uHost's own token: no privilege and no system change are needed.
    /// </summary>
    public static class RestrictedToken
    {
        public static readonly SecurityIdentifier RestrictedSid = new SecurityIdentifier("S-1-5-12");

        private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
        private const uint TOKEN_DUPLICATE = 0x0002;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint TOKEN_ADJUST_DEFAULT = 0x0080;
        private const uint TOKEN_ADJUST_SESSIONID = 0x0100;
        private const uint READ_CONTROL = 0x00020000;
        private const uint WRITE_DAC = 0x00040000;
        private const uint DISABLE_MAX_PRIVILEGE = 0x1;
        private const int TokenGroups = 2;
        private const int TokenDefaultDacl = 6;
        private const int DACL_SECURITY_INFORMATION = 0x00000004;
        private const uint SE_GROUP_LOGON_ID = 0xC0000000;

        [StructLayout(LayoutKind.Sequential)]
        private struct SID_AND_ATTRIBUTES
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_DEFAULT_DACL
        {
            public IntPtr DefaultDacl;
        }

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateRestrictedToken(SafeAccessTokenHandle existing, uint flags, uint disableSidCount, IntPtr sidsToDisable, uint deletePrivilegeCount, IntPtr privilegesToDelete, uint restrictedSidCount, IntPtr sidsToRestrict, out SafeAccessTokenHandle newToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetTokenInformation(SafeAccessTokenHandle token, int infoClass, IntPtr info, int length);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, IntPtr info, int length, out int returned);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetKernelObjectSecurity(SafeAccessTokenHandle handle, int information, IntPtr descriptor);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, int revision, out IntPtr descriptor, IntPtr size);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorDacl(IntPtr descriptor, [MarshalAs(UnmanagedType.Bool)] out bool present, out IntPtr dacl, [MarshalAs(UnmanagedType.Bool)] out bool defaulted);

        [DllImport("advapi32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsTokenRestricted(SafeAccessTokenHandle token);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        /// <summary>The restricting SIDs of the IIS Express profile.</summary>
        public static IReadOnlyList<SecurityIdentifier> IisExpressRestrictingSids()
        {
            var sids = new List<SecurityIdentifier>
            {
                RestrictedSid,
                new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                new SecurityIdentifier(WellKnownSidType.InteractiveSid, null),
            };
            var logon = GetLogonSid();
            if (logon != null)
            {
                sids.Add(logon);
            }

            return sids;
        }

        /// <summary>Creates the primary token for IIS Express. The caller disposes it after CreateProcessAsUser.</summary>
        public static SafeAccessTokenHandle CreateForIisExpress()
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | READ_CONTROL | WRITE_DAC, out var current))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            using (current)
            {
                var sids = IisExpressRestrictingSids();
                var allocations = new List<IntPtr>();
                var array = Marshal.AllocHGlobal(sids.Count * Marshal.SizeOf<SID_AND_ATTRIBUTES>());
                SafeAccessTokenHandle result;
                try
                {
                    for (var i = 0; i < sids.Count; i++)
                    {
                        var bytes = new byte[sids[i].BinaryLength];
                        sids[i].GetBinaryForm(bytes, 0);
                        var pointer = Marshal.AllocHGlobal(bytes.Length);
                        Marshal.Copy(bytes, 0, pointer, bytes.Length);
                        allocations.Add(pointer);
                        Marshal.StructureToPtr(new SID_AND_ATTRIBUTES { Sid = pointer }, array + (i * Marshal.SizeOf<SID_AND_ATTRIBUTES>()), false);
                    }

                    if (!CreateRestrictedToken(current, DISABLE_MAX_PRIVILEGE, 0, IntPtr.Zero, 0, IntPtr.Zero, (uint)sids.Count, array, out result))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(array);
                    allocations.ForEach(Marshal.FreeHGlobal);
                }

                try
                {
                    // Objects created by IIS Express (its process, threads, mutexes) and the token object itself must
                    // pass the restricted check too, otherwise ASP.NET cannot even query its own token.
                    var user = WindowsIdentity.GetCurrent().User!.Value;
                    var sddl = $"D:(A;;GA;;;{user})(A;;GA;;;SY)(A;;GA;;;RC)";
                    WithDacl(sddl, dacl =>
                    {
                        var info = Marshal.AllocHGlobal(Marshal.SizeOf<TOKEN_DEFAULT_DACL>());
                        try
                        {
                            Marshal.StructureToPtr(new TOKEN_DEFAULT_DACL { DefaultDacl = dacl }, info, false);
                            if (!SetTokenInformation(result, TokenDefaultDacl, info, Marshal.SizeOf<TOKEN_DEFAULT_DACL>()))
                            {
                                throw new Win32Exception(Marshal.GetLastWin32Error());
                            }
                        }
                        finally
                        {
                            Marshal.FreeHGlobal(info);
                        }
                    });
                    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var descriptor, IntPtr.Zero))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }

                    try
                    {
                        if (!SetKernelObjectSecurity(result, DACL_SECURITY_INFORMATION, descriptor))
                        {
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                        }
                    }
                    finally
                    {
                        LocalFree(descriptor);
                    }
                }
                catch
                {
                    result.Dispose();
                    throw;
                }

                return result;
            }
        }

        /// <summary>True when the process runs with a restricted token (read back from Windows, for evidence).</summary>
        public static bool IsProcessRestricted(Process process)
        {
            if (!OpenProcessToken(process.SafeHandle, TOKEN_QUERY, out var token))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            using (token)
            {
                return IsTokenRestricted(token);
            }
        }

        /// <summary>The logon-session SID (WindowsIdentity.Groups omits it, so TokenGroups is read).</summary>
        public static SecurityIdentifier? GetLogonSid()
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, out var token))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            using (token)
            {
                GetTokenInformation(token, TokenGroups, IntPtr.Zero, 0, out var length);
                var buffer = Marshal.AllocHGlobal(length);
                try
                {
                    if (!GetTokenInformation(token, TokenGroups, buffer, length, out _))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }

                    var count = Marshal.ReadInt32(buffer);
                    var first = buffer + IntPtr.Size;
                    for (var i = 0; i < count; i++)
                    {
                        var group = Marshal.PtrToStructure<SID_AND_ATTRIBUTES>(first + (i * Marshal.SizeOf<SID_AND_ATTRIBUTES>()));
                        if ((group.Attributes & SE_GROUP_LOGON_ID) == SE_GROUP_LOGON_ID)
                        {
                            return new SecurityIdentifier(group.Sid);
                        }
                    }

                    return null;
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        private static void WithDacl(string sddl, Action<IntPtr> action)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var descriptor, IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                GetSecurityDescriptorDacl(descriptor, out _, out var dacl, out _);
                action(dacl);
            }
            finally
            {
                LocalFree(descriptor);
            }
        }
    }
}
