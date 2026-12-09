// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace UrbiStat.uHost.IsolationLab
{
    /// <summary>The Windows mechanisms compared by the isolation proof of concept.</summary>
    public enum IsolationMode
    {
        /// <summary>Same token as the caller (control group).</summary>
        None,

        /// <summary>
        /// Restricted token (CreateRestrictedToken): all privileges but SeChangeNotify removed and a second access check
        /// against restricting SIDs only (RESTRICTED, Everyone, Users). Files owned/granted to the user alone fail that check.
        /// </summary>
        RestrictedToken,

        /// <summary>Same token at Low integrity: write-up to Medium objects is denied, reads are not.</summary>
        LowIntegrity,

        /// <summary>AppContainer (lowbox token): only objects granted to the package SID / ALL APPLICATION PACKAGES, no network unless capabilities.</summary>
        AppContainer,
    }

    public sealed class IsolatedLaunchOptions
    {
        public IsolationMode Mode { get; init; }

        public string Executable { get; init; } = string.Empty;

        public string Arguments { get; init; } = string.Empty;

        public string WorkingDirectory { get; init; } = string.Empty;

        /// <summary>AppContainer only: the container SID (from <see cref="AppContainerProfile"/>).</summary>
        public SecurityIdentifier? AppContainerSid { get; init; }

        /// <summary>AppContainer only: capability SIDs (for example internetClient S-1-15-3-1).</summary>
        public IReadOnlyList<SecurityIdentifier> Capabilities { get; init; } = Array.Empty<SecurityIdentifier>();

        /// <summary>Restricted token only: the restricting SIDs; defaults to <see cref="IsolatedLauncher.DefaultRestrictingSids"/>.</summary>
        public IReadOnlyList<SecurityIdentifier>? RestrictingSids { get; init; }

        /// <summary>Extra Job Object containment (kill on close) for long-running processes such as IIS Express.</summary>
        public bool KillOnClose { get; init; } = true;

        /// <summary>When set, stdout/stderr are captured through a pipe (the only handle the child inherits).</summary>
        public System.Text.StringBuilder? Output { get; init; }

        /// <summary>Variables added to / overriding the caller's environment.</summary>
        public IReadOnlyDictionary<string, string> Environment { get; init; } = new Dictionary<string, string>();
    }

    /// <summary>
    /// Proof-of-concept launcher (laboratory only, not used by uHost). Starts a process with the selected Windows
    /// isolation mechanism, without inheriting handles. Restricted and Low-IL tokens are derived from the caller's
    /// own token, so no privilege (SeAssignPrimaryToken) and no system change are needed. AppContainer profiles are
    /// per-user and removed by <see cref="AppContainerProfile.Dispose"/>.
    /// </summary>
    public static class IsolatedLauncher
    {
        public static readonly SecurityIdentifier RestrictedSid = new SecurityIdentifier("S-1-5-12");

        public static IReadOnlyList<SecurityIdentifier> DefaultRestrictingSids { get; } = new[]
        {
            RestrictedSid,
            new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
        };

        /// <summary>
        /// Restricting SIDs with which IIS Express starts (measured in the PoC): HTTP.sys requires Authenticated Users or
        /// Interactive in the restricted check. Objects granted only to the user (profile, Documents, .ssh, the canaries)
        /// remain denied; objects granted to Users/Authenticated Users (for example folders created at the root of a
        /// drive) remain accessible, so their ACLs must be tightened (see WINDOWS_ISOLATION.md).
        /// </summary>
        public static IReadOnlyList<SecurityIdentifier> IisExpressRestrictingSids { get; } = DefaultRestrictingSids
            .Concat(new[] { new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null), new SecurityIdentifier(WellKnownSidType.InteractiveSid, null) })
            .ToList();

        /// <summary>
        /// <see cref="IisExpressRestrictingSids"/> plus the logon-session SID (S-1-5-5-x-y): ASP.NET creates named kernel
        /// objects (compilation mutex) whose default security grants the logon session. Files are never granted to
        /// the logon SID, so user-only files stay denied.
        /// </summary>
        public static IReadOnlyList<SecurityIdentifier> AspNetRestrictingSids()
        {
            var logon = GetLogonSid();
            return logon == null ? IisExpressRestrictingSids : IisExpressRestrictingSids.Append(logon).ToList();
        }

        /// <summary>The logon-session SID of the caller (WindowsIdentity.Groups omits it, so TokenGroups is read).</summary>
        public static SecurityIdentifier? GetLogonSid()
        {
            const int TokenGroups = 2;
            const uint SE_GROUP_LOGON_ID = 0xC0000000;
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
                    var first = buffer + IntPtr.Size; // DWORD GroupCount, padded to pointer alignment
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

        private const uint TOKEN_ASSIGN_PRIMARY = 0x0001;
        private const uint TOKEN_DUPLICATE = 0x0002;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint TOKEN_ADJUST_DEFAULT = 0x0080;
        private const uint TOKEN_ADJUST_SESSIONID = 0x0100;
        private const uint MAXIMUM_ALLOWED = 0x02000000;
        private const uint READ_CONTROL = 0x00020000;
        private const uint WRITE_DAC = 0x00040000;
        private const int DACL_SECURITY_INFORMATION = 0x00000004;
        private const uint DISABLE_MAX_PRIVILEGE = 0x1;
        private const int TokenDefaultDacl = 6;
        private const int TokenIntegrityLevel = 25;
        private const uint SE_GROUP_INTEGRITY = 0x00000020;
        private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint SE_GROUP_ENABLED = 0x00000004;
        private static readonly IntPtr PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = (IntPtr)0x00020009;
        private static readonly IntPtr PROC_THREAD_ATTRIBUTE_HANDLE_LIST = (IntPtr)0x00020002;
        private const int STARTF_USESTDHANDLES = 0x00000100;
        private const int HANDLE_FLAG_INHERIT = 0x00000001;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, ref SECURITY_ATTRIBUTES attributes, int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetHandleInformation(SafeHandle handle, int mask, int flags);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO
        {
            public int cb;
            public string? lpReserved;
            public string? lpDesktop;
            public string? lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct STARTUPINFOEX
        {
            public STARTUPINFO StartupInfo;
            public IntPtr lpAttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SID_AND_ATTRIBUTES
        {
            public IntPtr Sid;
            public uint Attributes;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_CAPABILITIES
        {
            public IntPtr AppContainerSid;
            public IntPtr Capabilities;
            public uint CapabilityCount;
            public uint Reserved;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_MANDATORY_LABEL
        {
            public SID_AND_ATTRIBUTES Label;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_DEFAULT_DACL
        {
            public IntPtr DefaultDacl;
        }

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(IntPtr process, uint access, out SafeAccessTokenHandle token);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateRestrictedToken(SafeAccessTokenHandle existing, uint flags, uint disableSidCount, IntPtr sidsToDisable, uint deletePrivilegeCount, IntPtr privilegesToDelete, uint restrictedSidCount, IntPtr sidsToRestrict, out SafeAccessTokenHandle newToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DuplicateTokenEx(SafeAccessTokenHandle existing, uint access, IntPtr attributes, int impersonationLevel, int tokenType, out SafeAccessTokenHandle newToken);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetTokenInformation(SafeAccessTokenHandle token, int infoClass, IntPtr info, int length);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetKernelObjectSecurity(SafeAccessTokenHandle handle, int information, IntPtr descriptor);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, int revision, out IntPtr descriptor, IntPtr size);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorDacl(IntPtr descriptor, [MarshalAs(UnmanagedType.Bool)] out bool present, out IntPtr dacl, [MarshalAs(UnmanagedType.Bool)] out bool defaulted);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessAsUserW(SafeAccessTokenHandle token, string application, [In, Out] char[] commandLine, IntPtr processAttributes, IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, IntPtr environment, string currentDirectory, ref STARTUPINFOEX startup, out PROCESS_INFORMATION information);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(string application, [In, Out] char[] commandLine, IntPtr processAttributes, IntPtr threadAttributes, [MarshalAs(UnmanagedType.Bool)] bool inheritHandles, uint flags, IntPtr environment, string currentDirectory, ref STARTUPINFOEX startup, out PROCESS_INFORMATION information);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returnSize);

        [DllImport("kernel32.dll")]
        private static extern void DeleteProcThreadAttributeList(IntPtr list);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, IntPtr info, int length, out int returned);

        /// <summary>Runs a short-lived process in the given mode and returns its exit code.</summary>
        public static int Run(IsolatedLaunchOptions options, int timeoutMilliseconds = 30000)
        {
            using var process = Start(options, out var job);
            using (job)
            {
                if (!process.WaitForExit(timeoutMilliseconds))
                {
                    process.Kill(entireProcessTree: true);
                    throw new TimeoutException($"{options.Executable} did not exit in {options.Mode} mode.");
                }

                return process.ExitCode;
            }
        }

        /// <summary>
        /// Starts a process in the given mode. The returned job (kill on close) owns the process tree: dispose it to
        /// terminate everything.
        /// </summary>
        public static Process Start(IsolatedLaunchOptions options, out Security.JobObject job)
        {
            job = new Security.JobObject();
            try
            {
                return StartInJob(options, job);
            }
            catch
            {
                job.Dispose();
                throw;
            }
        }

        private static Process StartInJob(IsolatedLaunchOptions options, Security.JobObject job)
        {
            var allocations = new List<IntPtr>();
            var size = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref size);
            var attributeList = Marshal.AllocHGlobal(size);
            if (!InitializeProcThreadAttributeList(attributeList, 2, 0, ref size))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            SafeAccessTokenHandle? token = null;
            SafeFileHandle? readPipe = null;
            SafeFileHandle? writePipe = null;
            try
            {
                var startup = new STARTUPINFOEX
                {
                    StartupInfo = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFOEX>() },
                    lpAttributeList = attributeList,
                };

                if (options.Output != null)
                {
                    var inheritable = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(), bInheritHandle = 1 };
                    if (!CreatePipe(out readPipe, out writePipe, ref inheritable, 0))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }

                    SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
                    var handles = Marshal.AllocHGlobal(IntPtr.Size);
                    allocations.Add(handles);
                    Marshal.WriteIntPtr(handles, writePipe.DangerousGetHandle());
                    if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }

                    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                    startup.StartupInfo.hStdOutput = writePipe.DangerousGetHandle();
                    startup.StartupInfo.hStdError = writePipe.DangerousGetHandle();
                }

                if (options.Mode == IsolationMode.AppContainer)
                {
                    var containerSid = options.AppContainerSid ?? throw new ArgumentException("An AppContainer SID is required.", nameof(options));
                    var capabilities = Marshal.AllocHGlobal(Math.Max(1, options.Capabilities.Count) * Marshal.SizeOf<SID_AND_ATTRIBUTES>());
                    allocations.Add(capabilities);
                    for (var i = 0; i < options.Capabilities.Count; i++)
                    {
                        Marshal.StructureToPtr(new SID_AND_ATTRIBUTES { Sid = Allocate(options.Capabilities[i], allocations), Attributes = SE_GROUP_ENABLED }, capabilities + (i * Marshal.SizeOf<SID_AND_ATTRIBUTES>()), false);
                    }

                    var security = Marshal.AllocHGlobal(Marshal.SizeOf<SECURITY_CAPABILITIES>());
                    allocations.Add(security);
                    Marshal.StructureToPtr(new SECURITY_CAPABILITIES
                    {
                        AppContainerSid = Allocate(containerSid, allocations),
                        Capabilities = options.Capabilities.Count == 0 ? IntPtr.Zero : capabilities,
                        CapabilityCount = (uint)options.Capabilities.Count,
                    }, security, false);
                    if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, security, (IntPtr)Marshal.SizeOf<SECURITY_CAPABILITIES>(), IntPtr.Zero, IntPtr.Zero))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }
                }
                else if (options.Mode != IsolationMode.None)
                {
                    token = CreateToken(options);
                }

                var commandLine = ($"\"{options.Executable}\" {options.Arguments}" + "\0").ToCharArray();
                var flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT;
                var variables = System.Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>()
                    .ToDictionary(e => (string)e.Key, e => (string?)e.Value ?? string.Empty, StringComparer.OrdinalIgnoreCase);
                foreach (var pair in options.Environment)
                {
                    variables[pair.Key] = pair.Value;
                }

                var block = new StringBuilder();
                foreach (var pair in variables.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
                {
                    block.Append(pair.Key).Append('=').Append(pair.Value).Append('\0');
                }

                var environment = Marshal.StringToHGlobalUni(block.Append('\0').ToString());
                allocations.Add(environment);
                PROCESS_INFORMATION info;
                var created = token != null
                    ? CreateProcessAsUserW(token, options.Executable, commandLine, IntPtr.Zero, IntPtr.Zero, writePipe != null, flags, environment, options.WorkingDirectory, ref startup, out info)
                    : CreateProcessW(options.Executable, commandLine, IntPtr.Zero, IntPtr.Zero, writePipe != null, flags, environment, options.WorkingDirectory, ref startup, out info);
                if (!created)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                try
                {
                    job.Assign(info.hProcess);
                    var process = Process.GetProcessById(info.dwProcessId);
                    _ = process.Handle;
                    if (ResumeThread(info.hThread) == uint.MaxValue)
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }

                    if (readPipe != null)
                    {
                        writePipe!.Dispose();
                        var output = options.Output!;
                        var reader = new System.IO.StreamReader(new System.IO.FileStream(readPipe, System.IO.FileAccess.Read, 4096, false));
                        readPipe = null;
                        _ = System.Threading.Tasks.Task.Run(() =>
                        {
                            using (reader)
                            {
                                string? line;
                                while ((line = reader.ReadLine()) != null)
                                {
                                    lock (output)
                                    {
                                        output.AppendLine(line);
                                    }
                                }
                            }
                        });
                    }

                    return process;
                }
                catch
                {
                    TerminateProcess(info.hProcess, 1);
                    throw;
                }
                finally
                {
                    CloseHandle(info.hThread);
                    CloseHandle(info.hProcess);
                }
            }
            finally
            {
                token?.Dispose();
                readPipe?.Dispose();
                writePipe?.Dispose();
                DeleteProcThreadAttributeList(attributeList);
                Marshal.FreeHGlobal(attributeList);
                foreach (var allocation in allocations)
                {
                    Marshal.FreeHGlobal(allocation);
                }
            }
        }

        /// <summary>Reads the integrity level RID of a running process (for evidence in the tests).</summary>
        public static int GetIntegrityRid(Process process)
        {
            if (!OpenProcessToken(process.Handle, TOKEN_QUERY, out var token))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            using (token)
            {
                GetTokenInformation(token, TokenIntegrityLevel, IntPtr.Zero, 0, out var length);
                var buffer = Marshal.AllocHGlobal(length);
                try
                {
                    if (!GetTokenInformation(token, TokenIntegrityLevel, buffer, length, out _))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }

                    var label = Marshal.PtrToStructure<TOKEN_MANDATORY_LABEL>(buffer);
                    var sid = new SecurityIdentifier(label.Label.Sid);
                    var value = sid.Value;
                    return int.Parse(value.Substring(value.LastIndexOf('-') + 1), System.Globalization.CultureInfo.InvariantCulture);
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
        }

        private static SafeAccessTokenHandle CreateToken(IsolatedLaunchOptions options)
        {
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID | READ_CONTROL | WRITE_DAC, out var current))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            using (current)
            {
                SafeAccessTokenHandle result;
                if (options.Mode == IsolationMode.RestrictedToken)
                {
                    var sids = options.RestrictingSids ?? DefaultRestrictingSids;
                    var allocations = new List<IntPtr>();
                    var array = Marshal.AllocHGlobal(sids.Count * Marshal.SizeOf<SID_AND_ATTRIBUTES>());
                    try
                    {
                        for (var i = 0; i < sids.Count; i++)
                        {
                            Marshal.StructureToPtr(new SID_AND_ATTRIBUTES { Sid = Allocate(sids[i], allocations) }, array + (i * Marshal.SizeOf<SID_AND_ATTRIBUTES>()), false);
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

                    // Objects the restricted process creates (and its own process/thread objects) must pass the
                    // restricting-SID check too: the default DACL grants the user, SYSTEM and RESTRICTED.
                    var user = WindowsIdentity.GetCurrent().User!.Value;
                    var sddl = $"D:(A;;GA;;;{user})(A;;GA;;;SY)(A;;GA;;;RC)";
                    SetDefaultDacl(result, sddl);

                    // The token object itself keeps the caller's DACL: without RESTRICTED in it the process cannot
                    // even query its own token (ASP.NET does, for example to secure its compilation mutex).
                    SetObjectDacl(result, sddl);
                }
                else
                {
                    if (!DuplicateTokenEx(current, MAXIMUM_ALLOWED, IntPtr.Zero, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out result))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }

                    SetIntegrity(result, new SecurityIdentifier("S-1-16-4096")); // Low
                }

                return result;
            }
        }

        private static void SetDefaultDacl(SafeAccessTokenHandle token, string sddl)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var descriptor, IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                GetSecurityDescriptorDacl(descriptor, out _, out var dacl, out _);
                var info = Marshal.AllocHGlobal(Marshal.SizeOf<TOKEN_DEFAULT_DACL>());
                try
                {
                    Marshal.StructureToPtr(new TOKEN_DEFAULT_DACL { DefaultDacl = dacl }, info, false);
                    if (!SetTokenInformation(token, TokenDefaultDacl, info, Marshal.SizeOf<TOKEN_DEFAULT_DACL>()))
                    {
                        throw new Win32Exception(Marshal.GetLastWin32Error());
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(info);
                }
            }
            finally
            {
                LocalFree(descriptor);
            }
        }

        private static void SetObjectDacl(SafeAccessTokenHandle token, string sddl)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var descriptor, IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                if (!SetKernelObjectSecurity(token, DACL_SECURITY_INFORMATION, descriptor))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }
            finally
            {
                LocalFree(descriptor);
            }
        }

        private static void SetIntegrity(SafeAccessTokenHandle token, SecurityIdentifier level)
        {
            var allocations = new List<IntPtr>();
            var info = Marshal.AllocHGlobal(Marshal.SizeOf<TOKEN_MANDATORY_LABEL>());
            try
            {
                Marshal.StructureToPtr(new TOKEN_MANDATORY_LABEL { Label = new SID_AND_ATTRIBUTES { Sid = Allocate(level, allocations), Attributes = SE_GROUP_INTEGRITY } }, info, false);
                if (!SetTokenInformation(token, TokenIntegrityLevel, info, Marshal.SizeOf<TOKEN_MANDATORY_LABEL>() + level.BinaryLength))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }
            finally
            {
                Marshal.FreeHGlobal(info);
                allocations.ForEach(Marshal.FreeHGlobal);
            }
        }

        private static IntPtr Allocate(SecurityIdentifier sid, List<IntPtr> allocations)
        {
            var bytes = new byte[sid.BinaryLength];
            sid.GetBinaryForm(bytes, 0);
            var pointer = Marshal.AllocHGlobal(bytes.Length);
            Marshal.Copy(bytes, 0, pointer, bytes.Length);
            allocations.Add(pointer);
            return pointer;
        }
    }

    /// <summary>A per-user AppContainer profile created for one experiment and deleted on dispose.</summary>
    public sealed class AppContainerProfile : IDisposable
    {
        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        private static extern int CreateAppContainerProfile(string name, string displayName, string description, IntPtr capabilities, uint count, out IntPtr sid);

        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        private static extern int DeriveAppContainerSidFromAppContainerName(string name, out IntPtr sid);

        [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
        private static extern int DeleteAppContainerProfile(string name);

        [DllImport("advapi32.dll")]
        private static extern IntPtr FreeSid(IntPtr sid);

        private const int HRESULT_ALREADY_EXISTS = unchecked((int)0x800700B7);

        public AppContainerProfile(string name)
        {
            Name = name;
            var hr = CreateAppContainerProfile(name, name, "uHost isolation lab (temporary)", IntPtr.Zero, 0, out var sid);
            if (hr == HRESULT_ALREADY_EXISTS)
            {
                hr = DeriveAppContainerSidFromAppContainerName(name, out sid);
            }

            Marshal.ThrowExceptionForHR(hr);
            try
            {
                Sid = new SecurityIdentifier(sid);
            }
            finally
            {
                FreeSid(sid);
            }
        }

        public string Name { get; }

        public SecurityIdentifier Sid { get; }

        public void Dispose() => DeleteAppContainerProfile(Name);
    }
}
