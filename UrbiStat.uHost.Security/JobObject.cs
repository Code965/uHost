// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// A Windows Job Object that contains one IIS Express process and every process it creates
    /// (compilers, ANCM out-of-process hosts). Limits enforced by the kernel, not by uHost code:
    /// <list type="bullet">
    /// <item>KILL_ON_JOB_CLOSE: when uHost exits (or the job is disposed) the whole tree is terminated, so no
    /// orphaned web server keeps running with the user's identity;</item>
    /// <item>no BREAKAWAY_OK / SILENT_BREAKAWAY_OK: child processes cannot leave the job;</item>
    /// <item>DIE_ON_UNHANDLED_EXCEPTION: no Windows Error Reporting dialog keeps a crashed process alive;</item>
    /// <item>UI restrictions: no access to the clipboard, global atoms, other processes' USER handles, desktop
    /// switching, system parameters, display settings or ExitWindows.</item>
    /// </list>
    /// The job does not restrict file system or network access: that requires a different token
    /// (see docs/security/WINDOWS_ISOLATION.md and the isolation lab).
    /// </summary>
    public sealed class JobObject : IDisposable
    {
        private const int JobObjectBasicUIRestrictions = 4;
        private const int JobObjectExtendedLimitInformation = 9;

        private const uint JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008;
        private const uint JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400;
        private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;

        private const uint JOB_OBJECT_UILIMIT_HANDLES = 0x00000001;
        private const uint JOB_OBJECT_UILIMIT_READCLIPBOARD = 0x00000002;
        private const uint JOB_OBJECT_UILIMIT_WRITECLIPBOARD = 0x00000004;
        private const uint JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS = 0x00000008;
        private const uint JOB_OBJECT_UILIMIT_DISPLAYSETTINGS = 0x00000010;
        private const uint JOB_OBJECT_UILIMIT_GLOBALATOMS = 0x00000020;
        private const uint JOB_OBJECT_UILIMIT_DESKTOP = 0x00000040;
        private const uint JOB_OBJECT_UILIMIT_EXITWINDOWS = 0x00000080;

        public const uint DefaultUIRestrictions =
            JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
            JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
            JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS;

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
        {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct IO_COUNTERS
        {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        {
            public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
            public IO_COUNTERS IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct JOBOBJECT_BASIC_UI_RESTRICTIONS
        {
            public uint UIRestrictionsClass;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetInformationJobObject(SafeFileHandle hJob, int infoClass, IntPtr lpInfo, int cbInfoLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryInformationJobObject(SafeFileHandle hJob, int infoClass, IntPtr lpInfo, int cbInfoLength, IntPtr lpReturnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AssignProcessToJobObject(SafeFileHandle hJob, IntPtr hProcess);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsProcessInJob(IntPtr hProcess, SafeFileHandle hJob, [MarshalAs(UnmanagedType.Bool)] out bool result);

        private readonly SafeFileHandle _handle;

        /// <param name="activeProcessLimit">Maximum number of processes in the job; 0 = no limit.</param>
        public JobObject(uint activeProcessLimit = 0, uint uiRestrictions = DefaultUIRestrictions)
        {
            _handle = CreateJobObjectW(IntPtr.Zero, null);
            if (_handle.IsInvalid)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                var limits = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
                if (activeProcessLimit > 0)
                {
                    limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                    limits.BasicLimitInformation.ActiveProcessLimit = activeProcessLimit;
                }

                Set(JobObjectExtendedLimitInformation, limits);
                if (uiRestrictions != 0)
                {
                    Set(JobObjectBasicUIRestrictions, new JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass = uiRestrictions });
                }
            }
            catch
            {
                _handle.Dispose();
                throw;
            }
        }

        /// <summary>The limit flags currently applied by the kernel (read back from the job).</summary>
        public uint LimitFlags => Query<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(JobObjectExtendedLimitInformation).BasicLimitInformation.LimitFlags;

        /// <summary>The UI restrictions currently applied by the kernel (read back from the job).</summary>
        public uint UIRestrictions => Query<JOBOBJECT_BASIC_UI_RESTRICTIONS>(JobObjectBasicUIRestrictions).UIRestrictionsClass;

        public static bool KillOnCloseFlagSet(uint flags) => (flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) != 0;

        /// <summary>Assigns a process (handle with PROCESS_SET_QUOTA | PROCESS_TERMINATE). Throws on failure.</summary>
        public void Assign(IntPtr processHandle)
        {
            if (!AssignProcessToJobObject(_handle, processHandle))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }
        }

        public bool Contains(SafeProcessHandle process)
        {
            var added = false;
            process.DangerousAddRef(ref added);
            try
            {
                if (!IsProcessInJob(process.DangerousGetHandle(), _handle, out var result))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                return result;
            }
            finally
            {
                if (added)
                {
                    process.DangerousRelease();
                }
            }
        }

        /// <summary>Closes the job handle: with KILL_ON_JOB_CLOSE every process still in the job is terminated.</summary>
        public void Dispose() => _handle.Dispose();

        private void Set<T>(int infoClass, T value)
            where T : struct
        {
            var size = Marshal.SizeOf<T>();
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                Marshal.StructureToPtr(value, buffer, false);
                if (!SetInformationJobObject(_handle, infoClass, buffer, size))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private T Query<T>(int infoClass)
            where T : struct
        {
            var size = Marshal.SizeOf<T>();
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                if (!QueryInformationJobObject(_handle, infoClass, buffer, size, IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                return Marshal.PtrToStructure<T>(buffer);
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }
}
