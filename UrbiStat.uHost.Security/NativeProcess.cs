// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Starts a process with CreateProcessW so that ONLY explicitly listed handles are inherited
    /// (PROC_THREAD_ATTRIBUTE_HANDLE_LIST). System.Diagnostics.Process with UseShellExecute=false makes the child
    /// inherit every inheritable handle of uHost (log files, pipes, sockets); IIS Express and the hosted web
    /// application must not receive them. No shell, no elevation, explicit environment block and working folder.
    /// </summary>
    internal static class NativeProcess
    {
        private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
        private const uint CREATE_UNICODE_ENVIRONMENT = 0x00000400;
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint CREATE_SUSPENDED = 0x00000004;
        private const int STARTF_USESTDHANDLES = 0x00000100;
        private const int STARTF_USESHOWWINDOW = 0x00000001;
        private const short SW_HIDE = 0;
        private const int HANDLE_FLAG_INHERIT = 0x00000001;
        private static readonly IntPtr PROC_THREAD_ATTRIBUTE_HANDLE_LIST = (IntPtr)0x00020002;
        private const uint TOKEN_QUERY = 0x0008;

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
        private struct SECURITY_ATTRIBUTES
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessW(
            string lpApplicationName,
            [In, Out] char[] lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOEX lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreatePipe(out SafeFileHandle hReadPipe, out SafeFileHandle hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, int nSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetHandleInformation(SafeHandle hObject, int dwMask, int dwFlags);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

        [DllImport("kernel32.dll")]
        private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessAsUserW(
            SafeAccessTokenHandle hToken,
            string lpApplicationName,
            [In, Out] char[] lpCommandLine,
            IntPtr lpProcessAttributes,
            IntPtr lpThreadAttributes,
            [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
            uint dwCreationFlags,
            IntPtr lpEnvironment,
            string lpCurrentDirectory,
            ref STARTUPINFOEX lpStartupInfo,
            out PROCESS_INFORMATION lpProcessInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr hThread);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool OpenProcessToken(SafeProcessHandle processHandle, uint desiredAccess, out SafeAccessTokenHandle tokenHandle);

        public sealed class Started
        {
            public Started(Process process, Func<string> output)
            {
                Process = process;
                Output = output;
            }

            public Process Process { get; }

            /// <summary>Captured stdout/stderr (bounded).</summary>
            public Func<string> Output { get; }
        }

        /// <param name="job">
        /// When set, the process is created suspended, assigned to the job and only then resumed, so it never runs
        /// (nor creates children) outside the job. If the assignment fails the process is terminated (fail secure).
        /// </param>
        /// <param name="token">When set, the process runs with this (restricted) primary token derived from uHost's own.</param>
        public static Started Start(string executable, string arguments, string workingDirectory, IDictionary<string, string?> environment, JobObject? job = null, SafeAccessTokenHandle? token = null)
        {
            var inheritable = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf<SECURITY_ATTRIBUTES>(), bInheritHandle = 1 };
            if (!CreatePipe(out var readPipe, out var writePipe, ref inheritable, 0))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            // The parent's read end must never be inherited.
            SetHandleInformation(readPipe, HANDLE_FLAG_INHERIT, 0);
            using var nul = new FileStream("NUL", FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.None);
            var nulHandle = nul.SafeFileHandle;
            SetHandleInformation(nulHandle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

            var size = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref size);
            var attributeList = Marshal.AllocHGlobal(size);
            var handles = Marshal.AllocHGlobal(IntPtr.Size * 2);
            var environmentBlock = IntPtr.Zero;
            try
            {
                if (!InitializeProcThreadAttributeList(attributeList, 1, 0, ref size))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                Marshal.WriteIntPtr(handles, 0, writePipe.DangerousGetHandle());
                Marshal.WriteIntPtr(handles, IntPtr.Size, nulHandle.DangerousGetHandle());
                if (!UpdateProcThreadAttribute(attributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles, (IntPtr)(IntPtr.Size * 2), IntPtr.Zero, IntPtr.Zero))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                var startup = new STARTUPINFOEX
                {
                    StartupInfo = new STARTUPINFO
                    {
                        cb = Marshal.SizeOf<STARTUPINFOEX>(),
                        dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW,
                        wShowWindow = SW_HIDE,
                        hStdInput = nulHandle.DangerousGetHandle(),
                        hStdOutput = writePipe.DangerousGetHandle(),
                        hStdError = writePipe.DangerousGetHandle(),
                    },
                    lpAttributeList = attributeList,
                };

                environmentBlock = Marshal.StringToHGlobalUni(BuildEnvironmentBlock(environment));
                var commandLine = ($"\"{executable}\" {arguments}" + "\0").ToCharArray();
                var flags = EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW | (job != null ? CREATE_SUSPENDED : 0);
                PROCESS_INFORMATION info;
                var created = token == null
                    ? CreateProcessW(executable, commandLine, IntPtr.Zero, IntPtr.Zero, true, flags, environmentBlock, workingDirectory, ref startup, out info)
                    : CreateProcessAsUserW(token, executable, commandLine, IntPtr.Zero, IntPtr.Zero, true, flags, environmentBlock, workingDirectory, ref startup, out info);
                if (!created)
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                if (job != null)
                {
                    try
                    {
                        job.Assign(info.hProcess);
                        if (ResumeThread(info.hThread) == uint.MaxValue)
                        {
                            throw new Win32Exception(Marshal.GetLastWin32Error());
                        }
                    }
                    catch
                    {
                        TerminateProcess(info.hProcess, 1);
                        CloseHandle(info.hThread);
                        CloseHandle(info.hProcess);
                        throw;
                    }
                }

                CloseHandle(info.hThread);
                Process process;
                try
                {
                    process = Process.GetProcessById(info.dwProcessId);
                    _ = process.Handle; // keep a handle so the process object stays valid after exit
                }
                finally
                {
                    CloseHandle(info.hProcess);
                }

                writePipe.Dispose();
                var buffer = new StringBuilder();
                var reader = new StreamReader(new FileStream(readPipe, FileAccess.Read, 4096, false), Encoding.Default);
                _ = Task.Run(() =>
                {
                    var chunk = new char[1024];
                    int read;
                    try
                    {
                        while ((read = reader.Read(chunk, 0, chunk.Length)) > 0)
                        {
                            lock (buffer)
                            {
                                if (buffer.Length < 64 * 1024)
                                {
                                    buffer.Append(chunk, 0, read);
                                }
                            }
                        }
                    }
                    catch (IOException)
                    {
                    }
                    finally
                    {
                        reader.Dispose();
                    }
                });

                return new Started(process, () =>
                {
                    lock (buffer)
                    {
                        return buffer.ToString();
                    }
                });
            }
            finally
            {
                DeleteProcThreadAttributeList(attributeList);
                Marshal.FreeHGlobal(attributeList);
                Marshal.FreeHGlobal(handles);
                if (environmentBlock != IntPtr.Zero)
                {
                    Marshal.FreeHGlobal(environmentBlock);
                }

                if (!writePipe.IsClosed)
                {
                    writePipe.Dispose();
                }
            }
        }

        /// <summary>Returns the SID of the user owning the process, or null when it cannot be read (another user).</summary>
        public static string? GetOwnerSid(Process process)
        {
            try
            {
                if (!OpenProcessToken(process.SafeHandle, TOKEN_QUERY, out var token))
                {
                    return null;
                }

                using (token)
                using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
                {
                    return identity.User?.Value;
                }
            }
            catch (Exception ex) when (ex is Win32Exception || ex is InvalidOperationException || ex is UnauthorizedAccessException || ex is ArgumentException)
            {
                return null;
            }
        }

        internal static string BuildEnvironmentBlock(IDictionary<string, string?> environment)
        {
            var builder = new StringBuilder();
            foreach (var pair in environment.Where(p => p.Value != null && p.Key.Length > 0 && !p.Key.Contains('=', StringComparison.Ordinal))
                         .OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
            {
                builder.Append(pair.Key).Append('=').Append(pair.Value).Append('\0');
            }

            builder.Append('\0');
            return builder.ToString();
        }
    }
}
