// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace UrbiStat.uHost.IsolationLab
{
    /// <summary>
    /// A dedicated local Windows account for the isolation lab, created ONLY in an authorized VM by
    /// tools/isolation-lab/New-UHostLabIdentity.ps1 (and removed by Remove-UHostLabIdentity.ps1). The script stores the
    /// random password protected with DPAPI (CurrentUser) in %LOCALAPPDATA%\UrbiStat\uHost-lab\lab-identity.json; it is
    /// never written in clear text, logged or committed.
    /// </summary>
    public sealed class LabIdentity
    {
        private const int LOGON_WITH_PROFILE = 0x00000001;
        private const uint CREATE_NO_WINDOW = 0x08000000;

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
        private struct PROCESS_INFORMATION
        {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateProcessWithLogonW(string user, string domain, IntPtr password, int logonFlags, string application, [In, Out] char[] commandLine, uint creationFlags, IntPtr environment, string currentDirectory, ref STARTUPINFO startup, out PROCESS_INFORMATION information);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        private readonly byte[] _protectedPassword;

        private LabIdentity(string userName, byte[] protectedPassword, System.Security.Principal.SecurityIdentifier sid)
        {
            UserName = userName;
            _protectedPassword = protectedPassword;
            Sid = sid;
        }

        public static string StoreFile => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UrbiStat", "uHost-lab", "lab-identity.json");

        public string UserName { get; }

        public System.Security.Principal.SecurityIdentifier Sid { get; }

        /// <summary>Loads the provisioned lab identity, or returns null with the reason when it does not exist.</summary>
        public static LabIdentity? TryLoad(out string reason)
        {
            if (!File.Exists(StoreFile))
            {
                reason = $"No lab identity provisioned ({StoreFile} not found). Run tools/isolation-lab/New-UHostLabIdentity.ps1 in an authorized VM.";
                return null;
            }

            using var document = JsonDocument.Parse(File.ReadAllText(StoreFile));
            var user = document.RootElement.GetProperty("UserName").GetString()!;
            var sid = new System.Security.Principal.SecurityIdentifier(document.RootElement.GetProperty("Sid").GetString()!);
            var secret = Convert.FromBase64String(document.RootElement.GetProperty("ProtectedPassword").GetString()!);
            reason = string.Empty;
            return new LabIdentity(user, secret, sid);
        }

        /// <summary>Runs a short-lived process as the lab identity (seclogon) and returns its exit code.</summary>
        public int Run(string executable, string arguments, string workingDirectory, int timeoutMilliseconds = 60000)
        {
            var password = ProtectedData.Unprotect(_protectedPassword, null, DataProtectionScope.CurrentUser);
            var unmanaged = IntPtr.Zero;
            try
            {
                var text = Encoding.Unicode.GetString(password);
                unmanaged = Marshal.StringToHGlobalUni(text);
                var startup = new STARTUPINFO { cb = Marshal.SizeOf<STARTUPINFO>() };
                var commandLine = ($"\"{executable}\" {arguments}" + "\0").ToCharArray();
                if (!CreateProcessWithLogonW(UserName, ".", unmanaged, LOGON_WITH_PROFILE, executable, commandLine, CREATE_NO_WINDOW, IntPtr.Zero, workingDirectory, ref startup, out var info))
                {
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                }

                try
                {
                    if (WaitForSingleObject(info.hProcess, (uint)timeoutMilliseconds) != 0)
                    {
                        throw new TimeoutException($"{executable} did not exit as {UserName}.");
                    }

                    GetExitCodeProcess(info.hProcess, out var exitCode);
                    return unchecked((int)exitCode);
                }
                finally
                {
                    CloseHandle(info.hThread);
                    CloseHandle(info.hProcess);
                }
            }
            finally
            {
                if (unmanaged != IntPtr.Zero)
                {
                    Marshal.ZeroFreeGlobalAllocUnicode(unmanaged);
                }

                CryptographicOperations.ZeroMemory(password);
            }
        }
    }
}
