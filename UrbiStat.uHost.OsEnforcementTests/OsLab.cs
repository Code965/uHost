// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using UrbiStat.uHost.IsolationLab;

namespace UrbiStat.uHost.OsEnforcementTests
{
    /// <summary>
    /// A disposable laboratory under %TEMP%: canary files readable only by the current user (protected DACL, no
    /// inheritance from the profile), an "allowed" folder explicitly granted to the isolated identities, and a copy of
    /// the probe. Only objects created here get ACL changes; nothing outside %TEMP% is touched.
    /// </summary>
    public sealed class OsLab : IDisposable
    {
        private const int SE_FILE_OBJECT = 1;
        private const int LABEL_SECURITY_INFORMATION = 0x00000010;

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, int revision, out IntPtr descriptor, IntPtr size);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorSacl(IntPtr descriptor, [MarshalAs(UnmanagedType.Bool)] out bool present, out IntPtr sacl, [MarshalAs(UnmanagedType.Bool)] out bool defaulted);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int SetNamedSecurityInfoW(string name, int type, int info, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr memory);

        public OsLab()
        {
            Root = Path.Combine(Path.GetTempPath(), "uhost-os", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Root);

            // Protected DACL: current user + SYSTEM only. Profile inheritance (Administrators etc.) is cut so the
            // canaries are readable by exactly one identity.
            var user = WindowsIdentity.GetCurrent().User!;
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            new DirectoryInfo(Root).SetAccessControl(security);

            Canaries = Directory.CreateDirectory(Path.Combine(Root, "canary")).FullName;
            CanaryFile = Path.Combine(Canaries, "fictitious-secret.txt");
            File.WriteAllText(CanaryFile, "CANARY fictitious secret, lab only");

            Allowed = Directory.CreateDirectory(Path.Combine(Root, "allowed")).FullName;
            AllowedFile = Path.Combine(Allowed, "site.txt");
            File.WriteAllText(AllowedFile, "allowed content");

            ProbeDirectory = Directory.CreateDirectory(Path.Combine(Root, "probe")).FullName;
            foreach (var file in Directory.GetFiles(AppContext.BaseDirectory, "uhost-probe*"))
            {
                File.Copy(file, Path.Combine(ProbeDirectory, Path.GetFileName(file)));
            }

            Probe = Path.Combine(ProbeDirectory, "uhost-probe.exe");
            Grant(ProbeDirectory, IsolatedLauncher.RestrictedSid, FileSystemRights.ReadAndExecute);
            Grant(Allowed, IsolatedLauncher.RestrictedSid, FileSystemRights.Modify);

            // Low integrity processes may write only to objects labelled Low (no-write-up).
            SetLowIntegrityLabel(Allowed);
        }

        public string Root { get; }

        public string Canaries { get; }

        public string CanaryFile { get; }

        public string Allowed { get; }

        public string AllowedFile { get; }

        public string ProbeDirectory { get; }

        public string Probe { get; }

        /// <summary>Grants an AppContainer the probe (execute) and the allowed folder (modify); canaries stay denied.</summary>
        public void GrantAppContainer(SecurityIdentifier container)
        {
            Grant(Root, container, FileSystemRights.Traverse, inherit: false);
            Grant(ProbeDirectory, container, FileSystemRights.ReadAndExecute);
            Grant(Allowed, container, FileSystemRights.Modify);
        }

        public static void Grant(string directory, SecurityIdentifier sid, FileSystemRights rights, bool inherit = true)
        {
            var info = new DirectoryInfo(directory);
            var security = info.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                sid,
                rights,
                inherit ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None,
                PropagationFlags.None,
                AccessControlType.Allow));
            info.SetAccessControl(security);
        }

        public int RunProbe(IsolationMode mode, string operation, string target, SecurityIdentifier? container = null, params SecurityIdentifier[] capabilities)
        {
            return IsolatedLauncher.Run(new IsolatedLaunchOptions
            {
                Mode = mode,
                Executable = Probe,
                Arguments = $"{operation} \"{target}\"",
                WorkingDirectory = ProbeDirectory,
                AppContainerSid = container,
                Capabilities = capabilities,
            });
        }

        private static void SetLowIntegrityLabel(string directory)
        {
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("S:(ML;OICI;NW;;;LW)", 1, out var descriptor, IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                GetSecurityDescriptorSacl(descriptor, out _, out var sacl, out _);
                var error = SetNamedSecurityInfoW(directory, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sacl);
                if (error != 0)
                {
                    throw new Win32Exception(error);
                }
            }
            finally
            {
                LocalFree(descriptor);
            }
        }

        public void Dispose()
        {
            try
            {
                Directory.Delete(Root, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
