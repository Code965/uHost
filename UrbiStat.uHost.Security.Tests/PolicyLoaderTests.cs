// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System.IO;
using System.Linq;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class PolicyLoaderTests
    {
        [Fact]
        public void SecureDefaultsWithoutAnyFile()
        {
            using var lab = new Lab();
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.True(settings.DefaultDeny);
            Assert.False(settings.AllowNetworkPaths);
            Assert.False(settings.AllowExternalConnections);
            Assert.False(settings.AllowExternalLinks);
            Assert.False(settings.AllowElevation);
            Assert.False(settings.AllowNonLocalBindings);
            Assert.False(settings.AllowReparsePoints);
            Assert.True(settings.EnableAuditLog);
            Assert.True(settings.EnableAutomaticBackup);
            Assert.True(settings.EncryptBackups);
            Assert.Empty(settings.AllowedPaths);
            Assert.NotEmpty(settings.DeniedPaths); // built-in sensitive locations
        }

        [Fact]
        public void UserCannotRelaxEnterpriseRestrictions()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowElevation = false, AllowNetworkPaths = false, AllowExternalConnections = false });
            lab.WriteUserSettings(new { AllowElevation = true, AllowNetworkPaths = true, AllowExternalConnections = true, AllowNonLocalBindings = true, DefaultAccess = "Allow" });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.False(settings.AllowElevation);
            Assert.False(settings.AllowNetworkPaths);
            Assert.False(settings.AllowExternalConnections);
            Assert.False(settings.AllowNonLocalBindings);
            Assert.True(settings.DefaultDeny);
            Assert.Contains(settings.Warnings, w => w.Contains("DefaultAccess"));
        }

        [Fact]
        public void UserCannotEnableElevationWithoutEnterprisePolicy()
        {
            using var lab = new Lab();
            lab.WriteUserSettings(new { AllowElevation = true });
            Assert.False(SecurityPolicyLoader.Load(lab.Paths).AllowElevation);
        }

        [Fact]
        public void UserCanRestrictFurther()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowExternalLinks = true });
            lab.WriteUserSettings(new { AllowExternalLinks = false });
            Assert.False(SecurityPolicyLoader.Load(lab.Paths).AllowExternalLinks);
        }

        [Fact]
        public void UserCannotDisableEnterpriseForcedAuditOrBackup()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { EnableAuditLog = true, EnableAutomaticBackup = true, EncryptBackups = true });
            lab.WriteUserSettings(new { EnableAuditLog = false, EnableAutomaticBackup = false, EncryptBackups = false });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.True(settings.EnableAuditLog);
            Assert.True(settings.EnableAutomaticBackup);
            Assert.True(settings.EncryptBackups);
        }

        [Fact]
        public void UserRulesIgnoredWhenEnterpriseDisablesThem()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowUserPathRules = false });
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = lab.Projects, Permission = "ReadWrite" } } });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Empty(settings.AllowedPaths);
            Assert.False(settings.AllowUserPathRules);
        }

        [Fact]
        public void UserRulesCappedByEnterpriseCeiling()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { MaxUserPermission = "Read" });
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = lab.Projects, Permission = "Full" } } });
            var rule = Assert.Single(SecurityPolicyLoader.Load(lab.Paths).AllowedPaths);
            Assert.Equal(FilePermission.Read, rule.Permission);
        }

        [Theory]
        [InlineData(@"C:\")]
        [InlineData("%USERPROFILE%")]
        [InlineData("%APPDATA%")]
        [InlineData("%LOCALAPPDATA%")]
        public void UserCannotGrantBroadLocations(string path)
        {
            using var lab = new Lab();
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = path, Permission = "Read", Recursive = true } } });
            Assert.Empty(SecurityPolicyLoader.Load(lab.Paths).AllowedPaths);
        }

        [Fact]
        public void InvalidRulesAreIgnoredNotWidened()
        {
            using var lab = new Lab();
            lab.WriteUserSettings(new
            {
                AllowedPaths = new object[]
                {
                    new { Path = @"..\relative", Permission = "Read" },
                    new { Path = @"\\server\share", Permission = "Read" },
                    new { Path = lab.Projects, Permission = "EverythingPlease" },
                },
            });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Empty(settings.AllowedPaths);
            Assert.Equal(3, settings.Warnings.Count(w => w.Contains("ignored")));
        }

        [Fact]
        public void CorruptedEnterprisePolicyFallsBackToSecureDefaults()
        {
            using var lab = new Lab();
            Directory.CreateDirectory(Path.GetDirectoryName(lab.Paths.EnterprisePolicyFile)!);
            File.WriteAllText(lab.Paths.EnterprisePolicyFile, "{ not json");
            lab.WriteUserSettings(new { AllowExternalLinks = true });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.True(settings.EnterprisePolicyRejected);
            Assert.False(settings.AllowExternalLinks);
        }

        [Fact]
        public void UserWritableEnterprisePolicyIsRejected()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowElevation = true, AllowExternalLinks = true });
            var paths = new SecurityPaths { DataDirectory = lab.Paths.DataDirectory, EnterprisePolicyFile = lab.Paths.EnterprisePolicyFile, SkipEnterpriseAclCheck = false };
            var settings = SecurityPolicyLoader.Load(paths);

            // The lab folder in %TEMP% is writable by the current (non-admin) user, so the policy cannot be trusted.
            Assert.True(settings.EnterprisePolicyRejected);
            Assert.False(settings.AllowElevation);
        }

        [Fact]
        public void PolicyOwnedByAStandardUserIsRejectedEvenWithAnAdminOnlyDacl()
        {
            // Independent verification 1.1, gap 1: the user creates the policy, then leaves only SYSTEM/Administrators
            // write ACEs (plus its own read) while remaining the owner. The ACL alone looks administrative.
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowElevation = true, AllowExternalLinks = true, AllowNetworkPaths = true });
            var file = new FileInfo(lab.Paths.EnterprisePolicyFile);
            var user = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
            var forged = new System.Security.AccessControl.FileSecurity();
            // Explicit owner = the user's own SID: an elevated administrator (e.g. a CI runner) would otherwise create the
            // file owned by BUILTIN\Administrators, and the scenario under test (a user-owned policy) would not happen.
            forged.SetOwner(user);
            forged.SetAccessRuleProtection(true, false);
            forged.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-18"), System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            forged.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(new System.Security.Principal.SecurityIdentifier("S-1-5-32-544"), System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
            forged.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(user, System.Security.AccessControl.FileSystemRights.Read, System.Security.AccessControl.AccessControlType.Allow));
            file.SetAccessControl(forged);
            try
            {
                Assert.False(SecureDirectory.IsWritableByNonAdministrators(file.FullName)); // the ACL alone looks trusted
                Assert.False(SecureDirectory.IsAdministrativelyProtected(file.FullName, out var reason));
                Assert.Contains("owned by", reason);

                var paths = new SecurityPaths { DataDirectory = lab.Paths.DataDirectory, EnterprisePolicyFile = file.FullName, SkipEnterpriseAclCheck = false };
                var settings = SecurityPolicyLoader.Load(paths);
                Assert.True(settings.EnterprisePolicyRejected);
                Assert.False(settings.AllowElevation);
                Assert.False(settings.AllowNetworkPaths);
            }
            finally
            {
                // As owner the user can always restore its access (the very reason the owner check is needed).
                var restore = new System.Security.AccessControl.FileSecurity();
                restore.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(user, System.Security.AccessControl.FileSystemRights.FullControl, System.Security.AccessControl.AccessControlType.Allow));
                file.SetAccessControl(restore);
            }
        }

        [Fact]
        public void BuiltInDenyCoversSshFolder()
        {
            using var lab = new Lab();
            var ssh = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.UserProfile), ".ssh", "id_rsa");
            var context = lab.Context();
            Assert.False(context.Policy.Evaluate(ssh, FilePermission.Read).Allowed);
        }
    }
}
