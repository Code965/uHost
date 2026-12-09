// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    /// <summary>
    /// Site physical paths checked on every IIS Express start, and the restricted-token grants (fictitious data in %TEMP%).
    /// </summary>
    public class SiteStartPathTests
    {
        [Fact]
        public void OrdinaryProjectFolderIsAccepted()
        {
            using var lab = new Lab();
            var site = Directory.CreateDirectory(Path.Combine(lab.Projects, "uGeo")).FullName;
            Assert.Null(SecureProcessLauncher.CheckSitePhysicalPath(site, lab.Context().Settings));
        }

        [Fact]
        public void BroadSensitiveAndNetworkFoldersAreRefused()
        {
            using var lab = new Lab();
            var settings = lab.Context().Settings;
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);

            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(Path.GetPathRoot(lab.Root)!, settings));
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(profile, settings));
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(windows, settings));
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(programFiles, settings));
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(Path.Combine(profile, ".ssh"), settings));
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(Path.Combine(profile, "AppData"), settings)); // contains sensitive folders
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(@"\\server.invalid\share\site", settings));
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath("relative\\site", settings));
        }

        [Fact]
        public void DeniedFolderIsRefusedWithoutAnyAllowRule()
        {
            using var lab = new Lab();
            var denied = Directory.CreateDirectory(Path.Combine(lab.Outside, "secret")).FullName;
            lab.WriteEnterprisePolicy(new { DeniedPaths = new[] { new { Path = denied } } });
            var settings = lab.Context().Settings;
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(denied, settings));
            Assert.NotNull(SecureProcessLauncher.CheckSitePhysicalPath(Path.Combine(denied, "site"), settings));
            Assert.Null(SecureProcessLauncher.CheckSitePhysicalPath(Path.Combine(lab.Outside, "other"), settings));
        }

        [Fact]
        public void RestrictedGrantRefusesFolderWithDenyRuleInside()
        {
            using var lab = new Lab();
            var site = Directory.CreateDirectory(Path.Combine(lab.Projects, "uGeo")).FullName;
            var secret = Directory.CreateDirectory(Path.Combine(site, "secret")).FullName;
            lab.WriteEnterprisePolicy(new { DeniedPaths = new[] { new { Path = secret } } });
            var context = lab.Context();
            Assert.NotNull(RestrictedIisExpressFolders.CheckSiteFolder(context, site));
            Assert.Null(RestrictedIisExpressFolders.CheckSiteFolder(context, Directory.CreateDirectory(Path.Combine(lab.Projects, "other")).FullName));
        }

        [Fact]
        public void RestrictedGrantsOnlyConfigurationFilesAndMirrorsRuleScope()
        {
            using var lab = new Lab();
            var config = lab.File(@"Development\config\applicationhost.config", "<configuration />");
            var redirection = lab.File(@"Development\config\redirection.config", "<configuration />");
            var unrelated = lab.File(@"Development\config\notes.txt", "x");
            var recursiveSite = Path.GetDirectoryName(lab.File(@"Development\uGeo\index.html", "x"))!;
            var flatSite = Path.GetDirectoryName(lab.File(@"Outside\flat\index.html", "x"))!;
            lab.WriteUserSettings(new
            {
                AllowedPaths = new object[]
                {
                    new { Path = lab.Projects, Permission = "Read|Enumerate", Recursive = true },
                    new { Path = flatSite, Permission = "Read|Enumerate", Recursive = false },
                },
            });
            var context = lab.Context();
            var home = Path.Combine(lab.Root, "home");

            var prepared = RestrictedIisExpressFolders.Prepare(context, config, new[] { recursiveSite, flatSite }, "uGeo", home);

            var configFolder = Path.GetDirectoryName(config)!;
            Assert.False(RestrictedIisExpressFolders.HasGrant(configFolder, FileSystemRights.ReadAndExecute)); // not the whole folder
            Assert.True(RestrictedIisExpressFolders.HasGrant(configFolder, FileSystemRights.Traverse, InheritanceFlags.None, PropagationFlags.None));
            Assert.True(RestrictedIisExpressFolders.HasGrant(config, FileSystemRights.ReadAndExecute, InheritanceFlags.None, PropagationFlags.None));
            Assert.True(RestrictedIisExpressFolders.HasGrant(redirection, FileSystemRights.ReadAndExecute, InheritanceFlags.None, PropagationFlags.None));
            Assert.False(HasAnyRestrictedAce(unrelated));

            Assert.True(RestrictedIisExpressFolders.HasGrant(recursiveSite, FileSystemRights.ReadAndExecute));
            Assert.False(RestrictedIisExpressFolders.HasGrant(flatSite, FileSystemRights.ReadAndExecute)); // not the whole tree
            Assert.True(RestrictedIisExpressFolders.HasGrant(flatSite, FileSystemRights.ReadAndExecute, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.NoPropagateInherit));

            Assert.True(RestrictedIisExpressFolders.HasGrant(Path.Combine(home, "Logs"), FileSystemRights.Modify));
            Assert.True(RestrictedIisExpressFolders.HasGrant(prepared.TempDirectory, FileSystemRights.Modify));
        }

        [Fact]
        public void IisUserHomeIgnoresTheEnvironmentVariable()
        {
            using var lab = new Lab();
            var previous = Environment.GetEnvironmentVariable("IIS_USER_HOME");
            Environment.SetEnvironmentVariable("IIS_USER_HOME", Path.Combine(lab.Root, "elsewhere"));
            try
            {
                var expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "IISExpress");
                Assert.Equal(expected, RestrictedIisExpressFolders.IisUserHome());
            }
            finally
            {
                Environment.SetEnvironmentVariable("IIS_USER_HOME", previous);
            }
        }

        private static bool HasAnyRestrictedAce(string file) =>
            new FileInfo(file).GetAccessControl(AccessControlSections.Access)
                .GetAccessRules(true, true, typeof(SecurityIdentifier))
                .OfType<FileSystemAccessRule>()
                .Any(r => r.IdentityReference.Equals(RestrictedToken.RestrictedSid));
    }
}
