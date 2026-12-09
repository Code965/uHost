// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class RestrictedIisExpressTests
    {
        [Fact]
        public void OffByDefault()
        {
            using var lab = new Lab();
            Assert.False(lab.Context().Settings.RestrictIisExpressToken);
        }

        [Fact]
        public void UserCanTurnItOnWhenTheEnterpriseSaysNothing()
        {
            using var lab = new Lab();
            lab.WriteUserSettings(new { RestrictIisExpressToken = true });
            Assert.True(lab.Context().Settings.RestrictIisExpressToken);
        }

        [Fact]
        public void EnterpriseDecisionWinsBothWays()
        {
            using var forced = new Lab();
            forced.WriteEnterprisePolicy(new { RestrictIisExpressToken = true });
            forced.WriteUserSettings(new { RestrictIisExpressToken = false });
            Assert.True(forced.Context().Settings.RestrictIisExpressToken);

            using var forbidden = new Lab();
            forbidden.WriteEnterprisePolicy(new { RestrictIisExpressToken = false });
            forbidden.WriteUserSettings(new { RestrictIisExpressToken = true });
            Assert.False(forbidden.Context().Settings.RestrictIisExpressToken);
        }

        [Fact]
        public void RestrictingSidsNeverIncludeTheUser()
        {
            var user = System.Security.Principal.WindowsIdentity.GetCurrent().User!;
            var sids = RestrictedToken.IisExpressRestrictingSids();
            Assert.Contains(RestrictedToken.RestrictedSid, sids);
            Assert.DoesNotContain(user, sids);
        }

        [Fact]
        public void OnlyAuthorizedFoldersAreGrantedToRestricted()
        {
            using var lab = new Lab();
            var config = lab.File(@"Development\config\applicationhost.config", "<configuration />");
            var site = Path.GetDirectoryName(lab.File(@"Development\uGeo\index.html", "x"))!;
            var outside = Path.GetDirectoryName(lab.File(@"Outside\other\index.html", "x"))!;
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = lab.Projects, Permission = "Read|Enumerate", Recursive = true } } });
            var context = lab.Context();
            // IIS_USER_HOME is no longer read from the environment: the lab home is passed explicitly.
            var home = Path.Combine(lab.Root, "home");
            Assert.Throws<InvalidOperationException>(() => RestrictedIisExpressFolders.Prepare(context, config, new[] { site, outside }, "uGeo", home));
            Assert.False(RestrictedIisExpressFolders.HasGrant(outside, FileSystemRights.ReadAndExecute));

            var prepared = RestrictedIisExpressFolders.Prepare(context, config, new[] { site }, "uGeo", home);
            Assert.True(RestrictedIisExpressFolders.HasGrant(site, FileSystemRights.ReadAndExecute));
            Assert.True(RestrictedIisExpressFolders.HasGrant(prepared.TempDirectory, FileSystemRights.Modify));
            Assert.True(RestrictedIisExpressFolders.HasGrant(Path.Combine(lab.Root, "home", "Logs"), FileSystemRights.Modify));
            Assert.False(RestrictedIisExpressFolders.HasGrant(lab.Projects, FileSystemRights.ReadAndExecute)); // only the site, not its parent
        }
    }
}
