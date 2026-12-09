// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    /// <summary>
    /// Hardening 1.1: spoofing characters, additional sensitive locations, private folder ACLs.
    /// </summary>
    public class PathHardeningTests
    {
        [Theory]
        [InlineData("‮")] // RIGHT-TO-LEFT OVERRIDE
        [InlineData("‪")] // LEFT-TO-RIGHT EMBEDDING
        [InlineData("⁦")] // LEFT-TO-RIGHT ISOLATE
        [InlineData("⁩")] // POP DIRECTIONAL ISOLATE
        [InlineData("‎")] // LEFT-TO-RIGHT MARK
        [InlineData("‏")] // RIGHT-TO-LEFT MARK
        [InlineData("​")] // ZERO WIDTH SPACE
        [InlineData("﻿")] // ZERO WIDTH NO-BREAK SPACE (BOM)
        public void FormatCharactersAreRejected(string character)
        {
            using var lab = new Lab();
            var path = Path.Combine(lab.Projects, "site" + character + "gifnoc.bew");
            var result = new PathValidator().ValidateSyntax(path);
            Assert.False(result.IsValid);
            Assert.Equal(PathRejectionReason.InvalidCharacters, result.Reason);
        }

        [Fact]
        public void OrdinaryUnicodePathIsAccepted()
        {
            using var lab = new Lab();
            var result = new PathValidator().ValidateSyntax(Path.Combine(lab.Projects, "Città", "web.config"));
            Assert.True(result.IsValid);
        }

        [Theory]
        [InlineData(Environment.SpecialFolder.ApplicationData, "Microsoft", "UserSecrets")]
        [InlineData(Environment.SpecialFolder.ApplicationData, "Microsoft", "Vault")]
        [InlineData(Environment.SpecialFolder.LocalApplicationData, "Microsoft", "Vault")]
        [InlineData(Environment.SpecialFolder.ApplicationData, "Microsoft", "Credentials")]
        [InlineData(Environment.SpecialFolder.LocalApplicationData, "Microsoft", "Credentials")]
        public void CredentialStoresAreDenied(Environment.SpecialFolder root, string first, string second)
        {
            var file = Path.Combine(Environment.GetFolderPath(root), first, second, "00000000-fake", "secrets.json");
            Assert.True(SensitivePaths.IsSensitive(file));

            using var lab = new Lab();
            Assert.False(lab.Context().Policy.Evaluate(file, FilePermission.Read).Allowed);
        }

        [Fact]
        public void UserSecretsCannotBeGrantedByAUserRule()
        {
            using var lab = new Lab();
            var secrets = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft", "UserSecrets", "00000000-fake");
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = secrets, Permission = "Read" } } });
            var context = lab.Context();
            Assert.False(context.Policy.Evaluate(Path.Combine(secrets, "secrets.json"), FilePermission.Read).Allowed);
        }

        [Fact]
        public void ProfileAppDataIsTooBroad()
        {
            var appData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData");
            Assert.True(SensitivePaths.IsTooBroad(appData));
        }

        [Theory]
        [InlineData(0x40000000)] // GENERIC_WRITE
        [InlineData(0x10000000)] // GENERIC_ALL
        [InlineData((int)FileSystemRights.DeleteSubdirectoriesAndFiles)]
        [InlineData((int)FileSystemRights.WriteData)]
        public void WriteRightsIncludeGenericAndDeleteChild(int mask)
        {
            Assert.True(SecureDirectory.GrantsWrite((FileSystemRights)mask));
        }

        [Fact]
        public void ReadRightsAreNotWriteRights()
        {
            Assert.False(SecureDirectory.GrantsWrite(FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize));
            Assert.False(SecureDirectory.GrantsWrite(unchecked((FileSystemRights)(int)0x80000000))); // GENERIC_READ
        }

        [Fact]
        public void EnsurePrivateCreatesProtectedFolder()
        {
            using var lab = new Lab();
            var folder = Path.Combine(lab.Root, "PrivateNew");
            SecureDirectory.EnsurePrivate(folder);
            AssertPrivate(folder);
        }

        [Fact]
        public void EnsurePrivateReappliesPrivateAclOnExistingFolder()
        {
            using var lab = new Lab();

            // Plain folder in %TEMP%: inherited permissions, not protected.
            var folder = Directory.CreateDirectory(Path.Combine(lab.Root, "PrivateExisting")).FullName;
            var before = new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Access);
            Assert.False(before.AreAccessRulesProtected);

            SecureDirectory.EnsurePrivate(folder);
            AssertPrivate(folder);
        }

        [Fact]
        public void EnsurePrivateRefusesJunction()
        {
            using var lab = new Lab();
            var link = Path.Combine(lab.Root, "PrivateLink");
            if (!lab.TryCreateJunction(link, lab.Outside))
            {
                return; // junctions unavailable on this file system
            }

            Assert.Throws<UnauthorizedAccessException>(() => SecureDirectory.EnsurePrivate(link));
        }

        private static void AssertPrivate(string folder)
        {
            var security = new DirectoryInfo(folder).GetAccessControl(AccessControlSections.Access);
            Assert.True(security.AreAccessRulesProtected);
            var user = WindowsIdentity.GetCurrent().User!;
            Assert.False(SecureDirectory.IsWritableByNonAdministratorsExcept(folder, user));
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                var sid = (SecurityIdentifier)rule.IdentityReference;
                Assert.True(
                    sid.Equals(user) || sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid),
                    "Unexpected ACE for " + sid.Value);
            }
        }
    }
}
