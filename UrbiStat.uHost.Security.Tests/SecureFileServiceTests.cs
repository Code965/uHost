// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class SecureFileServiceTests
    {
        private static SecurityContext WithProjectRule(Lab lab, string permission = "ReadWrite", bool recursive = true)
        {
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = lab.Projects, Permission = permission, Recursive = recursive } } });
            return lab.Context();
        }

        [Fact]
        public void AuthorizedReadSucceeds()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\uGeo\web.config", "<configuration><appSettings /></configuration>");
            var context = WithProjectRule(lab, "Read");
            Assert.Contains("appSettings", context.Files.ReadAllText(file));
        }

        [Fact]
        public void UnauthorizedReadIsDeniedAndAudited()
        {
            using var lab = new Lab();
            var file = lab.File(@"Outside\secret.config", "fictitious");
            var context = WithProjectRule(lab);
            var ex = Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(file));
            Assert.Equal(FilePermission.Read, ex.Permission);
            Assert.NotNull(context.Audit.LastDenied);
            Assert.Contains(context.Audit.Query(e => e.Outcome == AuditOutcome.Denied), e => e.Resource!.Contains("secret.config"));
        }

        [Fact]
        public void TraversalOutOfAuthorizedFolderIsDenied()
        {
            using var lab = new Lab();
            lab.File(@"Outside\secret.config", "fictitious");
            var context = WithProjectRule(lab);
            var sneaky = Path.Combine(lab.Projects, "uGeo", "..", "..", "Outside", "secret.config");
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(sneaky));
        }

        [Fact]
        public void JunctionInsideAuthorizedFolderCannotReachOutside()
        {
            using var lab = new Lab();
            lab.File(@"Outside\secret.config", "fictitious");
            Assert.True(lab.TryCreateJunction(Path.Combine(lab.Projects, "escape"), lab.Outside));
            var context = WithProjectRule(lab);
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(Path.Combine(lab.Projects, "escape", "secret.config")));
        }

        [Fact]
        public void JunctionDeniedEvenWhenReparsePointsAllowedIfRealTargetUnauthorized()
        {
            using var lab = new Lab();
            lab.File(@"Outside\secret.config", "fictitious");
            Assert.True(lab.TryCreateJunction(Path.Combine(lab.Projects, "escape"), lab.Outside));
            lab.WriteEnterprisePolicy(new { AllowReparsePoints = true });
            var context = WithProjectRule(lab);
            Assert.True(context.Settings.AllowReparsePoints);
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(Path.Combine(lab.Projects, "escape", "secret.config")));
        }

        [Fact]
        public void EnumerateDirectoriesListsAuthorizedFoldersAndSkipsJunctions()
        {
            using var lab = new Lab();
            lab.File(@"Development\uGeo\App_Data\placeholder.txt", "fictitious");
            lab.File(@"Outside\secret.config", "fictitious");
            Assert.True(lab.TryCreateJunction(Path.Combine(lab.Projects, "uGeo", "escape"), lab.Outside));
            var context = WithProjectRule(lab, "Read|Enumerate");
            var folders = context.Files.EnumerateDirectories(Path.Combine(lab.Projects, "uGeo")).Select(Path.GetFileName).ToList();
            Assert.Equal(new[] { "App_Data" }, folders);
        }

        [Fact]
        public void EnumerateDirectoriesOutsideAuthorizedFoldersIsDenied()
        {
            using var lab = new Lab();
            lab.File(@"Outside\sub\secret.config", "fictitious");
            var context = WithProjectRule(lab);
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.EnumerateDirectories(lab.Outside, new FileOperationContext { Interactive = false }));
        }

        [Fact]
        public void ReadPermissionDoesNotImplyEnumerateDirectories()
        {
            using var lab = new Lab();
            lab.File(@"Development\uGeo\App_Data\placeholder.txt", "fictitious");
            var context = WithProjectRule(lab, "Read");
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.EnumerateDirectories(Path.Combine(lab.Projects, "uGeo"), new FileOperationContext { Interactive = false }));
        }

        [Fact]
        public void HardLinkCannotBeUsedToReadAFileInADeniedFolder()
        {
            // Independent verification 1.1, gap 2: deny on secret\, allow on the project folder, hard link inside the
            // project folder pointing to the denied file.
            using var lab = new Lab();
            var secret = lab.File(@"Development\secret\id_rsa", "fictitious private key");
            lab.WriteEnterprisePolicy(new { DeniedPaths = new[] { new { Path = Path.GetDirectoryName(secret), Permission = "Full", Recursive = true } } });
            var link = Path.Combine(lab.Projects, "uGeo", "web.config");
            Directory.CreateDirectory(Path.GetDirectoryName(link)!);
            Assert.True(NativeMethods.CreateHardLinkW(link, secret, IntPtr.Zero));
            var context = WithProjectRule(lab, "Read");
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(secret));
            var ex = Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(link));
            Assert.Contains("hard links", ex.Reason);
        }

        [Fact]
        public void HardLinkTargetIsNotWritten()
        {
            using var lab = new Lab();
            var outside = lab.File(@"Outside\victim.config", "original");
            var link = Path.Combine(lab.Projects, "linked.config");
            Assert.True(NativeMethods.CreateHardLinkW(link, outside, IntPtr.Zero));
            var context = WithProjectRule(lab);
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.WriteAllText(link, "tampered"));
            Assert.Equal("original", File.ReadAllText(outside));
        }

        [Fact]
        public void AlternateDataStreamIsDenied()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\site\web.config");
            var context = WithProjectRule(lab);
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.WriteAllText(file + ":hidden", "x"));
        }

        [Fact]
        public void UncPathIsDenied()
        {
            using var lab = new Lab();
            var context = WithProjectRule(lab);
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(@"\\127.0.0.1\c$\Windows\win.ini"));
            Assert.Contains(context.Audit.Query(), e => e.EventType == "Security.NetworkPathDenied");
        }

        [Fact]
        public void ReadPermissionDoesNotAllowWriteOrDelete()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\site\web.config", "original");
            var context = WithProjectRule(lab, "Read");
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.WriteAllText(file, "changed"));
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.Delete(file));
            Assert.Equal("original", File.ReadAllText(file));
        }

        [Fact]
        public void WriteCreatesBackupAndIsAtomic()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\site\web.config", "<configuration>v1</configuration>");
            var context = WithProjectRule(lab);
            context.Files.WriteAllText(file, "<configuration>v2</configuration>", new FileOperationContext { Operation = "Edit site", Project = "uGeo" });
            Assert.Equal("<configuration>v2</configuration>", File.ReadAllText(file));
            var backup = Assert.Single(context.Backups.List(file));
            Assert.Equal("uGeo", backup.Project);
            Assert.True(backup.Encrypted);
            Assert.Equal("<configuration>v1</configuration>", Encoding.UTF8.GetString(context.Backups.ReadContent(backup)));
            Assert.Empty(Directory.GetFiles(Path.GetDirectoryName(file)!, "*.tmp"));
        }

        [Fact]
        public void EncryptedBackupDoesNotContainPlainSecrets()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\site\web.config", "<add connectionString=\"Server=db;Password=FictitiousP@ss1\" />");
            var context = WithProjectRule(lab);
            context.Files.WriteAllText(file, "<configuration />");
            var backup = context.Backups.List(file).Single();
            var stored = Directory.GetFiles(context.Paths.BackupDirectory, backup.StoredFile, SearchOption.AllDirectories).Single();
            Assert.DoesNotContain("FictitiousP@ss1", Encoding.UTF8.GetString(File.ReadAllBytes(stored)));
        }

        [Fact]
        public void RestoreRecoversPreviousVersionAndBacksUpCurrent()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\site\applicationhost.config", "v1");
            var context = WithProjectRule(lab);
            context.Files.WriteAllText(file, "v2");
            var first = context.Backups.List(file).Single();
            context.Files.Restore(first);
            Assert.Equal("v1", File.ReadAllText(file));
            Assert.Equal(2, context.Backups.List(file).Count);
        }

        [Fact]
        public void CorruptedBackupIsRejected()
        {
            using var lab = new Lab();
            lab.WriteUserSettings(new { EncryptBackups = false, AllowedPaths = new[] { new { Path = lab.Projects, Permission = "ReadWrite", Recursive = true } } });
            var context = lab.Context();
            Assert.True(context.Settings.EncryptBackups, "Encryption is a protective default that the user cannot disable");
            var file = lab.File(@"Development\site\web.config", "v1");
            context.Files.WriteAllText(file, "v2");
            var entry = context.Backups.List(file).Single();
            var stored = Directory.GetFiles(context.Paths.BackupDirectory, entry.StoredFile, SearchOption.AllDirectories).Single();
            File.WriteAllBytes(stored, new byte[] { 1, 2, 3 });
            Assert.ThrowsAny<Exception>(() => context.Backups.ReadContent(entry));
        }

        [Fact]
        public void RetentionKeepsConfiguredNumberOfAutomaticBackups()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { BackupRetentionCount = 3 });
            var file = lab.File(@"Development\site\web.config", "v0");
            var context = WithProjectRule(lab);
            for (var i = 1; i <= 6; i++)
            {
                context.Files.WriteAllText(file, "v" + i);
            }

            Assert.Equal(3, context.Backups.List(file).Count);
        }

        [Fact]
        public void ConcurrentWritersNeverCorruptTheFile()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\site\web.config", "start");
            var context = WithProjectRule(lab);
            var payloads = Enumerable.Range(0, 8).Select(i => new string((char)('a' + i), 4096)).ToArray();
            Parallel.ForEach(payloads, payload =>
            {
                try
                {
                    context.Files.WriteAllText(file, payload);
                }
                catch (IOException)
                {
                    // A writer may lose the race after retries; that is acceptable, corruption is not.
                }
            });
            var final = File.ReadAllText(file);
            Assert.Contains(final, payloads);
        }

        [Fact]
        public void OversizedConfigurationIsRejected()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { MaxConfigurationFileBytes = 64 * 1024 });
            var file = lab.File(@"Development\site\web.config", new string('x', 70 * 1024));
            var context = WithProjectRule(lab);
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(file));
        }

        [Fact]
        public void AccessRequestCanGrantSingleFileOnly()
        {
            using var lab = new Lab();
            var file = lab.File(@"Outside\project\applicationhost.config");
            var sibling = lab.File(@"Outside\project\other.config");
            var context = lab.Context();
            AccessRequest? seen = null;
            context.Files.AccessRequestHandler = request =>
            {
                seen = request;
                return AccessRequestAnswer.AllowFile;
            };

            context.Files.ReadAllText(file, new FileOperationContext { Operation = "Open configuration", Project = "Sandbox" });
            Assert.NotNull(seen);
            Assert.Equal("Sandbox", seen!.Project);
            Assert.Equal(FilePermission.Read, seen.Permission);

            context.Files.AccessRequestHandler = _ => AccessRequestAnswer.Deny;
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(sibling));
        }

        [Fact]
        public void AccessRequestNeverOverridesDenyRule()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { DeniedPaths = new[] { new { Path = lab.Outside } } });
            var file = lab.File(@"Outside\secret.config");
            var context = lab.Context();
            var asked = false;
            context.Files.AccessRequestHandler = _ =>
            {
                asked = true;
                return AccessRequestAnswer.AllowFile;
            };
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(file));
            Assert.False(asked);
        }

        [Fact]
        public void AccessRequestNotOfferedWhenEnterpriseDisablesUserRules()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowUserPathRules = false });
            var file = lab.File(@"Outside\a.config");
            var context = lab.Context();
            var asked = false;
            context.Files.AccessRequestHandler = _ =>
            {
                asked = true;
                return AccessRequestAnswer.AllowFile;
            };
            Assert.Throws<SecureFileAccessDeniedException>(() => context.Files.ReadAllText(file));
            Assert.False(asked);
        }

        [Fact]
        public void PermissionManagerRefusesBroadAndProtectedLocations()
        {
            using var lab = new Lab();
            var context = lab.Context();
            Assert.NotNull(context.Permissions.Grant(@"C:\", FilePermission.Read, false, true, false, null, "test"));
            Assert.NotNull(context.Permissions.Grant(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), FilePermission.Read, false, true, false, null, "test"));
            Assert.NotNull(context.Permissions.Grant(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh"), FilePermission.Read, false, false, false, null, "test"));
            Assert.Null(context.Permissions.Grant(lab.Projects, FilePermission.Read, false, false, false, null, "test"));
        }

        [Fact]
        public void RevokedRuleNoLongerAuthorizes()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\site\web.config");
            var context = lab.Context();
            Assert.Null(context.Permissions.Grant(Path.GetDirectoryName(file)!, FilePermission.Read, false, false, persistent: true, "Sandbox", "test"));
            Assert.True(context.Files.IsAllowed(file, FilePermission.Read));
            var rule = context.Settings.AllowedPaths.Single();
            Assert.True(context.Permissions.Revoke(rule));
            Assert.False(context.Files.IsAllowed(file, FilePermission.Read));
        }

        [Fact]
        public void TamperingUserSettingsCannotBypassEnterpriseDeny()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { DeniedPaths = new[] { new { Path = Path.Combine(lab.Projects, "Monitora") } } });
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = Path.Combine(lab.Projects, "Monitora"), Permission = "ReadWrite", Recursive = true } } });
            var file = lab.File(@"Development\Monitora\web.config");
            Assert.False(lab.Context().Files.IsAllowed(file, FilePermission.Read));
        }
    }
}
