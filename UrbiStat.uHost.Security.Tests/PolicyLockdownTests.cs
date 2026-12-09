// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    /// <summary>
    /// Hardening 1.1: an enterprise policy that is present but unusable must never fall back to the (more permissive)
    /// built-in defaults; rules cannot be redirected through environment variables; user numeric limits only tighten.
    /// </summary>
    public class PolicyLockdownTests
    {
        private static void AssertLockdown(SecuritySettings settings)
        {
            Assert.True(settings.LockdownApplied);
            Assert.Equal(EnterprisePolicyState.Lockdown, settings.EnterprisePolicyState);
            Assert.True(settings.EnterprisePolicyRejected);
            Assert.False(string.IsNullOrEmpty(settings.LockdownReason));
            Assert.False(settings.AllowUserPathRules);
            Assert.Equal(FilePermission.ReadOnly, settings.MaxUserPermission);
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
            Assert.NotEmpty(settings.DeniedPaths);
            Assert.Contains(settings.Warnings, w => w.Contains("lockdown applied", StringComparison.Ordinal));
        }

        [Fact]
        public void NoEnterprisePolicyKeepsBuiltInDefaults()
        {
            using var lab = new Lab();
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Equal(EnterprisePolicyState.NotPresent, settings.EnterprisePolicyState);
            Assert.False(settings.LockdownApplied);
            Assert.False(settings.EnterprisePolicyRejected);
            Assert.True(settings.AllowUserPathRules);
            Assert.Equal(FilePermission.ReadWrite, settings.MaxUserPermission);
        }

        [Fact]
        public void ValidEnterprisePolicyIsApplied()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowExternalLinks = true });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Equal(EnterprisePolicyState.Applied, settings.EnterprisePolicyState);
            Assert.True(settings.AllowExternalLinks);
        }

        [Fact]
        public void PolicyHeldOpenExclusivelyAppliesLockdown()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowExternalLinks = true, AllowUserPathRules = true });
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = lab.Projects, Permission = "ReadWrite" } } });
            using (new FileStream(lab.Paths.EnterprisePolicyFile, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                AssertLockdown(SecurityPolicyLoader.Load(lab.Paths));
            }

            // Once released the same policy is applied again.
            Assert.Equal(EnterprisePolicyState.Applied, SecurityPolicyLoader.Load(lab.Paths).EnterprisePolicyState);
        }

        [Fact]
        public void PolicySharedForWritingIsStillRead()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowExternalLinks = true });
            using (new FileStream(lab.Paths.EnterprisePolicyFile, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete))
            {
                var settings = SecurityPolicyLoader.Load(lab.Paths);
                Assert.Equal(EnterprisePolicyState.Applied, settings.EnterprisePolicyState);
                Assert.True(settings.AllowExternalLinks);
            }
        }

        [Fact]
        public void UnparsablePolicyAppliesLockdown()
        {
            using var lab = new Lab();
            Directory.CreateDirectory(Path.GetDirectoryName(lab.Paths.EnterprisePolicyFile)!);
            File.WriteAllText(lab.Paths.EnterprisePolicyFile, "{ not json");
            lab.WriteUserSettings(new { AllowedPaths = new[] { new { Path = lab.Projects, Permission = "ReadWrite" } } });
            AssertLockdown(SecurityPolicyLoader.Load(lab.Paths));
        }

        [Fact]
        public void PolicyWithoutSecuritySectionAppliesLockdown()
        {
            using var lab = new Lab();
            Directory.CreateDirectory(Path.GetDirectoryName(lab.Paths.EnterprisePolicyFile)!);
            File.WriteAllText(lab.Paths.EnterprisePolicyFile, "{}");
            AssertLockdown(SecurityPolicyLoader.Load(lab.Paths));
        }

        [Fact]
        public void UnreadablePolicyPathAppliesLockdown()
        {
            // policy.json exists but cannot be opened as a file (here: it is a folder -> access denied).
            using var lab = new Lab();
            Directory.CreateDirectory(lab.Paths.EnterprisePolicyFile);
            AssertLockdown(SecurityPolicyLoader.Load(lab.Paths));
        }

        [Fact]
        public void PolicyWithUtf8BomIsApplied()
        {
            using var lab = new Lab();
            Directory.CreateDirectory(Path.GetDirectoryName(lab.Paths.EnterprisePolicyFile)!);
            File.WriteAllText(lab.Paths.EnterprisePolicyFile, "{ \"Security\": { \"AllowExternalLinks\": true } }", new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Equal(EnterprisePolicyState.Applied, settings.EnterprisePolicyState);
            Assert.True(settings.AllowExternalLinks);
        }

        [Fact]
        public void UserCannotEnableRestrictedFlagsInLockdown()
        {
            using var lab = new Lab();
            Directory.CreateDirectory(Path.GetDirectoryName(lab.Paths.EnterprisePolicyFile)!);
            File.WriteAllText(lab.Paths.EnterprisePolicyFile, "{ not json");
            lab.WriteUserSettings(new { EnableAuditLog = false, EnableAutomaticBackup = false, EncryptBackups = false, AllowExternalLinks = true });
            AssertLockdown(SecurityPolicyLoader.Load(lab.Paths));
        }

        [Fact]
        public void EnvironmentVariableRedirectionIsRejectedInUserRules()
        {
            using var lab = new Lab();
            var variable = "UHOST_TEST_REDIRECT_" + Guid.NewGuid().ToString("N");
            Environment.SetEnvironmentVariable(variable, lab.Projects);
            try
            {
                lab.WriteUserSettings(new
                {
                    AllowedPaths = new object[]
                    {
                        new { Path = "%" + variable + "%", Permission = "ReadWrite" },
                        new { Path = @"%TEMP%\uhost-redirect", Permission = "ReadWrite" },
                    },
                });
                var settings = SecurityPolicyLoader.Load(lab.Paths);
                Assert.Empty(settings.AllowedPaths);
                Assert.Equal(2, settings.Warnings.Count(w => w.Contains("not a supported folder token", StringComparison.Ordinal)));
            }
            finally
            {
                Environment.SetEnvironmentVariable(variable, null);
            }
        }

        [Fact]
        public void UnresolvableEnterpriseDenyRuleAppliesLockdown()
        {
            using var lab = new Lab();
            var variable = "UHOST_TEST_REDIRECT_" + Guid.NewGuid().ToString("N");
            Environment.SetEnvironmentVariable(variable, lab.Outside);
            try
            {
                lab.WriteEnterprisePolicy(new
                {
                    AllowExternalLinks = true,
                    DeniedPaths = new[] { new { Path = "%" + variable + "%" } },
                });
                AssertLockdown(SecurityPolicyLoader.Load(lab.Paths));
            }
            finally
            {
                Environment.SetEnvironmentVariable(variable, null);
            }
        }

        [Fact]
        public void KnownFolderTokensResolveThroughKnownFolders()
        {
            Assert.True(SecurityPolicyLoader.TryExpandKnownFolders(@"%LOCALAPPDATA%\uhost-test", out var expanded, out _));
            Assert.Equal(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "uhost-test"), expanded, ignoreCase: true);
            Assert.True(SecurityPolicyLoader.TryExpandKnownFolders(@"C:\no\tokens", out var literal, out _));
            Assert.Equal(@"C:\no\tokens", literal);
            Assert.False(SecurityPolicyLoader.TryExpandKnownFolders(@"%TEMP%\x", out _, out var error));
            Assert.Contains("TEMP", error);
        }

        [Fact]
        public void EnterpriseUncDenyRuleIsKept()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { DeniedPaths = new[] { new { Path = @"\\fileserver.invalid\share" } } });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Equal(EnterprisePolicyState.Applied, settings.EnterprisePolicyState);
            Assert.Contains(settings.DeniedPaths, r => r.Source == RuleSource.Enterprise);
        }

        [Fact]
        public void UserCannotRelaxNumericLimits()
        {
            using var lab = new Lab();
            var defaults = new SecuritySettings();
            lab.WriteUserSettings(new
            {
                AuditRetentionDays = 1,
                AuditMaxFileSizeBytes = 64 * 1024,
                BackupRetentionCount = 1,
                BackupRetentionDays = 1,
                MaxConfigurationFileBytes = 256L * 1024 * 1024,
            });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Equal(defaults.AuditRetentionDays, settings.AuditRetentionDays);
            Assert.Equal(defaults.AuditMaxFileSizeBytes, settings.AuditMaxFileSizeBytes);
            Assert.Equal(defaults.BackupRetentionCount, settings.BackupRetentionCount);
            Assert.Equal(defaults.BackupRetentionDays, settings.BackupRetentionDays);
            Assert.Equal(defaults.MaxConfigurationFileBytes, settings.MaxConfigurationFileBytes);
        }

        [Fact]
        public void UserCanTightenNumericLimits()
        {
            using var lab = new Lab();
            var defaults = new SecuritySettings();
            lab.WriteUserSettings(new
            {
                AuditRetentionDays = defaults.AuditRetentionDays + 10,
                BackupRetentionCount = defaults.BackupRetentionCount + 10,
                MaxConfigurationFileBytes = 1024L * 1024,
            });
            var settings = SecurityPolicyLoader.Load(lab.Paths);
            Assert.Equal(defaults.AuditRetentionDays + 10, settings.AuditRetentionDays);
            Assert.Equal(defaults.BackupRetentionCount + 10, settings.BackupRetentionCount);
            Assert.Equal(1024L * 1024, settings.MaxConfigurationFileBytes);
        }

        [Fact]
        public void EnterpriseNumericLimitWinsOverUser()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AuditRetentionDays = 30 });
            lab.WriteUserSettings(new { AuditRetentionDays = 365 });
            Assert.Equal(30, SecurityPolicyLoader.Load(lab.Paths).AuditRetentionDays);
        }

        [Fact]
        public void LockedFallbackContextAuthorizesNothing()
        {
            var context = SecurityContext.CreateLockedContext();
            Assert.Empty(context.BuiltInRules);
            Assert.Empty(context.AllAllowRules());
            Assert.True(context.Settings.LockdownApplied);
            Assert.False(context.Settings.AllowUserPathRules);
            var config = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "IISExpress", "config", "applicationhost.config");
            Assert.False(context.Policy.Evaluate(config, FilePermission.Read).Allowed);
            Assert.False(context.Policy.Evaluate(Path.Combine(context.Paths.DataDirectory, "settings.json"), FilePermission.Read).Allowed);
        }
    }
}
