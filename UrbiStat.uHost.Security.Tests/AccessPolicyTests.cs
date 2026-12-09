// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class AccessPolicyTests
    {
        private static AccessPolicy Policy(IReadOnlyList<PathRule> allow, IReadOnlyList<PathRule>? deny = null) =>
            new AccessPolicy(() => allow, () => deny ?? Array.Empty<PathRule>());

        [Fact]
        public void DefaultDenyWithoutRules()
        {
            var decision = Policy(Array.Empty<PathRule>()).Evaluate(@"C:\Development\uGeo\web.config", FilePermission.Read);
            Assert.False(decision.Allowed);
            Assert.Contains("default deny", decision.Reason, StringComparison.OrdinalIgnoreCase);
        }

        [Fact]
        public void ReadDoesNotImplyWrite()
        {
            var policy = Policy(new[] { new PathRule(@"C:\Development\uGeo", FilePermission.ReadOnly, false, true, RuleSource.User) });
            Assert.True(policy.Evaluate(@"C:\Development\uGeo\web.config", FilePermission.Read).Allowed);
            Assert.False(policy.Evaluate(@"C:\Development\uGeo\web.config", FilePermission.Write).Allowed);
            Assert.False(policy.Evaluate(@"C:\Development\uGeo\web.config", FilePermission.Delete).Allowed);
            Assert.False(policy.Evaluate(@"C:\Development\uGeo\new.config", FilePermission.Create).Allowed);
        }

        [Fact]
        public void FileRuleDoesNotAuthorizeSiblings()
        {
            var policy = Policy(new[] { new PathRule(@"C:\Dev\IISExpress\applicationhost.config", FilePermission.ReadWrite, true, false, RuleSource.User) });
            Assert.True(policy.Evaluate(@"C:\Dev\IISExpress\applicationhost.config", FilePermission.Write).Allowed);
            Assert.False(policy.Evaluate(@"C:\Dev\IISExpress\other.config", FilePermission.Read).Allowed);
            Assert.False(policy.Evaluate(@"C:\Dev\IISExpress", FilePermission.Enumerate).Allowed);
        }

        [Fact]
        public void NonRecursiveDirectoryCoversOnlyDirectChildren()
        {
            var policy = Policy(new[] { new PathRule(@"C:\Dev\site", FilePermission.Read, false, false, RuleSource.User) });
            Assert.True(policy.Evaluate(@"C:\Dev\site\web.config", FilePermission.Read).Allowed);
            Assert.False(policy.Evaluate(@"C:\Dev\site\Views\web.config", FilePermission.Read).Allowed);
        }

        [Fact]
        public void RecursiveMustBeExplicitAndCoversDescendants()
        {
            var policy = Policy(new[] { new PathRule(@"C:\Dev\site", FilePermission.Read, false, true, RuleSource.User) });
            Assert.True(policy.Evaluate(@"C:\Dev\site\Views\Shared\web.config", FilePermission.Read).Allowed);
        }

        [Fact]
        public void SimilarlyNamedDirectoryIsNotCovered()
        {
            var policy = Policy(new[] { new PathRule(@"C:\Dev\uGeo", FilePermission.Full, false, true, RuleSource.User) });
            Assert.False(policy.Evaluate(@"C:\Dev\uGeo2\web.config", FilePermission.Read).Allowed);
            Assert.False(policy.Evaluate(@"C:\Dev\uGeo.old\web.config", FilePermission.Read).Allowed);
        }

        [Fact]
        public void DenyWinsOverAnyAllow()
        {
            var allow = new[] { new PathRule(@"C:\Dev", FilePermission.Full, false, true, RuleSource.Enterprise) };
            var deny = new[] { new PathRule(@"C:\Dev\secrets", FilePermission.Full, false, true, RuleSource.Enterprise) };
            var policy = Policy(allow, deny);
            var decision = policy.Evaluate(@"C:\Dev\secrets\keys\a.pfx", FilePermission.Read);
            Assert.False(decision.Allowed);
            Assert.NotNull(decision.DenyRule);
        }

        [Fact]
        public void ExpiredTemporaryRuleIsIgnored()
        {
            var rule = new PathRule(@"C:\Dev\site", FilePermission.Read, false, false, RuleSource.Session) { ExpiresUtc = DateTimeOffset.UtcNow.AddSeconds(-1) };
            Assert.False(Policy(new[] { rule }).Evaluate(@"C:\Dev\site\web.config", FilePermission.Read).Allowed);
        }

        [Fact]
        public void PermissionsAreUnionOfMatchingRules()
        {
            var policy = Policy(new[]
            {
                new PathRule(@"C:\Dev\site", FilePermission.ReadOnly, false, true, RuleSource.User),
                new PathRule(@"C:\Dev\site\web.config", FilePermission.Write, true, false, RuleSource.User),
            });
            Assert.True(policy.Evaluate(@"C:\Dev\site\web.config", FilePermission.Read | FilePermission.Write).Allowed);
            Assert.False(policy.Evaluate(@"C:\Dev\site\Global.asax", FilePermission.Write).Allowed);
        }

        [Theory]
        [InlineData("Read", FilePermission.Read)]
        [InlineData("ReadWrite", FilePermission.ReadWrite)]
        [InlineData("read, write", FilePermission.Read | FilePermission.Write)]
        [InlineData("Read|Delete", FilePermission.Read | FilePermission.Delete)]
        public void ParsesPermissions(string text, FilePermission expected)
        {
            Assert.True(FilePermissionParser.TryParse(text, out var parsed));
            Assert.Equal(expected, parsed);
        }

        [Theory]
        [InlineData("")]
        [InlineData("Everything")]
        [InlineData("Read,Admin")]
        [InlineData("255")]
        public void RejectsUnknownPermissions(string text)
        {
            Assert.False(FilePermissionParser.TryParse(text, out _));
        }
    }
}
