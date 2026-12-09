// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class ProcessLauncherHardeningTests
    {
        [Theory]
        [InlineData(@"C:\Dev\config\")]
        [InlineData(@"C:\Dev\a.config\\")]
        public void IisExpressArgumentsRejectTrailingBackslash(string config)
        {
            Assert.ThrowsAny<ArgumentException>(() => SecureProcessLauncher.BuildIisExpressArguments(config, 1));
        }

        [Fact]
        public void ExtraInstallPathDoesNotTrustUserWritableCandidates()
        {
            // A user-writable folder configured as an additional IIS Express path is still checked per candidate.
            using var lab = new Lab();
            var extra = Path.Combine(lab.Root, "IISExpressCopy");
            var fake = lab.File(@"IISExpressCopy\iisexpress.exe", "MZ fake");
            lab.WriteEnterprisePolicy(new { AdditionalIisExpressInstallPaths = new[] { extra } });
            var context = lab.Context();
            Assert.NotNull(context.Processes.ValidateExecutable(fake));
        }
    }
}
