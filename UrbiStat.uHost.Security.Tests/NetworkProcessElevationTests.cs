// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class NetworkProcessElevationTests
    {
        [Theory]
        [InlineData("*:8080:localhost", BindingExposure.LocalOnly)]
        [InlineData("127.0.0.1:8080:", BindingExposure.LocalOnly)]
        [InlineData("[::1]:8080:", BindingExposure.LocalOnly)]
        [InlineData("*:44300:localhost", BindingExposure.LocalOnly)]
        [InlineData("*:8080:", BindingExposure.Network)]
        [InlineData("*:8080:ugeo.contoso.local", BindingExposure.Network)]
        [InlineData("192.168.1.10:8080:", BindingExposure.Network)]
        [InlineData("0.0.0.0:8080:", BindingExposure.Network)]
        [InlineData("*:0:localhost", BindingExposure.Invalid)]
        [InlineData("*:70000:localhost", BindingExposure.Invalid)]
        [InlineData("garbage", BindingExposure.Invalid)]
        [InlineData("not-an-ip:80:", BindingExposure.Invalid)]
        public void ClassifiesBindings(string binding, BindingExposure expected)
        {
            Assert.Equal(expected, NetworkPolicy.Classify(binding));
        }

        [Fact]
        public void HostsFileNamesMappedOnlyToLoopbackAreLocal()
        {
            var parsed = HostsFile.Parse(new[]
            {
                "# comment",
                "127.0.0.1\tugeo\t# uHost:ugeo",
                "::1 ugeo",
                "127.0.0.1 mixed",
                "10.0.0.5 mixed",
                "192.168.1.20 intranet",
                "127.0.0.1 two names # trailing comment",
            });
            Assert.Contains("ugeo", parsed);
            Assert.Contains("two", parsed);
            Assert.Contains("names", parsed);
            Assert.DoesNotContain("mixed", parsed);    // also mapped to a LAN address
            Assert.DoesNotContain("intranet", parsed);
        }

        [Fact]
        public void BindingOnAHostsFileLoopbackNameIsLocalOnly()
        {
            using var lab = new Lab();
            var hosts = lab.File(@"etc\hosts", "127.0.0.1 ugeo\n::1 ugeo\n10.1.2.3 ugeo-prod\n");
            var previous = HostsFile.FilePath;
            HostsFile.FilePath = hosts;
            try
            {
                Assert.Equal(BindingExposure.LocalOnly, NetworkPolicy.Classify("*:80:ugeo"));
                Assert.Equal(BindingExposure.Network, NetworkPolicy.Classify("*:80:ugeo-prod"));
                Assert.Equal(BindingExposure.Network, NetworkPolicy.Classify("*:80:unknown-name"));
                Assert.Null(lab.Context().Network.CheckBinding("*:80:ugeo", "uGeo"));
            }
            finally
            {
                HostsFile.FilePath = previous;
            }
        }

        [Fact]
        public void NetworkBindingRefusedByDefault()
        {
            using var lab = new Lab();
            var context = lab.Context();
            Assert.NotNull(context.Network.CheckBinding("*:8080:", "uGeo-Dev"));
            Assert.Null(context.Network.CheckBinding("*:8080:localhost", "uGeo-Dev"));
        }

        [Theory]
        [InlineData("http://localhost:8080/", true)]
        [InlineData("https://127.0.0.1:44300/", true)]
        [InlineData("https://go.microsoft.com/fwlink/?LinkId=210531", false)]
        [InlineData("file:///C:/Windows/win.ini", false)]
        [InlineData("javascript:alert(1)", false)]
        [InlineData("ms-settings:", false)]
        [InlineData("http://user:pass@localhost/", false)]
        [InlineData(@"C:\Windows\System32\calc.exe", false)]
        public void BrowserLinksFollowPolicy(string url, bool expected)
        {
            using var lab = new Lab();
            Assert.Equal(expected, lab.Context().Network.CanOpenInBrowser(url, out _));
        }

        [Fact]
        public void ExternalConnectionsDeniedByDefault()
        {
            using var lab = new Lab();
            var network = lab.Context().Network;
            Assert.False(network.CanConnect(new Uri("https://api.github.com/"), "update check"));
            Assert.True(network.CanConnect(new Uri("http://localhost:8080/"), "health check"));
        }

        [Fact]
        public void ElevationDeniedByDefaultAndAudited()
        {
            using var lab = new Lab();
            var context = lab.Context();
            var confirmed = false;
            context.Elevation.ConfirmationHandler = _ => confirmed = true;
            Assert.False(context.Elevation.Request(new ElevationRequest { Operation = "Add URL reservation", Resources = new[] { "http://*:8080/" } }, out var message));
            Assert.False(confirmed);
            Assert.Contains("disabled", message);
            Assert.Contains(context.Audit.Query(), e => e.EventType == "Elevation.Requested" && e.Outcome == AuditOutcome.Denied);
        }

        [Fact]
        public void ElevationRequiresConfirmationWhenEnabled()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AllowElevation = true });
            var context = lab.Context();
            Assert.False(context.Elevation.Request(new ElevationRequest { Operation = "x" }, out _));
            context.Elevation.ConfirmationHandler = _ => true;
            Assert.True(context.Elevation.Request(new ElevationRequest { Operation = "x" }, out _));
        }

        [Theory]
        [InlineData(@"C:\Dev\a.config"" & calc.exe & """, 1)]
        [InlineData("C:\\Dev\\a.config\r\n/siteid:2", 1)]
        [InlineData(@"C:\Dev\a.config", 0)]
        [InlineData(@"C:\Dev\a.config", -5)]
        public void IisExpressArgumentsRejectInjection(string config, long siteId)
        {
            Assert.ThrowsAny<ArgumentException>(() => SecureProcessLauncher.BuildIisExpressArguments(config, siteId));
        }

        [Fact]
        public void IisExpressArgumentsAreStructured()
        {
            var args = SecureProcessLauncher.BuildIisExpressArguments(@"C:\Development\IIS Express & co\applicationhost.config", 3);
            Assert.Equal(@"/config:""C:\Development\IIS Express & co\applicationhost.config"" /siteid:3 /systray:false /trace:error", args);
        }

        [Fact]
        public void EnvironmentSecretsAreScrubbed()
        {
            var env = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
            {
                ["PATH"] = @"C:\Windows",
                ["GITHUB_TOKEN"] = "fake",
                ["GH_TOKEN"] = "fake",
                ["AWS_SECRET_ACCESS_KEY"] = "fake",
                ["DB_PASSWORD"] = "fake",
                ["UGEO_CONNECTION_STRING"] = "fake",
                ["AZURE_CLIENT_SECRET"] = "fake",
                ["ASPNETCORE_ENVIRONMENT"] = "Development",
                ["UGEO_API_TOKEN"] = "needed-by-app",
            };
            var removed = SecureProcessLauncher.ScrubEnvironment(env, new[] { "UGEO_API_TOKEN" });
            Assert.Equal(new[] { "ASPNETCORE_ENVIRONMENT", "PATH", "UGEO_API_TOKEN" }, env.Keys.OrderBy(k => k).ToArray());
            Assert.Equal(6, removed.Count);
        }

        [Fact]
        public void ArbitraryExecutableIsRejected()
        {
            using var lab = new Lab();
            var context = lab.Context();
            var fake = lab.File(@"Development\iisexpress.exe", "MZ fake");
            Assert.NotNull(context.Processes.ValidateExecutable(fake));
            Assert.NotNull(context.Processes.ValidateExecutable(Path.Combine(Environment.SystemDirectory, "cmd.exe")));
        }

        [Fact]
        public void InstalledIisExpressIsTrustedWhenPresent()
        {
            using var lab = new Lab();
            var context = lab.Context();
            var found = context.Processes.FindIisExpress(false, out var problems);
            if (found == null && problems.Count == 0)
            {
                return; // IIS Express not installed on this machine: covered by the integration test prerequisites.
            }

            Assert.True(found != null, string.Join(Environment.NewLine, problems));
        }
    }
}
