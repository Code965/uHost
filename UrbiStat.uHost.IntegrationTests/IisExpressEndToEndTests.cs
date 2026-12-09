// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.Web.Administration;
using UrbiStat.uHost.Security;
using Xunit;
using Xunit.Abstractions;

namespace UrbiStat.uHost.IntegrationTests
{
    /// <summary>
    /// End-to-end tests against the real IIS Express installation, as a standard user, with fictitious sites.
    /// Each test runs IIS Express on a free loopback port and stops it afterwards.
    /// </summary>
    [Collection("IIS Express")]
    public sealed class IisExpressEndToEndTests
    {
        private static readonly HttpClient Http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        private readonly ITestOutputHelper _output;

        public IisExpressEndToEndTests(ITestOutputHelper output)
        {
            _output = output;
        }

        private static Site CreateSite(ServerManager server, string name, string folder, string binding, string pool = "Clr4IntegratedAppPool")
        {
            var site = server.Sites.Add(name, "http", binding, folder);
            site.Applications[0].ApplicationPoolName = pool;
            return site;
        }

        private static Site AddSite(IisExpressLab lab, string name, string folder, int port, string pool = "Clr4IntegratedAppPool")
        {
            var server = new IisExpressServerManager(lab.ConfigFile);
            CreateSite(server, name, folder, $"*:{port}:localhost", pool);
            server.CommitChanges();
            return new IisExpressServerManager(lab.ConfigFile).Sites[name];
        }

        private async Task<string> GetWithRetry(string url)
        {
            Exception? last = null;
            for (var attempt = 0; attempt < 10; attempt++)
            {
                try
                {
                    var response = await Http.GetAsync(url);
                    var body = await response.Content.ReadAsStringAsync();
                    _output.WriteLine($"{(int)response.StatusCode} {url}");
                    response.EnsureSuccessStatusCode();
                    return body;
                }
                catch (HttpRequestException ex)
                {
                    last = ex;
                    await Task.Delay(500);
                }
            }

            throw new InvalidOperationException($"No successful response from {url}", last);
        }

        private static void StopQuietly(Site site)
        {
            try
            {
                site.Stop();
            }
            catch (Exception)
            {
            }
        }

        [Fact]
        public async Task StaticHtmlSiteStartsServesAndStops()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var port = IisExpressLab.FreePort();
            var site = AddSite(lab, "Static-Test", lab.Site("static", ("index.html", "<html><body>uHost static OK</body></html>")), port);
            try
            {
                site.Start();
                Assert.Equal(ObjectState.Started, site.State);
                Assert.Contains("uHost static OK", await GetWithRetry($"http://localhost:{port}/index.html"));
                Assert.Single(lab.Security.Processes.FindIisExpressProcesses(lab.ConfigFile, site.Id));
            }
            finally
            {
                StopQuietly(site);
            }

            Assert.Empty(lab.Security.Processes.FindIisExpressProcesses(lab.ConfigFile, site.Id));
            var events = lab.Security.Audit.Query();
            Assert.Contains(events, e => e.EventType == "IisExpress.Start" && e.Outcome == AuditOutcome.Success);
            Assert.Contains(events, e => e.EventType == "IisExpress.Stop" && e.Outcome == AuditOutcome.Success);
            Assert.NotEmpty(lab.Security.Backups.List(lab.ConfigFile)); // CommitChanges backed up applicationhost.config
        }

        [Fact]
        public async Task IisExpressRunsInAKillOnCloseJobObject()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var port = IisExpressLab.FreePort();
            var site = AddSite(lab, "Job-Test", lab.Site("job", ("index.html", "<html><body>job OK</body></html>")), port);
            try
            {
                site.Start();
                Assert.Contains("job OK", await GetWithRetry($"http://localhost:{port}/index.html"));
                var launched = Assert.Single(lab.Security.Processes.Launched);
                Assert.True(launched.ContainedInJob, "the kernel must report iisexpress.exe inside the uHost job");

                using var process = System.Diagnostics.Process.GetProcessById(launched.ProcessId);

                // uHost exit: closing the job handles makes the kernel terminate IIS Express (no orphaned web server).
                lab.Security.Processes.Dispose();
                Assert.True(process.WaitForExit(10000), "IIS Express must be terminated when the job is closed");
                Assert.Empty(lab.Security.Processes.FindIisExpressProcesses(lab.ConfigFile, site.Id));
                await Assert.ThrowsAnyAsync<Exception>(() => Http.GetAsync($"http://localhost:{port}/index.html"));
            }
            finally
            {
                StopQuietly(site);
            }
        }

        [Theory]
        [InlineData("VB", "<%@ Page Language=\"VB\" %><html><body>VB=<%= (6 * 7).ToString() %>;CLR=<%= System.Environment.Version.Major %></body></html>", "VB=42;CLR=4")]
        [InlineData("C#", "<%@ Page Language=\"C#\" %><html><body>CS=<%= (6 * 7).ToString() %>;CLR=<%= System.Environment.Version.Major %></body></html>", "CS=42;CLR=4")]
        public async Task WebFormsPageCompilesOnClr4Integrated(string language, string page, string expected)
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var webConfig = "<?xml version=\"1.0\"?><configuration><system.web><compilation debug=\"true\" targetFramework=\"4.7.2\" /><httpRuntime targetFramework=\"4.7.2\" /></system.web></configuration>";
            var port = IisExpressLab.FreePort();
            var site = AddSite(lab, $"WebForms-{(language == "VB" ? "VB" : "CS")}", lab.Site("webforms-" + (language == "VB" ? "vb" : "cs"), ("Default.aspx", page), ("web.config", webConfig)), port);
            try
            {
                site.Start();
                Assert.Contains(expected, await GetWithRetry($"http://localhost:{port}/Default.aspx"));
            }
            finally
            {
                StopQuietly(site);
            }
        }

        [Fact]
        public async Task ClassicPipelineAndVirtualDirectoryWork()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var port = IisExpressLab.FreePort();
            var root = lab.Site("classic", ("index.html", "root"));
            var shared = lab.Site("shared-assets", ("asset.txt", "virtual directory OK"));
            var server = new IisExpressServerManager(lab.ConfigFile);
            var site = CreateSite(server, "Classic-Vdir", root, $"*:{port}:localhost", "Clr4ClassicAppPool");
            site.Applications[0].VirtualDirectories.Add("/assets", shared);
            server.CommitChanges();
            site = new IisExpressServerManager(lab.ConfigFile).Sites["Classic-Vdir"];
            try
            {
                site.Start();
                Assert.Contains("virtual directory OK", await GetWithRetry($"http://localhost:{port}/assets/asset.txt"));
            }
            finally
            {
                StopQuietly(site);
            }
        }

        [Fact]
        public async Task X86IisExpressCanBeSelected()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed || !File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "IIS Express", "iisexpress.exe")))
            {
                return;
            }

            var port = IisExpressLab.FreePort();
            var server = new IisExpressServerManager(lab.ConfigFile);
            var site = CreateSite(server, "X86-Test", lab.Site("x86", ("index.html", "x86 OK")), $"*:{port}:localhost");
            server.ApplicationPools.First(p => p.Name == "Clr4IntegratedAppPool").Enable32BitAppOnWin64 = true;
            server.CommitChanges();
            site = new IisExpressServerManager(lab.ConfigFile).Sites["X86-Test"];
            try
            {
                site.Start();
                Assert.Contains("x86 OK", await GetWithRetry($"http://localhost:{port}/index.html"));
                var launched = lab.Security.Processes.Launched.Single();
                Assert.Contains("(x86)", launched.Executable, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                StopQuietly(site);
            }
        }

        [Fact]
        public void NetworkExposedBindingIsRefused()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var port = IisExpressLab.FreePort();
            var server = new IisExpressServerManager(lab.ConfigFile);
            CreateSite(server, "Exposed", lab.Site("exposed", ("index.html", "x")), $"*:{port}:");
            server.CommitChanges();
            var site = new IisExpressServerManager(lab.ConfigFile).Sites["Exposed"];
            Assert.ThrowsAny<Exception>(() => site.Start());
            Assert.Empty(lab.Security.Processes.FindIisExpressProcesses(lab.ConfigFile, site.Id));
        }

        [Fact]
        public void PortAlreadyInUseIsReportedNotHidden()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
                var site = AddSite(lab, "Busy-Port", lab.Site("busy", ("index.html", "x")), port);
                var ex = Assert.ThrowsAny<Exception>(() => site.Start());
                _output.WriteLine(ex.Message);
                Assert.Contains(lab.Security.Audit.Query(), e => e.EventType == "IisExpress.Start" && e.Outcome == AuditOutcome.Failure);
            }
            finally
            {
                listener.Stop();
            }
        }

        [Fact]
        public void ConfigurationOutsideAuthorizedFoldersCannotBeOpened()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var outside = Path.Combine(lab.Root, "Outside");
            Directory.CreateDirectory(outside);
            var copy = Path.Combine(outside, "applicationhost.config");
            File.Copy(lab.ConfigFile, copy);
            Assert.ThrowsAny<UnauthorizedAccessException>(() => new IisExpressServerManager(copy).Sites.Count.ToString());
            Assert.Contains(lab.Security.Audit.Query(), e => e.Outcome == AuditOutcome.Denied && e.Resource!.Contains("Outside"));
        }

        [Fact]
        public void InvalidXmlIsReportedAndFileIsNotModified()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            File.WriteAllText(lab.ConfigFile, "<configuration><system.applicationHost>");
            var before = File.ReadAllBytes(lab.ConfigFile);
            Assert.ThrowsAny<Exception>(() => new IisExpressServerManager(lab.ConfigFile).Sites.Count.ToString());
            Assert.Equal(before, File.ReadAllBytes(lab.ConfigFile));
        }

        [Fact]
        public void XmlExternalEntitiesAndDtdAreNotProcessed()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            // A fictitious secret outside every authorized folder, referenced through an external entity.
            var secret = Path.Combine(lab.Root, "Outside-secret.txt");
            File.WriteAllText(secret, "FICTITIOUS-SECRET-VALUE");
            var xxe = "<?xml version=\"1.0\"?><!DOCTYPE configuration [<!ENTITY xxe SYSTEM \"file:///" + secret.Replace('\\', '/') + "\">" +
                      "<!ENTITY lol \"lol\"><!ENTITY lol2 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">]>" +
                      "<configuration><appSettings>&xxe;&lol2;</appSettings><system.applicationHost /></configuration>";
            File.WriteAllText(lab.ConfigFile, xxe);
            var ex = Assert.ThrowsAny<Exception>(() => new IisExpressServerManager(lab.ConfigFile).Sites.Count.ToString());
            _output.WriteLine(ex.ToString());
            Assert.Contains("DTD", ex.ToString(), StringComparison.OrdinalIgnoreCase); // refused before any entity is expanded
            Assert.DoesNotContain("FICTITIOUS-SECRET-VALUE", ex.ToString());
            Assert.DoesNotContain(lab.Security.Audit.Query(), e => (e.Resource ?? string.Empty).Contains("Outside-secret", StringComparison.OrdinalIgnoreCase) && e.Outcome == AuditOutcome.Success);
        }

        [Fact]
        public void RestoreRecoversConfigurationAfterBadChange()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var original = File.ReadAllText(lab.ConfigFile);
            AddSite(lab, "To-Be-Reverted", lab.Site("revert", ("index.html", "x")), IisExpressLab.FreePort());
            Assert.Contains("To-Be-Reverted", File.ReadAllText(lab.ConfigFile));
            var backup = lab.Security.Backups.List(lab.ConfigFile).Last();
            lab.Security.Files.Restore(backup);
            Assert.Equal(original.Replace("\r\n", "\n"), File.ReadAllText(lab.ConfigFile).Replace("\r\n", "\n"));
        }
    }
}
