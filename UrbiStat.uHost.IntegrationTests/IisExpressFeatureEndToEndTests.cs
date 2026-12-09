// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Threading.Tasks;
using Microsoft.Web.Administration;
using Xunit;
using Xunit.Abstractions;

namespace UrbiStat.uHost.IntegrationTests
{
    /// <summary>
    /// End-to-end scenarios that need more than a static site: HTTPS on the IIS Express development certificate,
    /// Windows authentication configured through uHost's configuration API, and precompiled Web Forms projects
    /// (code-behind compiled into bin\ with the .NET Framework C# and VB compilers). Standard user, fictitious data.
    /// </summary>
    [Collection("IIS Express")]
    public sealed class IisExpressFeatureEndToEndTests
    {
        private const string DevelopmentCertificateName = "IIS Express Development Certificate";
        private readonly ITestOutputHelper _output;

        public IisExpressFeatureEndToEndTests(ITestOutputHelper output)
        {
            _output = output;
        }

        private static Site AddSite(IisExpressLab lab, string name, string protocol, string binding, string folder, Action<ServerManager, Site>? configure = null)
        {
            var server = new IisExpressServerManager(lab.ConfigFile);
            var site = server.Sites.Add(name, protocol, binding, folder);
            site.Applications[0].ApplicationPoolName = "Clr4IntegratedAppPool";
            configure?.Invoke(server, site);
            server.CommitChanges();
            return new IisExpressServerManager(lab.ConfigFile).Sites[name];
        }

        private async Task<HttpResponseMessage> GetWithRetry(HttpClient client, string url)
        {
            Exception? last = null;
            for (var attempt = 0; attempt < 20; attempt++)
            {
                try
                {
                    var response = await client.GetAsync(url);
                    _output.WriteLine($"{(int)response.StatusCode} {url}");
                    return response;
                }
                catch (HttpRequestException ex)
                {
                    last = ex;
                    await Task.Delay(500);
                }
            }

            throw new InvalidOperationException($"No response from {url}", last);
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

        /// <summary>The certificate IIS Express Setup binds to 0.0.0.0:44300-44399 (read-only store access).</summary>
        private static X509Certificate2? FindDevelopmentCertificate()
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            return store.Certificates.Cast<X509Certificate2>()
                .Where(c => c.FriendlyName == DevelopmentCertificateName && c.NotAfter > DateTime.Now)
                .OrderByDescending(c => c.NotAfter)
                .FirstOrDefault();
        }

        private static int FreeSslPort()
        {
            var used = IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Select(e => e.Port).ToHashSet();
            return Enumerable.Range(44300, 100).First(p => !used.Contains(p));
        }

        [Fact]
        public async Task HttpsSiteOnTheDevelopmentCertificateIsServedWithoutElevation()
        {
            using var lab = new IisExpressLab();
            var certificate = FindDevelopmentCertificate();
            if (!lab.Installed || certificate == null)
            {
                _output.WriteLine("IIS Express or its development certificate is not installed: scenario not applicable.");
                return;
            }

            var port = FreeSslPort();
            var site = AddSite(lab, "Https-Test", "https", $"*:{port}:localhost", lab.Site("https", ("index.html", "<html><body>uHost https OK</body></html>")));

            // TLS is validated, not ignored: only the exact certificate bound by IIS Express Setup is accepted.
            using var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, presented, _, errors) =>
                    presented != null && string.Equals(presented.Thumbprint, certificate.Thumbprint, StringComparison.OrdinalIgnoreCase)
                    && (errors & ~System.Net.Security.SslPolicyErrors.RemoteCertificateChainErrors) == System.Net.Security.SslPolicyErrors.None,
            };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
            try
            {
                site.Start();
                using var response = await GetWithRetry(client, $"https://localhost:{port}/index.html");
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                Assert.Contains("uHost https OK", await response.Content.ReadAsStringAsync());
            }
            finally
            {
                StopQuietly(site);
            }
        }

        [Fact]
        public void PortBelow1024WithoutUrlReservationIsExplainedNotElevated()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            // Measured: HTTP.sys refuses http://localhost:80/ to a standard user without a URL reservation.
            var site = AddSite(lab, "Port80-Test", "http", "*:80:localhost", lab.Site("p80", ("index.html", "x")));
            var ex = Assert.Throws<InvalidOperationException>(() => site.Start());
            Assert.Contains("http://localhost:80/", ex.Message);
            Assert.Contains("Set-UHostLocalHostName.ps1", ex.Message);
            Assert.Empty(lab.Security.Processes.Launched);
        }

        [Fact]
        public async Task WindowsAuthenticationConfiguredByUHostAuthenticatesTheCurrentUser()
        {
            using var lab = new IisExpressLab();
            if (!lab.Installed)
            {
                return;
            }

            var port = IisExpressLab.FreePort();
            var page = "<%@ Page Language=\"C#\" %><%= User.Identity.IsAuthenticated + \"|\" + User.Identity.AuthenticationType + \"|\" + User.Identity.Name %>";
            var site = AddSite(lab, "WinAuth-Test", "http", $"*:{port}:localhost", lab.Site("winauth", ("Default.aspx", page)), (server, created) =>
            {
                // The authentication sections are locked in applicationhost.config: uHost writes them in a
                // <location path="WinAuth-Test"> element of applicationhost.config, as IIS Manager does.
                var config = server.GetApplicationHostConfiguration();
                config.GetSection("system.webServer/security/authentication/anonymousAuthentication", created.Name)["enabled"] = false;
                config.GetSection("system.webServer/security/authentication/windowsAuthentication", created.Name)["enabled"] = true;
            });

            using var anonymous = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            using var integrated = new HttpClient(new HttpClientHandler { UseDefaultCredentials = true }) { Timeout = TimeSpan.FromSeconds(60) };
            try
            {
                site.Start();
                using (var denied = await GetWithRetry(anonymous, $"http://localhost:{port}/Default.aspx"))
                {
                    Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
                    Assert.Contains(denied.Headers.WwwAuthenticate, h => h.Scheme == "Negotiate" || h.Scheme == "NTLM");
                }

                using var allowed = await GetWithRetry(integrated, $"http://localhost:{port}/Default.aspx");
                Assert.Equal(HttpStatusCode.OK, allowed.StatusCode);
                var parts = (await allowed.Content.ReadAsStringAsync()).Trim().Split('|');
                Assert.Equal("True", parts[0]);
                Assert.Contains(parts[1], new[] { "Negotiate", "NTLM", "Kerberos" });
                Assert.Equal(WindowsIdentity.GetCurrent().Name, parts[2], ignoreCase: true);
            }
            finally
            {
                StopQuietly(site);
            }

            var saved = File.ReadAllText(lab.ConfigFile);
            Assert.Contains("<location path=\"WinAuth-Test\"", saved, StringComparison.Ordinal);
        }

        private static string? FrameworkCompiler(string name)
        {
            var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Microsoft.NET", "Framework64", "v4.0.30319", name);
            return File.Exists(path) ? path : null;
        }

        /// <summary>Compiles the code-behind into bin\Lab.dll with the .NET Framework 4.x compiler (lab output only).</summary>
        private static void Compile(string compiler, string source, string output)
        {
            var framework = Path.GetDirectoryName(compiler)!;
            var start = new ProcessStartInfo(compiler) { UseShellExecute = false, RedirectStandardOutput = true, CreateNoWindow = true };
            foreach (var argument in new[] { "/nologo", "/target:library", $"/out:{output}", $"/reference:{Path.Combine(framework, "System.Web.dll")}", source })
            {
                start.ArgumentList.Add(argument);
            }

            using var process = Process.Start(start)!;
            var text = process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            Assert.True(process.ExitCode == 0, text);
        }

        [Theory]
        [InlineData("csc.exe", "cs", "namespace Lab { public class DefaultPage : System.Web.UI.Page { protected override void OnLoad(System.EventArgs e) { Response.Write(\"compiled=\" + (6 * 7) + \";asm=\" + GetType().BaseType.Assembly.GetName().Name); } } }")]
        [InlineData("vbc.exe", "vb", "Namespace Lab\r\nPublic Class DefaultPage\r\nInherits System.Web.UI.Page\r\nProtected Overrides Sub OnLoad(e As System.EventArgs)\r\nResponse.Write(\"compiled=\" & (6 * 7).ToString() & \";asm=\" & Me.GetType().BaseType.Assembly.GetName().Name)\r\nEnd Sub\r\nEnd Class\r\nEnd Namespace")]
        public async Task PrecompiledWebFormsProjectRunsFromBin(string compilerName, string extension, string codeBehind)
        {
            using var lab = new IisExpressLab();
            var compiler = FrameworkCompiler(compilerName);
            if (!lab.Installed || compiler == null)
            {
                _output.WriteLine("IIS Express or the .NET Framework 4.x compiler is not installed: scenario not applicable.");
                return;
            }

            var folder = lab.Site($"compiled-{extension}",
                ("Default.aspx", "<%@ Page Language=\"C#\" Inherits=\"Lab.DefaultPage\" %>"),
                ("web.config", "<?xml version=\"1.0\"?><configuration><system.web><compilation debug=\"false\" targetFramework=\"4.7.2\" /><httpRuntime targetFramework=\"4.7.2\" /></system.web></configuration>"),
                ($"src\\DefaultPage.{extension}", codeBehind));
            Directory.CreateDirectory(Path.Combine(folder, "bin"));
            Compile(compiler, Path.Combine(folder, "src", $"DefaultPage.{extension}"), Path.Combine(folder, "bin", "Lab.dll"));

            var port = IisExpressLab.FreePort();
            var site = AddSite(lab, $"Compiled-{extension}", "http", $"*:{port}:localhost", folder);
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            try
            {
                site.Start();
                using var response = await GetWithRetry(client, $"http://localhost:{port}/Default.aspx");
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                Assert.Contains("compiled=42;asm=Lab", await response.Content.ReadAsStringAsync());
            }
            finally
            {
                StopQuietly(site);
            }
        }
    }
}
