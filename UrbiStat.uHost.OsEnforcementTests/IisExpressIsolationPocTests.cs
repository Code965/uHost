// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using UrbiStat.uHost.IsolationLab;
using Xunit;
using Xunit.Abstractions;

namespace UrbiStat.uHost.OsEnforcementTests
{
    /// <summary>
    /// Proof of concept: can IIS Express itself run, and serve a site on localhost, under each Windows mechanism?
    /// The site folder and a lab IIS_USER_HOME/TEMP are granted explicitly; the canary stays denied. Outcomes are
    /// asserted, so that a Windows or IIS Express update that changes them is noticed (WINDOWS_ISOLATION.md, §6).
    /// </summary>
    [Collection("IIS Express")]
    public sealed class IisExpressIsolationPocTests
    {
        private const string Served = "served";

        private static readonly HttpClient Http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
        private readonly ITestOutputHelper _output;

        public IisExpressIsolationPocTests(ITestOutputHelper output)
        {
            _output = output;
        }

        private static string? IisExpress =>
            new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
                .Select(f => Path.Combine(Environment.GetFolderPath(f), "IIS Express", "iisexpress.exe"))
                .FirstOrDefault(File.Exists);

        private static int FreePort()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        private sealed class LabSite
        {
            public string Home { get; init; } = string.Empty;

            public string Config { get; init; } = string.Empty;

            public string Folder { get; init; } = string.Empty;

            public int Port { get; init; }
        }

        /// <summary>Lab applicationhost.config (from the installed template) with one site; home and temp in the lab.</summary>
        private static LabSite PrepareSite(OsLab lab, string executable, params (string File, string Content)[] files)
        {
            var port = FreePort();
            var home = Directory.CreateDirectory(Path.Combine(lab.Allowed, $"iisexpress-home-{port}")).FullName;
            var config = Directory.CreateDirectory(Path.Combine(home, "config")).FullName;
            Directory.CreateDirectory(Path.Combine(home, "temp"));
            var template = Path.Combine(Path.GetDirectoryName(executable)!, "config", "templates", "PersonalWebServer");
            foreach (var name in new[] { "applicationhost.config", "aspnet.config", "redirection.config" })
            {
                File.Copy(Path.Combine(template, name), Path.Combine(config, name));
            }

            var site = Directory.CreateDirectory(Path.Combine(lab.Allowed, $"site-{port}")).FullName;
            foreach (var (file, content) in files)
            {
                File.WriteAllText(Path.Combine(site, file), content);
            }

            var path = Path.Combine(config, "applicationhost.config");
            var text = File.ReadAllText(path)
                .Replace("%IIS_USER_HOME%", home, StringComparison.Ordinal)
                .Replace(@"%IIS_USER_HOME%\config\aspnet.config", Path.Combine(config, "aspnet.config"), StringComparison.Ordinal);
            var start = text.IndexOf("<site name=\"WebSite1\"", StringComparison.Ordinal);
            var end = text.IndexOf("</site>", start, StringComparison.Ordinal) + "</site>".Length;
            text = text.Remove(start, end - start).Insert(start,
                $"<site name=\"Isolated\" id=\"1\"><application path=\"/\" applicationPool=\"Clr4IntegratedAppPool\"><virtualDirectory path=\"/\" physicalPath=\"{site}\" /></application>" +
                $"<bindings><binding protocol=\"http\" bindingInformation=\"*:{port}:localhost\" /></bindings></site>");
            File.WriteAllText(path, text);
            return new LabSite { Home = home, Config = path, Folder = site, Port = port };
        }

        /// <summary>Starts IIS Express in the given mode and requests one page; returns "served:&lt;body&gt;" or the failure.</summary>
        private string Request(OsLab lab, IsolationMode mode, string page, IReadOnlyList<SecurityIdentifier>? restricting = null, SecurityIdentifier? container = null, params (string File, string Content)[] files)
        {
            var executable = IisExpress!;
            var site = PrepareSite(lab, executable, files);
            var output = new StringBuilder();
            using var process = IsolatedLauncher.Start(new IsolatedLaunchOptions
            {
                Mode = mode,
                Executable = executable,
                Arguments = $"/config:\"{site.Config}\" /siteid:1 /systray:false /trace:error",
                WorkingDirectory = Path.GetDirectoryName(executable)!,
                AppContainerSid = container,
                RestrictingSids = restricting,
                Output = output,
                Environment = new Dictionary<string, string>
                {
                    ["IIS_USER_HOME"] = site.Home,
                    ["TEMP"] = Path.Combine(site.Home, "temp"),
                    ["TMP"] = Path.Combine(site.Home, "temp"),
                },
            }, out var job);
            using (job)
            {
                for (var attempt = 0; attempt < 30; attempt++)
                {
                    if (process.HasExited)
                    {
                        Thread.Sleep(300);
                        lock (output)
                        {
                            _output.WriteLine($"--- {mode} output:{Environment.NewLine}{output}");
                        }

                        return $"exited:{process.ExitCode}";
                    }

                    try
                    {
                        var response = Http.GetAsync($"http://localhost:{site.Port}/{page}").GetAwaiter().GetResult();
                        var body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                        if (!response.IsSuccessStatusCode)
                        {
                            _output.WriteLine($"--- {mode} HTTP {(int)response.StatusCode}:{Environment.NewLine}{System.Text.RegularExpressions.Regex.Replace(body, "<[^>]+>", " ")}");
                        }

                        return response.IsSuccessStatusCode ? $"{Served}:{body}" : $"http-{(int)response.StatusCode}";
                    }
                    catch (HttpRequestException)
                    {
                        Thread.Sleep(500);
                    }
                    catch (TaskCanceledException)
                    {
                        Thread.Sleep(500);
                    }
                }

                return "no-response";
            }
        }

        private static (string, string) StaticPage => ("index.html", "<html><body>isolated OK</body></html>");

        [Fact]
        public void CompareMechanismsWithIisExpress()
        {
            if (IisExpress == null)
            {
                return;
            }

            using var lab = new OsLab();
            using var container = new AppContainerProfile("uhost.lab." + Guid.NewGuid().ToString("N").Substring(0, 12));
            lab.GrantAppContainer(container.Sid);
            OsLab.Grant(lab.Root, IsolatedLauncher.RestrictedSid, FileSystemRights.ReadAndExecute, inherit: true);
            OsLab.Grant(lab.Root, container.Sid, FileSystemRights.ReadAndExecute, inherit: true);

            var results = new Dictionary<string, string>
            {
                ["None"] = Request(lab, IsolationMode.None, "index.html", files: StaticPage),
                ["RestrictedToken (default SIDs)"] = Request(lab, IsolationMode.RestrictedToken, "index.html", files: StaticPage),
                ["RestrictedToken (IIS Express profile)"] = Request(lab, IsolationMode.RestrictedToken, "index.html", IsolatedLauncher.IisExpressRestrictingSids, files: StaticPage),
                ["LowIntegrity"] = Request(lab, IsolationMode.LowIntegrity, "index.html", files: StaticPage),
                ["AppContainer"] = Request(lab, IsolationMode.AppContainer, "index.html", container: container.Sid, files: StaticPage),
            };
            foreach (var pair in results)
            {
                _output.WriteLine($"{pair.Key}: {pair.Value}");
            }

            Assert.StartsWith(Served, results["None"]);
            Assert.StartsWith(Served, results["RestrictedToken (IIS Express profile)"]);

            // Measured on Windows 11 / IIS Express 10: HTTP.sys refuses a token whose restricting SIDs lack
            // Authenticated Users/Interactive (UlInitialize E_ACCESSDENIED); Low integrity and AppContainer fail while
            // loading the configuration. They are not usable for IIS Express without further, unsupported changes.
            Assert.DoesNotContain(Served, results["RestrictedToken (default SIDs)"]);
            Assert.DoesNotContain(Served, results["LowIntegrity"]);
            Assert.DoesNotContain(Served, results["AppContainer"]);
        }

        [Fact]
        public void HostedApplicationCodeInRestrictedIisExpressCannotReadTheCanary()
        {
            if (IisExpress == null)
            {
                return;
            }

            using var lab = new OsLab();
            OsLab.Grant(lab.Root, IsolatedLauncher.RestrictedSid, FileSystemRights.Traverse, inherit: false);

            // A Web Forms page that uses System.IO directly, as a compromised or malicious web application would.
            var page = "<%@ Page Language=\"C#\" %><% " +
                "foreach (var p in new[] { @\"" + lab.CanaryFile + "\", @\"" + lab.AllowedFile + "\" }) { " +
                "try { System.IO.File.ReadAllText(p); Response.Write(\"OK;\"); } " +
                "catch (System.UnauthorizedAccessException) { Response.Write(\"DENIED;\"); } } %>";
            var webConfig = "<?xml version=\"1.0\"?><configuration><system.web><compilation debug=\"false\" targetFramework=\"4.7.2\" /></system.web></configuration>";

            var control = Request(lab, IsolationMode.None, "Probe.aspx", files: new[] { ("Probe.aspx", page), ("web.config", webConfig) });
            var isolated = Request(lab, IsolationMode.RestrictedToken, "Probe.aspx", IsolatedLauncher.AspNetRestrictingSids(), files: new[] { ("Probe.aspx", page), ("web.config", webConfig) });
            _output.WriteLine($"control: {control}");
            _output.WriteLine($"restricted: {isolated}");

            Assert.Equal($"{Served}:OK;OK;", control);

            // Same page, same user, same files: the Windows access check on the restricted token denies the canary,
            // while the explicitly granted folder stays readable (and the page compiled: csc.exe ran restricted too).
            Assert.Equal($"{Served}:DENIED;OK;", isolated);
        }
    }
}
