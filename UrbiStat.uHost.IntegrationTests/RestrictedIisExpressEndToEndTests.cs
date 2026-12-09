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
    /// Policy RestrictIisExpressToken through the production path (IisExpressServerManager → SecureProcessLauncher):
    /// a Web Forms page hosted by IIS Express reads a canary (a file granted only to the user) with System.IO.
    /// With the normal token it succeeds; with the restricted token Windows denies it while the site keeps working.
    /// IIS_USER_HOME points into the lab, so no folder outside %TEMP% receives an ACE.
    /// </summary>
    [Collection("IIS Express")]
    public sealed class RestrictedIisExpressEndToEndTests
    {
        private static readonly HttpClient Http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        private readonly ITestOutputHelper _output;

        public RestrictedIisExpressEndToEndTests(ITestOutputHelper output)
        {
            _output = output;
        }

        private async Task<string> Probe(bool restricted)
        {
            using var lab = new IisExpressLab(restrictedToken: restricted);
            if (!lab.Installed)
            {
                return "not-installed";
            }

            var previousHome = Environment.GetEnvironmentVariable("IIS_USER_HOME");
            Environment.SetEnvironmentVariable("IIS_USER_HOME", Directory.CreateDirectory(Path.Combine(lab.Root, "iisexpress-home")).FullName);
            try
            {
                var canary = Path.Combine(Directory.CreateDirectory(Path.Combine(lab.Root, "canary")).FullName, "fictitious-secret.txt");
                File.WriteAllText(canary, "CANARY lab only");
                var page = "<%@ Page Language=\"C#\" %><% " +
                    "foreach (var p in new[] { @\"" + canary + "\", Server.MapPath(\"~/data.txt\") }) { " +
                    "try { System.IO.File.ReadAllText(p); Response.Write(\"OK;\"); } " +
                    "catch (System.UnauthorizedAccessException) { Response.Write(\"DENIED;\"); } } %>";
                var folder = lab.Site(restricted ? "restricted" : "control", ("Probe.aspx", page), ("data.txt", "site data"),
                    ("web.config", "<?xml version=\"1.0\"?><configuration><system.web><compilation debug=\"false\" targetFramework=\"4.7.2\" /></system.web></configuration>"));
                var port = IisExpressLab.FreePort();
                var server = new IisExpressServerManager(lab.ConfigFile);
                var created = server.Sites.Add(restricted ? "Restricted" : "Control", "http", $"*:{port}:localhost", folder);
                created.Applications[0].ApplicationPoolName = "Clr4IntegratedAppPool";
                server.CommitChanges();
                var site = new IisExpressServerManager(lab.ConfigFile).Sites[created.Name];
                try
                {
                    site.Start();
                    var launched = Assert.Single(lab.Security.Processes.Launched);
                    Assert.Equal(restricted, launched.RunsWithRestrictedToken);
                    Assert.True(launched.ContainedInJob);
                    for (var attempt = 0; attempt < 20; attempt++)
                    {
                        try
                        {
                            var response = await Http.GetAsync($"http://localhost:{port}/Probe.aspx");
                            var body = await response.Content.ReadAsStringAsync();
                            _output.WriteLine($"{(int)response.StatusCode} restricted={restricted}: {(body.Length > 400 ? body.Substring(0, 400) : body)}");
                            return response.IsSuccessStatusCode ? body.Trim() : $"http-{(int)response.StatusCode}";
                        }
                        catch (HttpRequestException)
                        {
                            await Task.Delay(500);
                        }
                    }

                    return "no-response";
                }
                finally
                {
                    try
                    {
                        site.Stop();
                    }
                    catch (Exception)
                    {
                    }

                    var grants = lab.Security.Audit.Query(e => e.EventType == "IisExpress.RestrictedGrant").Select(e => e.Resource).ToList();
                    Assert.All(grants, g => Assert.StartsWith(Path.GetTempPath().TrimEnd('\\'), g!, StringComparison.OrdinalIgnoreCase));
                    if (restricted)
                    {
                        Assert.NotEmpty(grants);
                    }
                }
            }
            finally
            {
                Environment.SetEnvironmentVariable("IIS_USER_HOME", previousHome);
            }
        }

        [Fact]
        public async Task HostedCodeCannotReadUserOnlyFilesWhenThePolicyIsOn()
        {
            var control = await Probe(restricted: false);
            if (control == "not-installed")
            {
                return;
            }

            Assert.Equal("OK;OK;", control);
            Assert.Equal("DENIED;OK;", await Probe(restricted: true));
        }
    }
}
