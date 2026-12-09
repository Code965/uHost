// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using UrbiStat.uHost.Security;

namespace UrbiStat.uHost.IntegrationTests
{
    /// <summary>
    /// A disposable IIS Express laboratory: private applicationhost.config copied from the installed template,
    /// fictitious web sites, and a lab-only uHost security policy. Nothing outside %TEMP% is modified.
    /// </summary>
    public sealed class IisExpressLab : IDisposable
    {
        public IisExpressLab(object? extraPolicy = null, bool restrictedToken = false)
        {
            JexusManager.LogHelper.Initialize(Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance);
            Root = Path.Combine(Path.GetTempPath(), "uhost-it", Guid.NewGuid().ToString("N"));
            Sites = Directory.CreateDirectory(Path.Combine(Root, "Development")).FullName;
            ConfigDirectory = Directory.CreateDirectory(Path.Combine(Root, "IISExpress", "config")).FullName;
            var template = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "IIS Express", "config", "templates", "PersonalWebServer");
            Installed = File.Exists(Path.Combine(template, "applicationhost.config"));
            if (Installed)
            {
                foreach (var name in new[] { "applicationhost.config", "aspnet.config", "redirection.config" })
                {
                    File.Copy(Path.Combine(template, name), Path.Combine(ConfigDirectory, name));
                }

                // Point the CLR configuration to the lab copy and remove the template's sample site.
                var config = File.ReadAllText(ConfigFile)
                    .Replace(@"%IIS_USER_HOME%\config\aspnet.config", Path.Combine(ConfigDirectory, "aspnet.config"), StringComparison.Ordinal);
                var start = config.IndexOf("<site name=\"WebSite1\"", StringComparison.Ordinal);
                var end = config.IndexOf("</site>", start, StringComparison.Ordinal) + "</site>".Length;
                File.WriteAllText(ConfigFile, config.Remove(start, end - start));
            }

            var policy = Path.Combine(Root, "policy", "policy.json");
            Directory.CreateDirectory(Path.GetDirectoryName(policy)!);
            File.WriteAllText(policy, JsonSerializer.Serialize(extraPolicy ?? new
            {
                Security = new
                {
                    RestrictIisExpressToken = restrictedToken,
                    AllowedPaths = new[]
                    {
                        new { Path = Sites, Permission = "ReadWrite", Recursive = true },
                        new { Path = ConfigDirectory, Permission = "ReadWrite", Recursive = false },
                    },
                },
            }));
            Security = new SecurityContext(new SecurityPaths { DataDirectory = Path.Combine(Root, "data"), EnterprisePolicyFile = policy, SkipEnterpriseAclCheck = true }, "it");
            SecurityContext.Current = Security;
        }

        public bool Installed { get; }

        public string Root { get; }

        public string Sites { get; }

        public string ConfigDirectory { get; }

        public string ConfigFile => Path.Combine(ConfigDirectory, "applicationhost.config");

        public SecurityContext Security { get; }

        public static int FreePort()
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            listener.Stop();
            return port;
        }

        public string Site(string name, params (string File, string Content)[] files)
        {
            var folder = Directory.CreateDirectory(Path.Combine(Sites, name)).FullName;
            foreach (var (file, content) in files)
            {
                var path = Path.Combine(folder, file);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, content);
            }

            return folder;
        }

        public void Dispose()
        {
            try
            {
                Directory.Delete(Root, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
    }
}
