// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Diagnostics;
using System.IO;
using System.Text.Json;

namespace UrbiStat.uHost.Security.Tests
{
    /// <summary>
    /// Disposable laboratory folder under %TEMP%. Tests only ever touch paths inside it (fictitious data).
    /// </summary>
    public sealed class Lab : IDisposable
    {
        public Lab()
        {
            Root = Path.Combine(Path.GetTempPath(), "uhost-tests", Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Root);
            Projects = Directory.CreateDirectory(Path.Combine(Root, "Development")).FullName;
            Outside = Directory.CreateDirectory(Path.Combine(Root, "Outside")).FullName;
            Paths = new SecurityPaths
            {
                DataDirectory = Path.Combine(Root, "Data"),
                EnterprisePolicyFile = Path.Combine(Root, "Policy", "policy.json"),
                SkipEnterpriseAclCheck = true,
            };
        }

        public string Root { get; }

        public string Projects { get; }

        public string Outside { get; }

        public SecurityPaths Paths { get; }

        public string File(string relative, string content = "<configuration />")
        {
            var path = Path.Combine(Root, relative);
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            System.IO.File.WriteAllText(path, content);
            return path;
        }

        public void WriteEnterprisePolicy(object security) => WriteJson(Paths.EnterprisePolicyFile, security);

        public void WriteUserSettings(object security) => WriteJson(Paths.UserSettingsFile, security);

        public SecurityContext Context() => new SecurityContext(Paths, "test");

        /// <summary>Creates a directory junction (no administrative rights needed).</summary>
        public bool TryCreateJunction(string link, string target)
        {
            var start = new ProcessStartInfo("cmd.exe")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            start.ArgumentList.Add("/c");
            start.ArgumentList.Add("mklink");
            start.ArgumentList.Add("/J");
            start.ArgumentList.Add(link);
            start.ArgumentList.Add(target);
            using var process = Process.Start(start)!;
            process.WaitForExit(10000);
            return Directory.Exists(link);
        }

        public static bool TryCreateSymlink(string link, string target)
        {
            try
            {
                System.IO.File.CreateSymbolicLink(link, target);
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
        }

        public void Dispose()
        {
            try
            {
                foreach (var dir in Directory.GetDirectories(Root, "*", SearchOption.AllDirectories))
                {
                    var info = new DirectoryInfo(dir);
                    if (info.Exists && info.LinkTarget != null)
                    {
                        info.Delete();
                    }
                }

                Directory.Delete(Root, recursive: true);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        private static void WriteJson(string path, object security)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            System.IO.File.WriteAllText(path, JsonSerializer.Serialize(new { Security = security }));
        }
    }
}
