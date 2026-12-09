// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Diagnostics;
using System.IO;
using Xunit;

namespace UrbiStat.uHost.IntegrationTests
{
    /// <summary>
    /// Runs the real CertificateInstaller.exe as a standard user: its own (elevated-side) validation must refuse
    /// requests before any HTTP.sys call, because the signed helper can be started with "runas" by any process.
    /// </summary>
    public sealed class PrivilegedHelperProcessTests
    {
        private static string? Helper()
        {
            var configuration = AppContext.BaseDirectory.Contains($"{Path.DirectorySeparatorChar}Debug{Path.DirectorySeparatorChar}", StringComparison.OrdinalIgnoreCase) ? "Debug" : "Release";
            var root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", ".."));
            var path = Path.Combine(root, "CertificateInstaller", "bin", configuration, "net10.0-windows10.0.17763.0", "CertificateInstaller.exe");
            return File.Exists(path) ? path : null;
        }

        private static int Run(params string[] arguments)
        {
            var start = new ProcessStartInfo(Helper()!) { UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true, CreateNoWindow = true };
            foreach (var argument in arguments)
            {
                start.ArgumentList.Add(argument);
            }

            using var process = Process.Start(start)!;
            process.StandardOutput.ReadToEnd();
            process.StandardError.ReadToEnd();
            process.WaitForExit();
            return process.ExitCode;
        }

        [Theory]
        [InlineData(-13, "/u:http://+:80/")]
        [InlineData(-13, "/u:http://*:8080/")]
        [InlineData(-13, "/u:http://ugeo:80/path/")]
        [InlineData(-13, "/u:http://ugeo/")]
        [InlineData(-13, "/u:file://ugeo:80/")]
        [InlineData(-10, "/s:Root", "/h:0642e76ee13f88f5ce08bfb16c57d2165e8d0172", "/o:443", "/a:0.0.0.0", "/i:214124cd-d05b-4309-9af9-9caa44b2b74a")]
        [InlineData(-11, "/s:MY", "/h:not-a-thumbprint", "/o:443", "/a:0.0.0.0")]
        [InlineData(-3, "/verb:appcmd", "/launcher:C:\\Windows\\System32\\notepad.exe")]
        public void HelperRefusesInvalidRequestsOnItsOwnSide(int expected, params string[] arguments)
        {
            if (Helper() == null)
            {
                return;
            }

            Assert.Equal(expected, Run(arguments));
        }
    }
}
