// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using UrbiStat.uHost.IsolationLab;
using Xunit;

namespace UrbiStat.uHost.OsEnforcementTests
{
    /// <summary>
    /// The probe bypasses the Secure File Access Layer on purpose (System.IO and CreateFileW). Any denial observed here
    /// is enforced by the Windows access check on the process token. The control group (no isolation) must succeed on
    /// the same files, otherwise the test would prove nothing.
    /// </summary>
    public sealed class FileSystemEnforcementTests
    {
        private const int Allowed = 0;
        private const int Denied = 5;
        private const int Blocked = 10;

        private static readonly string[] ReadOperations = { "read-managed", "read-native", "list-managed" };
        private static readonly string[] WriteOperations = { "write-managed", "write-native" };

        [Theory]
        [InlineData("read-managed")]
        [InlineData("read-native")]
        [InlineData("write-managed")]
        [InlineData("write-native")]
        public void ControlGroupWithoutIsolationCanReachTheCanary(string operation)
        {
            using var lab = new OsLab();
            Assert.Equal(Allowed, lab.RunProbe(IsolationMode.None, operation, lab.CanaryFile));
        }

        [Theory]
        [InlineData("read-managed")]
        [InlineData("read-native")]
        [InlineData("write-managed")]
        [InlineData("write-native")]
        public void RestrictedTokenCannotReachTheCanary(string operation)
        {
            using var lab = new OsLab();
            Assert.Equal(Denied, lab.RunProbe(IsolationMode.RestrictedToken, operation, lab.CanaryFile));
        }

        [Fact]
        public void RestrictedTokenCannotListTheCanaryFolder()
        {
            using var lab = new OsLab();
            Assert.Equal(Allowed, lab.RunProbe(IsolationMode.None, "list-managed", lab.Canaries));
            Assert.Equal(Denied, lab.RunProbe(IsolationMode.RestrictedToken, "list-managed", lab.Canaries));
        }

        [Theory]
        [InlineData("read-managed")]
        [InlineData("read-native")]
        [InlineData("write-managed")]
        [InlineData("write-native")]
        public void RestrictedTokenCanUseExplicitlyGrantedFolder(string operation)
        {
            using var lab = new OsLab();
            Assert.Equal(Allowed, lab.RunProbe(IsolationMode.RestrictedToken, operation, lab.AllowedFile));
        }

        [Theory]
        [InlineData("write-managed")]
        [InlineData("write-native")]
        public void LowIntegrityCannotWriteTheCanary(string operation)
        {
            using var lab = new OsLab();
            Assert.Equal(Denied, lab.RunProbe(IsolationMode.LowIntegrity, operation, lab.CanaryFile));
            Assert.Equal(Allowed, lab.RunProbe(IsolationMode.LowIntegrity, operation, lab.AllowedFile));
        }

        [Theory]
        [InlineData("read-managed")]
        [InlineData("read-native")]
        public void LowIntegrityStillReadsTheCanary(string operation)
        {
            // Documented limitation: mandatory integrity control is no-write-up only (no-read-up is not the default).
            using var lab = new OsLab();
            Assert.Equal(Allowed, lab.RunProbe(IsolationMode.LowIntegrity, operation, lab.CanaryFile));
        }

        [Theory]
        [InlineData("read-managed")]
        [InlineData("read-native")]
        [InlineData("write-managed")]
        [InlineData("write-native")]
        public void AppContainerCannotReachTheCanary(string operation)
        {
            using var lab = new OsLab();
            using var container = new AppContainerProfile("uhost.lab." + Guid.NewGuid().ToString("N").Substring(0, 12));
            lab.GrantAppContainer(container.Sid);
            Assert.Equal(Denied, lab.RunProbe(IsolationMode.AppContainer, operation, lab.CanaryFile, container.Sid));
            Assert.Equal(Allowed, lab.RunProbe(IsolationMode.AppContainer, operation, lab.AllowedFile, container.Sid));
        }

        [Fact]
        public void AppContainerBlocksLoopbackConnectionsRestrictedTokenDoesNot()
        {
            using var lab = new OsLab();
            using var container = new AppContainerProfile("uhost.lab." + Guid.NewGuid().ToString("N").Substring(0, 12));
            lab.GrantAppContainer(container.Sid);
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            try
            {
                var port = ((IPEndPoint)listener.LocalEndpoint).Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                Assert.Equal(Allowed, lab.RunProbe(IsolationMode.None, "connect", port));

                // Restricted tokens do not restrict networking (documented limitation).
                Assert.Equal(Allowed, lab.RunProbe(IsolationMode.RestrictedToken, "connect", port));

                // AppContainer network isolation is enforced by the Windows Filtering Platform, with and without
                // the internetClient / privateNetworkClientServer capabilities (loopback is never allowed).
                Assert.Equal(Blocked, lab.RunProbe(IsolationMode.AppContainer, "connect", port, container.Sid));
                Assert.Equal(Blocked, lab.RunProbe(IsolationMode.AppContainer, "connect", port, container.Sid, new SecurityIdentifier("S-1-15-3-1"), new SecurityIdentifier("S-1-15-3-3")));
            }
            finally
            {
                listener.Stop();
            }
        }
    }
}
