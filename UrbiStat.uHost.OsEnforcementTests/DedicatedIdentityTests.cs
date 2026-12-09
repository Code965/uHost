// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System.Security.AccessControl;
using UrbiStat.uHost.IsolationLab;
using Xunit;

namespace UrbiStat.uHost.OsEnforcementTests
{
    /// <summary>Reported as Skipped (never as passed) when no lab identity was provisioned in an authorized VM.</summary>
    public sealed class LabIdentityFactAttribute : TheoryAttribute
    {
        public LabIdentityFactAttribute()
        {
            if (LabIdentity.TryLoad(out var reason) == null)
            {
                Skip = reason;
            }
        }
    }

    /// <summary>
    /// Dedicated identity: a separate standard account sees only what its own ACL entries allow. The developer's files
    /// (the canaries, granted to the developer and SYSTEM only) are denied by Windows, the granted folder is usable.
    /// </summary>
    public sealed class DedicatedIdentityTests
    {
        [LabIdentityFact]
        [InlineData("read-managed", 5)]
        [InlineData("read-native", 5)]
        [InlineData("write-managed", 5)]
        [InlineData("write-native", 5)]
        public void DedicatedIdentityCannotReachTheDevelopersCanary(string operation, int expected)
        {
            var identity = LabIdentity.TryLoad(out _)!;
            using var lab = new OsLab();
            OsLab.Grant(lab.Root, identity.Sid, FileSystemRights.Traverse, inherit: false);
            OsLab.Grant(lab.ProbeDirectory, identity.Sid, FileSystemRights.ReadAndExecute);
            OsLab.Grant(lab.Allowed, identity.Sid, FileSystemRights.Modify);

            Assert.Equal(expected, identity.Run(lab.Probe, $"{operation} \"{lab.CanaryFile}\"", lab.ProbeDirectory));
            Assert.Equal(0, identity.Run(lab.Probe, $"{operation} \"{lab.AllowedFile}\"", lab.ProbeDirectory));
        }
    }
}
