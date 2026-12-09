// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text.Json;
using UrbiStat.uHost.Security;

namespace Tests
{
    /// <summary>
    /// uHost: the configuration library now reads and writes through the Secure File Access Layer (Default Deny).
    /// The upstream tests work on fixture files copied into the test output folder, so the test run is given an
    /// explicit, lab-only policy that authorizes exactly that folder. No test assertion was changed.
    /// </summary>
    internal static class SecurityTestSetup
    {
        [ModuleInitializer]
        internal static void Initialize()
        {
            var lab = Path.Combine(Path.GetTempPath(), "uhost-upstream-tests", Guid.NewGuid().ToString("N"));
            var policy = Path.Combine(lab, "policy", "policy.json");
            Directory.CreateDirectory(Path.GetDirectoryName(policy)!);
            var document = new
            {
                Security = new
                {
                    AllowedPaths = new[]
                    {
                        new { Path = AppContext.BaseDirectory, Permission = "Full", Recursive = true, Reason = "Upstream test fixtures" },
                    },
                },
            };
            File.WriteAllText(policy, JsonSerializer.Serialize(document));
            SecurityContext.Current = new SecurityContext(new SecurityPaths
            {
                DataDirectory = Path.Combine(lab, "data"),
                EnterprisePolicyFile = policy,
                SkipEnterpriseAclCheck = true,
            }, "test");
        }
    }
}
