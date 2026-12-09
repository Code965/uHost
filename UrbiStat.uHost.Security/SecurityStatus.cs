// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Principal;

namespace UrbiStat.uHost.Security
{
    public enum ProtectionState
    {
        Active,
        Disabled,
        NotConfigured,
        NotSupported,
        Warning,
    }

    public enum ProtectionLayer
    {
        Application,
        OperatingSystem,
    }

    public sealed class SecurityStatusItem
    {
        public string Area { get; init; } = string.Empty;

        public ProtectionState State { get; init; }

        public ProtectionLayer Layer { get; init; }

        public string Detail { get; init; } = string.Empty;
    }

    /// <summary>
    /// Honest status of every protection shown in Security Center. A protection is reported "Active" only when it
    /// is actually enforced; OS-level isolation that uHost does not configure is reported as Not configured.
    /// </summary>
    public static class SecurityStatus
    {
        public static IReadOnlyList<SecurityStatusItem> Build(SecurityContext context)
        {
            var s = context.Settings;
            var items = new List<SecurityStatusItem>
            {
                new SecurityStatusItem
                {
                    Area = "Enterprise policy",
                    Layer = ProtectionLayer.Application,
                    State = s.LockdownApplied || s.EnterprisePolicyRejected ? ProtectionState.Warning : s.EnterprisePolicySource == null ? ProtectionState.NotConfigured : ProtectionState.Active,
                    Detail = s.LockdownApplied || s.EnterprisePolicyRejected
                        ? "Enterprise policy present but not usable: lockdown applied" + (string.IsNullOrEmpty(s.LockdownReason) ? "." : $" ({s.LockdownReason}).")
                          + " User path rules are disabled, user grants are limited to read only, every Allow* switch is off, audit and encrypted backups are on. Contact IT to fix the policy."
                        : s.EnterprisePolicySource ?? $"No policy at {context.Paths.EnterprisePolicyFile}. Built-in secure defaults are enforced.",
                },
                new SecurityStatusItem
                {
                    Area = "Secure File Access Layer (Default Deny)",
                    Layer = ProtectionLayer.Application,
                    State = ProtectionState.Active,
                    Detail = $"{context.AllAllowRules().Count} allow rules, {s.DeniedPaths.Count} deny rules. Applies to configuration files handled by uHost; it is not a sandbox.",
                },
                Flag("Network paths (UNC, mapped drives)", !s.AllowNetworkPaths, "Blocked by policy.", "Allowed by enterprise policy."),
                Flag("Symbolic links / junctions", !s.AllowReparsePoints, "Paths traversing links are refused.", "Allowed; real destinations are still authorized."),
                Flag("External connections from uHost", !s.AllowExternalConnections, "No update check, telemetry or crash upload exists; outbound connections are refused.", "Allowed by enterprise policy."),
                Flag("External links in the browser", !s.AllowExternalLinks, "Documentation links are copied to the clipboard instead of being opened.", "Allowed by enterprise policy."),
                Flag("Network-exposed bindings", !s.AllowNonLocalBindings, "Only localhost/loopback bindings can be started.", "Allowed by enterprise policy: check every binding."),
                new SecurityStatusItem
                {
                    Area = "Privilege elevation",
                    Layer = ProtectionLayer.Application,
                    State = s.AllowElevation ? ProtectionState.Warning : ProtectionState.Active,
                    Detail = s.AllowElevation
                        ? "Enabled by enterprise policy: each operation needs confirmation and a UAC prompt; all requests are audited."
                        : "Disabled: HTTP.sys, certificate store and URL ACL changes are refused.",
                },
                new SecurityStatusItem
                {
                    Area = "Current process",
                    Layer = ProtectionLayer.OperatingSystem,
                    State = IsElevated() ? ProtectionState.Warning : ProtectionState.Active,
                    Detail = IsElevated() ? "uHost is running elevated. Run it as a standard user." : "Running as a standard (non elevated) user.",
                },
                new SecurityStatusItem
                {
                    Area = "Audit log",
                    Layer = ProtectionLayer.Application,
                    State = s.EnableAuditLog ? ProtectionState.Active : ProtectionState.Disabled,
                    Detail = $"{context.Paths.LogDirectory} (owner-only ACL, masked, rotated). Application log: not tamper proof.",
                },
                new SecurityStatusItem
                {
                    Area = "Automatic configuration backup",
                    Layer = ProtectionLayer.Application,
                    State = s.EnableAutomaticBackup ? ProtectionState.Active : ProtectionState.Disabled,
                    Detail = $"{context.Paths.BackupDirectory}; {(s.EncryptBackups ? "DPAPI encrypted (current user)" : "NOT encrypted")}; keep {s.BackupRetentionCount} versions / {s.BackupRetentionDays} days.",
                },
                new SecurityStatusItem
                {
                    Area = "IIS Express executable verification",
                    Layer = ProtectionLayer.Application,
                    State = context.Processes.FindIisExpress(false, out var problems) != null ? ProtectionState.Active : problems.Count > 0 ? ProtectionState.Warning : ProtectionState.NotConfigured,
                    Detail = problems.Count > 0 ? string.Join(" ", problems) : "Program Files location + Microsoft Authenticode signature required; started without cmd.exe, with scrubbed secrets.",
                },
                JobContainment(context),
                new SecurityStatusItem
                {
                    Area = "Local-only bindings (*:port:localhost, hosts-file names)",
                    Layer = ProtectionLayer.Application,
                    State = ProtectionState.Warning,
                    Detail = "uHost refuses bindings that name other hosts, but HTTP.sys listens on every interface and filters only by the Host header: " +
                        "a request from another machine that sends \"Host: localhost\" is answered. Real isolation needs Windows Firewall to block inbound traffic on development ports (IT).",
                },
                new SecurityStatusItem
                {
                    Area = "File isolation of IIS Express (restricted token)",
                    Layer = ProtectionLayer.OperatingSystem,
                    State = s.RestrictIisExpressToken
                        ? (context.Processes.Launched.All(p => p.RunsWithRestrictedToken) ? ProtectionState.Active : ProtectionState.Warning)
                        : ProtectionState.Disabled,
                    Detail = s.RestrictIisExpressToken
                        ? "Enforced by Windows: IIS Express and the hosted application cannot open files granted only to you (profile, Documents, .ssh, browser data). " +
                          "Only authorized site/config folders, IIS Express logs and a private TEMP are granted to RESTRICTED. Folders readable by Users/Authenticated Users stay readable."
                        : "Off (policy RestrictIisExpressToken): IIS Express and the hosted application run with your full user rights; the Secure File Access Layer does not bind them.",
                },
                new SecurityStatusItem
                {
                    Area = "Windows Firewall rule for uHost.exe",
                    Layer = ProtectionLayer.OperatingSystem,
                    State = ProtectionState.NotConfigured,
                    Detail = "uHost never changes the firewall. IT can deploy an outbound block rule (tools/windows-hardening/Set-UHostFirewallRules.ps1).",
                },
                new SecurityStatusItem
                {
                    Area = "uHost installation folder",
                    Layer = ProtectionLayer.OperatingSystem,
                    State = IsProtectedInstall() ? ProtectionState.Active : ProtectionState.Warning,
                    Detail = IsProtectedInstall() ? AppContext.BaseDirectory + " is not writable by standard users." : AppContext.BaseDirectory + " is writable by standard users (portable/dev build): binaries could be replaced.",
                },
            };

            foreach (var warning in s.Warnings)
            {
                items.Add(new SecurityStatusItem { Area = "Policy warning", Layer = ProtectionLayer.Application, State = ProtectionState.Warning, Detail = warning });
            }

            return items;
        }

        private static SecurityStatusItem JobContainment(SecurityContext context)
        {
            var launched = context.Processes.Launched;
            var outside = launched.Count(p => !p.ContainedInJob);
            return new SecurityStatusItem
            {
                Area = "IIS Express containment (Job Object)",
                Layer = ProtectionLayer.OperatingSystem,
                State = outside == 0 ? ProtectionState.Active : ProtectionState.Warning,
                Detail = outside == 0
                    ? $"Enforced by Windows: kill on uHost exit, no breakaway, UI restrictions ({launched.Count} running). Does not limit file or network access."
                    : $"{outside} IIS Express process(es) are not inside the uHost job.",
            };
        }

        private static SecurityStatusItem Flag(string area, bool restricted, string whenRestricted, string whenAllowed) => new SecurityStatusItem
        {
            Area = area,
            Layer = ProtectionLayer.Application,
            State = restricted ? ProtectionState.Active : ProtectionState.Warning,
            Detail = restricted ? whenRestricted : whenAllowed,
        };

        private static bool IsElevated()
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }

        private static bool IsProtectedInstall()
        {
            try
            {
                return !SecureDirectory.IsWritableByNonAdministrators(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is InvalidOperationException)
            {
                return false;
            }
        }
    }
}
