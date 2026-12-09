// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Origin of a rule or setting. Enterprise rules always take precedence over user rules.
    /// </summary>
    public enum RuleSource
    {
        BuiltIn,
        Enterprise,
        User,
        Session,
    }

    /// <summary>
    /// Outcome of loading the enterprise policy (policy.json under %ProgramData%).
    /// </summary>
    public enum EnterprisePolicyState
    {
        /// <summary>No enterprise policy exists: built-in secure defaults apply.</summary>
        NotPresent,

        /// <summary>The enterprise policy was read, trusted and applied.</summary>
        Applied,

        /// <summary>
        /// An enterprise policy is present but cannot be used (unreadable, locked, unparsable, untrusted ACL/owner, or
        /// containing a deny rule that cannot be applied). The lockdown profile is enforced, which is never more
        /// permissive than the built-in defaults.
        /// </summary>
        Lockdown,
    }

    /// <summary>
    /// A path rule as stored in a policy/settings JSON file.
    /// </summary>
    public sealed class PathRuleDocument
    {
        public string? Path { get; set; }

        /// <summary>Permission names, e.g. "Read", "ReadWrite", "Read,Write".</summary>
        public string? Permission { get; set; }

        /// <summary>"File" or "Directory". Directory is the default.</summary>
        public string? Kind { get; set; }

        /// <summary>Recursive grants must be explicit; the default is false.</summary>
        public bool Recursive { get; set; }

        public string? Project { get; set; }

        public string? Reason { get; set; }

        public DateTimeOffset? ExpiresUtc { get; set; }
    }

    /// <summary>
    /// The "Security" section of policy.json (enterprise) and settings.json (user).
    /// Nullable values mean "not specified" so that the merge can tell the difference
    /// between an explicit value and a missing one.
    /// </summary>
    public sealed class SecuritySectionDocument
    {
        public string? DefaultAccess { get; set; }

        public bool? AllowNetworkPaths { get; set; }

        public bool? AllowExternalConnections { get; set; }

        public bool? AllowExternalLinks { get; set; }

        public bool? AllowElevation { get; set; }

        public bool? AllowUserPathRules { get; set; }

        public bool? AllowNonLocalBindings { get; set; }

        public bool? AllowReparsePoints { get; set; }

        public bool? EnableAuditLog { get; set; }

        public bool? RestrictIisExpressToken { get; set; }

        public bool? EnableAutomaticBackup { get; set; }

        public bool? EncryptBackups { get; set; }

        public int? BackupRetentionCount { get; set; }

        public int? BackupRetentionDays { get; set; }

        public long? AuditMaxFileSizeBytes { get; set; }

        public int? AuditRetentionDays { get; set; }

        public long? MaxConfigurationFileBytes { get; set; }

        public string? MaxUserPermission { get; set; }

        public List<string>? AdditionalIisExpressInstallPaths { get; set; }

        public List<string>? PassThroughEnvironmentVariables { get; set; }

        public List<PathRuleDocument>? AllowedPaths { get; set; }

        public List<PathRuleDocument>? DeniedPaths { get; set; }
    }

    public sealed class SecurityDocument
    {
        public SecuritySectionDocument? Security { get; set; }
    }

    /// <summary>
    /// A validated, canonical path rule used at runtime.
    /// </summary>
    public sealed class PathRule
    {
        public PathRule(string canonicalPath, FilePermission permission, bool isFile, bool recursive, RuleSource source)
        {
            CanonicalPath = canonicalPath;
            Permission = permission;
            IsFile = isFile;
            Recursive = recursive && !isFile;
            Source = source;
            Id = Guid.NewGuid().ToString("N");
        }

        public string Id { get; init; }

        public string CanonicalPath { get; }

        public FilePermission Permission { get; }

        public bool IsFile { get; }

        public bool Recursive { get; }

        public RuleSource Source { get; }

        public string? Project { get; init; }

        public string? Reason { get; init; }

        public DateTimeOffset? ExpiresUtc { get; init; }

        [JsonIgnore]
        public bool IsExpired => ExpiresUtc.HasValue && ExpiresUtc.Value <= DateTimeOffset.UtcNow;

        public override string ToString()
        {
            var scope = IsFile ? "file" : Recursive ? "directory (recursive)" : "directory";
            return $"{CanonicalPath} [{scope}] {FilePermissionParser.Describe(Permission)} ({Source})";
        }
    }

    /// <summary>
    /// The effective security settings after merging built-in defaults, enterprise policy and user settings.
    /// Every flag defaults to the most restrictive value (Secure by Default).
    /// </summary>
    public sealed class SecuritySettings
    {
        public bool DefaultDeny { get; init; } = true;

        public bool AllowNetworkPaths { get; init; }

        public bool AllowExternalConnections { get; init; }

        public bool AllowExternalLinks { get; init; }

        public bool AllowElevation { get; init; }

        public bool AllowUserPathRules { get; init; } = true;

        public bool AllowNonLocalBindings { get; init; }

        public bool AllowReparsePoints { get; init; }

        public bool EnableAuditLog { get; init; } = true;

        /// <summary>
        /// Start IIS Express (and therefore the hosted application) with a Windows restricted token: files granted only
        /// to the user (profile, Documents, .ssh, browser data) become inaccessible to it, enforced by Windows.
        /// Off by default; the enterprise policy can force it on or forbid it, otherwise the user may turn it on.
        /// See docs/security/WINDOWS_ISOLATION.md §4.4.
        /// </summary>
        public bool RestrictIisExpressToken { get; init; }

        public bool EnableAutomaticBackup { get; init; } = true;

        public bool EncryptBackups { get; init; } = true;

        public int BackupRetentionCount { get; init; } = 50;

        public int BackupRetentionDays { get; init; } = 90;

        public long AuditMaxFileSizeBytes { get; init; } = 5L * 1024 * 1024;

        public int AuditRetentionDays { get; init; } = 90;

        public long MaxConfigurationFileBytes { get; init; } = 16L * 1024 * 1024;

        public FilePermission MaxUserPermission { get; init; } = FilePermission.ReadWrite;

        public IReadOnlyList<string> AdditionalIisExpressInstallPaths { get; init; } = Array.Empty<string>();

        public IReadOnlyList<string> PassThroughEnvironmentVariables { get; init; } = Array.Empty<string>();

        public IReadOnlyList<PathRule> AllowedPaths { get; init; } = Array.Empty<PathRule>();

        public IReadOnlyList<PathRule> DeniedPaths { get; init; } = Array.Empty<PathRule>();

        /// <summary>Where the enterprise policy came from, or null when none was found.</summary>
        public string? EnterprisePolicySource { get; init; }

        /// <summary>Problems found while loading/merging policies, shown in Security Center.</summary>
        public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();

        /// <summary>
        /// True when an enterprise policy is present but was rejected (unreadable, invalid, user writable or not owned by
        /// administrators). The lockdown profile is then in force (see <see cref="LockdownApplied"/>).
        /// </summary>
        public bool EnterprisePolicyRejected { get; init; }

        /// <summary>Outcome of loading the enterprise policy.</summary>
        public EnterprisePolicyState EnterprisePolicyState { get; init; } = EnterprisePolicyState.NotPresent;

        /// <summary>
        /// True when the enterprise policy is present but not usable and the lockdown profile is enforced: no user path
        /// rules, user permission ceiling ReadOnly, every Allow* switch off, audit and (encrypted) backups forced on.
        /// Security Center must report "Enterprise policy present but not usable: lockdown applied".
        /// </summary>
        public bool LockdownApplied => EnterprisePolicyState == EnterprisePolicyState.Lockdown;

        /// <summary>Why the lockdown profile is in force (no secrets, no file content), or null.</summary>
        public string? LockdownReason { get; init; }
    }
}
