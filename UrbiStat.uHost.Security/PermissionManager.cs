// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Linq;

namespace UrbiStat.uHost.Security
{
    /// <summary>A request to access a path that is not (yet) authorized, shown to the user.</summary>
    public sealed class AccessRequest
    {
        public string Path { get; init; } = string.Empty;

        public string? RealPath { get; init; }

        public FilePermission Permission { get; init; }

        public string Operation { get; init; } = string.Empty;

        public string Reason { get; init; } = string.Empty;

        public string? Project { get; init; }

        /// <summary>The rule scopes the user is allowed to choose from (never broader than needed).</summary>
        public bool CanGrantDirectory { get; init; }
    }

    public enum AccessRequestAnswer
    {
        Deny,
        AllowOnce,
        AllowFile,
        AllowDirectory,
    }

    /// <summary>
    /// Manages user path rules: grant (persistent or session-only), revoke, list and validate.
    /// Enterprise constraints (AllowUserPathRules, MaxUserPermission, deny rules, too-broad locations) are enforced here.
    /// </summary>
    public sealed class PermissionManager
    {
        private readonly SecurityPaths _paths;
        private readonly Func<SecuritySettings> _settings;
        private readonly Action _reload;
        private readonly IAuditLogger _audit;
        private readonly PathValidator _validator;
        private readonly List<PathRule> _sessionRules = new List<PathRule>();
        private readonly object _lock = new object();

        public PermissionManager(SecurityPaths paths, Func<SecuritySettings> settings, Action reload, IAuditLogger audit, PathValidator validator)
        {
            _paths = paths;
            _settings = settings;
            _reload = reload;
            _audit = audit;
            _validator = validator;
        }

        public IReadOnlyList<PathRule> SessionRules
        {
            get
            {
                lock (_lock)
                {
                    return _sessionRules.Where(r => !r.IsExpired).ToList();
                }
            }
        }

        /// <summary>Grants a rule. Returns null on success or a human readable refusal.</summary>
        public string? Grant(string path, FilePermission permission, bool isFile, bool recursive, bool persistent, string? project, string reason, TimeSpan? duration = null)
        {
            var settings = _settings();
            if (!settings.AllowUserPathRules)
            {
                return Refuse(path, "User path rules are disabled by the enterprise policy.");
            }

            var validation = _validator.ValidateSyntax(path);
            if (!validation.IsValid)
            {
                return Refuse(path, validation.Message);
            }

            if ((permission & ~settings.MaxUserPermission) != 0)
            {
                return Refuse(path, $"The enterprise policy limits user grants to {FilePermissionParser.Describe(settings.MaxUserPermission)}.");
            }

            if (!isFile && SensitivePaths.IsTooBroad(validation.ApparentPath))
            {
                return Refuse(path, "The location is too broad to be authorized as a whole; choose a project folder or a single file.");
            }

            if (settings.DeniedPaths.Any(rule => AccessPolicy.Covers(rule, validation.ApparentPath, forDeny: true)))
            {
                return Refuse(path, "The location is protected by a deny rule and cannot be authorized.");
            }

            var expires = duration.HasValue ? DateTimeOffset.UtcNow.Add(duration.Value) : (DateTimeOffset?)null;
            if (persistent)
            {
                var section = SecurityPolicyLoader.ReadUserSection(_paths) ?? new SecuritySectionDocument();
                section.AllowedPaths ??= new List<PathRuleDocument>();
                section.AllowedPaths.RemoveAll(r => string.Equals(r.Path, validation.ApparentPath, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(r.Kind ?? "Directory", isFile ? "File" : "Directory", StringComparison.OrdinalIgnoreCase));
                section.AllowedPaths.Add(new PathRuleDocument
                {
                    Path = validation.ApparentPath,
                    Permission = permission.ToString(),
                    Kind = isFile ? "File" : "Directory",
                    Recursive = recursive && !isFile,
                    Project = project,
                    Reason = reason,
                    ExpiresUtc = expires,
                });
                SecurityPolicyLoader.WriteUserSection(_paths, section);
                _reload();
            }
            else
            {
                lock (_lock)
                {
                    _sessionRules.Add(new PathRule(validation.ApparentPath, permission, isFile, recursive, RuleSource.Session)
                    {
                        Project = project,
                        Reason = reason,
                        ExpiresUtc = expires,
                    });
                }
            }

            _audit.Write("Policy.Grant", AuditSeverity.Warning, persistent ? "Grant persistent path rule" : "Grant session path rule", AuditOutcome.Success,
                validation.ApparentPath, $"{FilePermissionParser.Describe(permission)}; {(isFile ? "file" : recursive ? "directory (recursive)" : "directory")}; {reason}", project);
            return null;
        }

        /// <summary>Revokes a user or session rule by id. Enterprise and built-in rules cannot be revoked here.</summary>
        public bool Revoke(PathRule rule)
        {
            if (rule.Source == RuleSource.Session)
            {
                lock (_lock)
                {
                    _sessionRules.RemoveAll(r => r.Id == rule.Id);
                }
            }
            else if (rule.Source == RuleSource.User)
            {
                var section = SecurityPolicyLoader.ReadUserSection(_paths);
                if (section?.AllowedPaths == null)
                {
                    return false;
                }

                var removed = section.AllowedPaths.RemoveAll(r => string.Equals(r.Path, rule.CanonicalPath, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(r.Kind ?? "Directory", rule.IsFile ? "File" : "Directory", StringComparison.OrdinalIgnoreCase));
                if (removed == 0)
                {
                    return false;
                }

                SecurityPolicyLoader.WriteUserSection(_paths, section);
                _reload();
            }
            else
            {
                _audit.Write("Policy.Revoke", AuditSeverity.Warning, "Revoke path rule", AuditOutcome.Denied, rule.CanonicalPath, $"{rule.Source} rules cannot be revoked by the user.");
                return false;
            }

            _audit.Write("Policy.Revoke", AuditSeverity.Warning, "Revoke path rule", AuditOutcome.Success, rule.CanonicalPath, rule.Source.ToString(), rule.Project);
            return true;
        }

        /// <summary>Checks the configured rules and reports risky or ineffective entries.</summary>
        public IReadOnlyList<string> ValidateRules()
        {
            var settings = _settings();
            var issues = new List<string>(settings.Warnings);
            foreach (var rule in settings.AllowedPaths.Concat(SessionRules))
            {
                if (rule.IsExpired)
                {
                    issues.Add($"Expired rule: {rule}");
                }

                if (settings.DeniedPaths.Any(d => AccessPolicy.Covers(d, rule.CanonicalPath, forDeny: true)))
                {
                    issues.Add($"Ineffective rule (overridden by a deny rule): {rule}");
                }

                if (rule.Recursive && rule.Permission.HasFlag(FilePermission.Delete))
                {
                    issues.Add($"Risky rule (recursive delete): {rule}");
                }

                if (rule.Source != RuleSource.Enterprise && SensitivePaths.IsTooBroad(rule.CanonicalPath) && !rule.IsFile)
                {
                    issues.Add($"Overly broad rule: {rule}");
                }
            }

            return issues;
        }

        private string Refuse(string path, string reason)
        {
            _audit.Write("Policy.Grant", AuditSeverity.Warning, "Grant path rule", AuditOutcome.Denied, path, reason);
            return reason;
        }
    }
}
