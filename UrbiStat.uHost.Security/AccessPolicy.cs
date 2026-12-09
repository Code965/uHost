// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Linq;

namespace UrbiStat.uHost.Security
{
    public sealed class AccessDecision
    {
        public bool Allowed { get; init; }

        public FilePermission Requested { get; init; }

        public FilePermission Granted { get; init; }

        public string Path { get; init; } = string.Empty;

        public string Reason { get; init; } = string.Empty;

        public IReadOnlyList<PathRule> MatchedRules { get; init; } = Array.Empty<PathRule>();

        public PathRule? DenyRule { get; init; }
    }

    /// <summary>
    /// Default-deny evaluation of path rules. Deny rules always win; granted permissions are the union
    /// of all matching, non-expired allow rules; the request is allowed only if every requested flag is granted.
    /// </summary>
    public sealed class AccessPolicy
    {
        private readonly Func<IReadOnlyList<PathRule>> _allowRules;
        private readonly Func<IReadOnlyList<PathRule>> _denyRules;

        public AccessPolicy(Func<IReadOnlyList<PathRule>> allowRules, Func<IReadOnlyList<PathRule>> denyRules)
        {
            _allowRules = allowRules;
            _denyRules = denyRules;
        }

        public AccessDecision Evaluate(string canonicalPath, FilePermission requested)
        {
            if (requested == FilePermission.None)
            {
                return new AccessDecision { Allowed = false, Path = canonicalPath, Requested = requested, Reason = "No permission requested." };
            }

            var deny = _denyRules().FirstOrDefault(rule => !rule.IsExpired && Covers(rule, canonicalPath, forDeny: true));
            if (deny != null)
            {
                return new AccessDecision
                {
                    Allowed = false,
                    Path = canonicalPath,
                    Requested = requested,
                    DenyRule = deny,
                    Reason = $"Denied by {deny.Source} rule on '{deny.CanonicalPath}'.",
                };
            }

            var matched = _allowRules().Where(rule => !rule.IsExpired && Covers(rule, canonicalPath, forDeny: false)).ToList();
            var granted = matched.Aggregate(FilePermission.None, (acc, rule) => acc | rule.Permission);
            var allowed = (granted & requested) == requested;
            return new AccessDecision
            {
                Allowed = allowed,
                Path = canonicalPath,
                Requested = requested,
                Granted = granted,
                MatchedRules = matched,
                Reason = allowed
                    ? "Allowed by explicit rule."
                    : matched.Count == 0
                        ? "No rule authorizes this path (default deny)."
                        : $"Missing permission: {FilePermissionParser.Describe(requested & ~granted)}.",
            };
        }

        /// <summary>
        /// File rules match only the exact file. Directory rules match the directory itself and its direct
        /// children; descendants only when the rule is explicitly recursive. Deny rules are always recursive.
        /// </summary>
        internal static bool Covers(PathRule rule, string canonicalPath, bool forDeny)
        {
            if (rule.IsFile)
            {
                return string.Equals(PathValidator.TrimTrailingSeparator(rule.CanonicalPath), PathValidator.TrimTrailingSeparator(canonicalPath), StringComparison.OrdinalIgnoreCase);
            }

            if (forDeny || rule.Recursive)
            {
                return PathValidator.IsSameOrDescendant(canonicalPath, rule.CanonicalPath);
            }

            return string.Equals(PathValidator.TrimTrailingSeparator(rule.CanonicalPath), PathValidator.TrimTrailingSeparator(canonicalPath), StringComparison.OrdinalIgnoreCase)
                || PathValidator.IsDirectChild(canonicalPath, rule.CanonicalPath);
        }
    }
}
