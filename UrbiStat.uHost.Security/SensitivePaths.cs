// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Locations that uHost never needs and that typically contain personal data or credentials.
    /// They become built-in deny rules (deny wins over any allow, including enterprise rules),
    /// and they cannot be granted as broad user rules.
    /// </summary>
    public static class SensitivePaths
    {
        public static IReadOnlyList<string> GetDeniedLocations()
        {
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var roaming = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var candidates = new List<string?>
            {
                Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                GetDownloads(profile),
                Combine(profile, ".ssh"),
                Combine(profile, ".aws"),
                Combine(profile, ".azure"),
                Combine(profile, ".kube"),
                Combine(profile, ".docker"),
                Combine(profile, ".gnupg"),
                Combine(profile, ".config"),
                Combine(profile, ".git-credentials"),
                Combine(profile, ".gitconfig"),
                Combine(profile, ".npmrc"),
                Combine(profile, ".nuget"),
                Combine(roaming, "Microsoft", "Credentials"),
                Combine(roaming, "Microsoft", "Protect"),
                Combine(roaming, "Microsoft", "SystemCertificates"),
                Combine(roaming, "Microsoft", "Crypto"),
                Combine(roaming, "Mozilla"),
                Combine(roaming, "GitHub CLI"),
                Combine(roaming, "NuGet"),
                Combine(roaming, "Microsoft", "UserSecrets"),
                Combine(roaming, "Microsoft", "Vault"),
                Combine(local, "Microsoft", "Vault"),
                Combine(local, "Microsoft", "Credentials"),
                Combine(local, "Microsoft", "Edge", "User Data"),
                Combine(local, "Google", "Chrome", "User Data"),
                Combine(local, "BraveSoftware"),
                Combine(local, "Microsoft", "IdentityCache"),
                Combine(local, "Microsoft", "TokenBroker"),
                Combine(local, "Packages"),
                Combine(windows, "System32", "config"),
                Combine(windows, "System32", "Microsoft", "Protect"),
                Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Microsoft", "Crypto"),
            };

            return candidates
                .Where(p => !string.IsNullOrWhiteSpace(p) && Path.IsPathFullyQualified(p!))
                .Select(p => PathValidator.TrimTrailingSeparator(Path.GetFullPath(p!)))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        /// <summary>
        /// Folders too broad to be granted as a whole by a user (drive roots, the profile, Documents, AppData,
        /// Windows, Program Files, Users). Granular rules below them remain possible.
        /// </summary>
        public static bool IsTooBroad(string canonicalPath)
        {
            var path = PathValidator.TrimTrailingSeparator(canonicalPath);
            var root = Path.GetPathRoot(path);
            if (root != null && string.Equals(PathValidator.TrimTrailingSeparator(root), path, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            var broad = new[]
            {
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "AppData"),
                Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                Environment.GetFolderPath(Environment.SpecialFolder.System),
                Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)),
                Path.GetTempPath(),
            };

            return broad.Any(b => !string.IsNullOrEmpty(b) && string.Equals(PathValidator.TrimTrailingSeparator(Path.GetFullPath(b)), path, StringComparison.OrdinalIgnoreCase));
        }

        public static bool IsSensitive(string canonicalPath) =>
            GetDeniedLocations().Any(location => PathValidator.IsSameOrDescendant(canonicalPath, location));

        private static string? GetDownloads(string profile) => string.IsNullOrEmpty(profile) ? null : Path.Combine(profile, "Downloads");

        private static string? Combine(string root, params string[] parts) =>
            string.IsNullOrEmpty(root) ? null : Path.Combine(new[] { root }.Concat(parts).ToArray());
    }
}
