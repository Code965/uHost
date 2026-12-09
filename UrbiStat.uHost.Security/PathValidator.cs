// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace UrbiStat.uHost.Security
{
    public enum PathRejectionReason
    {
        None,
        Empty,
        InvalidCharacters,
        NotFullyQualified,
        DevicePath,
        NetworkPath,
        AlternateDataStream,
        ReservedName,
        TrailingDotOrSpace,
        TooLong,
        ReparsePoint,
        HardLink,
        OutsideBase,
        ResolutionFailed,
    }

    /// <summary>
    /// Result of a path validation. <see cref="ApparentPath"/> is the normalized path as written;
    /// <see cref="RealPath"/> is where it really lands after resolving links (they differ when a
    /// symbolic link, junction, mount point or SUBST drive is traversed).
    /// </summary>
    public sealed class PathValidationResult
    {
        private PathValidationResult()
        {
        }

        public bool IsValid => Reason == PathRejectionReason.None;

        public PathRejectionReason Reason { get; private init; }

        public string Message { get; private init; } = string.Empty;

        public string ApparentPath { get; private init; } = string.Empty;

        public string RealPath { get; private init; } = string.Empty;

        public bool TraversesLink { get; private init; }

        public bool IsNetwork { get; private init; }

        public static PathValidationResult Ok(string apparent, string real, bool traversesLink) =>
            new PathValidationResult { ApparentPath = apparent, RealPath = real, TraversesLink = traversesLink };

        public static PathValidationResult Fail(PathRejectionReason reason, string message, string? apparent = null, bool isNetwork = false) =>
            new PathValidationResult { Reason = reason, Message = message, ApparentPath = apparent ?? string.Empty, IsNetwork = isNetwork };
    }

    /// <summary>
    /// Canonicalizes and validates Windows paths. A plain string comparison or StartsWith is never used
    /// to make security decisions: paths are normalized, special Win32 forms are rejected, and the real
    /// destination of existing components is resolved through an opened handle.
    /// </summary>
    public sealed class PathValidator
    {
        // Maximum path accepted. Win32 supports ~32767 UTF-16 units with the \\?\ prefix.
        public const int MaxPathLength = 32000;

        private static readonly HashSet<string> ReservedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$",
            "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "COM\u00B9", "COM\u00B2", "COM\u00B3",
            "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "LPT\u00B9", "LPT\u00B2", "LPT\u00B3",
        };

        private static readonly char[] ForbiddenCharacters = { '"', '<', '>', '|', '?', '*', '\0' };

        private readonly Func<bool> _allowNetworkPaths;
        private readonly Func<bool> _allowReparsePoints;

        public PathValidator(Func<bool>? allowNetworkPaths = null, Func<bool>? allowReparsePoints = null)
        {
            _allowNetworkPaths = allowNetworkPaths ?? (() => false);
            _allowReparsePoints = allowReparsePoints ?? (() => false);
        }

        /// <summary>
        /// Lexical checks only (no file system access). Returns the normalized path.
        /// </summary>
        public PathValidationResult ValidateSyntax(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return PathValidationResult.Fail(PathRejectionReason.Empty, "The path is empty.");
            }

            if (path.Length > MaxPathLength)
            {
                return PathValidationResult.Fail(PathRejectionReason.TooLong, "The path is too long.");
            }

            var unified = path.Replace('/', '\\');

            // Win32 namespace and device forms: \\?\, \\.\, \??\ (and their GLOBALROOT variants).
            if (unified.StartsWith(@"\\?\", StringComparison.Ordinal) ||
                unified.StartsWith(@"\\.\", StringComparison.Ordinal) ||
                unified.StartsWith(@"\??\", StringComparison.Ordinal))
            {
                return PathValidationResult.Fail(PathRejectionReason.DevicePath, "Device and namespace paths (\\\\?\\, \\\\.\\) are not allowed.");
            }

            if (path.Any(char.IsControl) || path.IndexOfAny(ForbiddenCharacters) >= 0)
            {
                return PathValidationResult.Fail(PathRejectionReason.InvalidCharacters, "The path contains invalid characters.");
            }

            // Invisible formatting characters (bidirectional overrides/isolates U+202A-202E, U+2066-2069, marks U+200E/F,
            // zero-width characters, BOM) could make the path shown in the access-request dialog differ from the real one.
            if (ContainsFormatCharacters(path))
            {
                return PathValidationResult.Fail(PathRejectionReason.InvalidCharacters, "The path contains invisible formatting characters (for example bidirectional overrides).");
            }

            if (unified.StartsWith(@"\\", StringComparison.Ordinal))
            {
                if (!_allowNetworkPaths())
                {
                    return PathValidationResult.Fail(PathRejectionReason.NetworkPath, "Network (UNC) paths are disabled by policy.", unified, isNetwork: true);
                }
            }
            else if (!Path.IsPathFullyQualified(unified))
            {
                // Relative paths, rooted paths without a drive ("\foo") and drive-relative paths ("C:foo").
                return PathValidationResult.Fail(PathRejectionReason.NotFullyQualified, "Only fully qualified paths are accepted.");
            }

            string full;
            try
            {
                full = Path.GetFullPath(unified);
            }
            catch (Exception ex) when (ex is ArgumentException || ex is NotSupportedException || ex is PathTooLongException)
            {
                return PathValidationResult.Fail(PathRejectionReason.InvalidCharacters, "The path cannot be normalized.");
            }

            var root = Path.GetPathRoot(full) ?? string.Empty;
            var relative = full.Substring(root.Length);
            var components = relative.Split('\\', StringSplitOptions.RemoveEmptyEntries);

            // GetFullPath already removed trailing dots/spaces of the last component; inspect the original
            // input too, because Win32 silently strips them and "web.config." aliases "web.config".
            foreach (var component in unified.Split('\\', StringSplitOptions.RemoveEmptyEntries).Skip(1))
            {
                if (component == "." || component == "..")
                {
                    continue;
                }

                if (component.EndsWith('.') || component.EndsWith(' '))
                {
                    return PathValidationResult.Fail(PathRejectionReason.TrailingDotOrSpace, "Path components cannot end with a dot or a space.");
                }
            }

            foreach (var component in components)
            {
                if (component.Contains(':', StringComparison.Ordinal))
                {
                    return PathValidationResult.Fail(PathRejectionReason.AlternateDataStream, "NTFS alternate data streams are not allowed.");
                }

                var baseName = component.Split('.')[0].TrimEnd(' ');
                if (ReservedNames.Contains(baseName))
                {
                    return PathValidationResult.Fail(PathRejectionReason.ReservedName, $"'{component}' is a reserved Windows device name.");
                }
            }

            if (!root.StartsWith(@"\\", StringComparison.Ordinal) && IsNetworkDrive(root) && !_allowNetworkPaths())
            {
                return PathValidationResult.Fail(PathRejectionReason.NetworkPath, "Mapped network drives are disabled by policy.", full, isNetwork: true);
            }

            var normalized = TrimTrailingSeparator(full);
            return PathValidationResult.Ok(normalized, normalized, traversesLink: false);
        }

        /// <summary>
        /// Full validation: lexical checks plus resolution of the real destination of the longest existing prefix.
        /// </summary>
        public PathValidationResult Validate(string? path)
        {
            var syntax = ValidateSyntax(path);
            if (!syntax.IsValid)
            {
                return syntax;
            }

            var apparent = syntax.ApparentPath;
            string real;
            bool traversesLink;
            try
            {
                (real, traversesLink) = ResolveRealPath(apparent);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.ComponentModel.Win32Exception)
            {
                return PathValidationResult.Fail(PathRejectionReason.ResolutionFailed, "The real destination of the path cannot be verified.", apparent);
            }

            if (real.StartsWith(@"\\", StringComparison.Ordinal) && !_allowNetworkPaths())
            {
                return PathValidationResult.Fail(PathRejectionReason.NetworkPath, "The path resolves to a network location, which is disabled by policy.", apparent, isNetwork: true);
            }

            if (traversesLink && !_allowReparsePoints())
            {
                return PathValidationResult.Fail(PathRejectionReason.ReparsePoint, "The path traverses a symbolic link, junction or mount point, which is disabled by policy.", apparent);
            }

            return PathValidationResult.Ok(apparent, real, traversesLink);
        }

        /// <summary>
        /// Resolves <paramref name="relative"/> against <paramref name="baseDirectory"/> and guarantees the
        /// result stays inside the base directory (component-wise containment, not a string prefix).
        /// </summary>
        public PathValidationResult ResolveWithin(string baseDirectory, string relative)
        {
            var baseResult = ValidateSyntax(baseDirectory);
            if (!baseResult.IsValid)
            {
                return baseResult;
            }

            if (string.IsNullOrWhiteSpace(relative) || Path.IsPathRooted(relative.Replace('/', '\\')))
            {
                return PathValidationResult.Fail(PathRejectionReason.OutsideBase, "Only paths relative to the base directory are accepted.");
            }

            var combined = ValidateSyntax(Path.Combine(baseResult.ApparentPath, relative));
            if (!combined.IsValid)
            {
                return combined;
            }

            if (!IsSameOrDescendant(combined.ApparentPath, baseResult.ApparentPath))
            {
                return PathValidationResult.Fail(PathRejectionReason.OutsideBase, "The path escapes the base directory.");
            }

            return Validate(combined.ApparentPath);
        }

        /// <summary>Component-wise, case-insensitive containment test on canonical paths.</summary>
        public static bool IsSameOrDescendant(string candidate, string directory)
        {
            var c = TrimTrailingSeparator(candidate);
            var d = TrimTrailingSeparator(directory);
            if (string.Equals(c, d, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            return c.Length > d.Length
                && c.StartsWith(d, StringComparison.OrdinalIgnoreCase)
                && (c[d.Length] == '\\' || d.EndsWith('\\'));
        }

        public static bool IsDirectChild(string candidate, string directory)
        {
            var parent = Path.GetDirectoryName(TrimTrailingSeparator(candidate));
            return parent != null && string.Equals(TrimTrailingSeparator(parent), TrimTrailingSeparator(directory), StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>
        /// True when <paramref name="text"/> contains a Unicode format character (category Cf), including supplementary
        /// plane ones (surrogate pairs are evaluated as a whole).
        /// </summary>
        public static bool ContainsFormatCharacters(string text)
        {
            for (var i = 0; i < text.Length; i++)
            {
                if (CharUnicodeInfo.GetUnicodeCategory(text, i) == UnicodeCategory.Format)
                {
                    return true;
                }

                if (char.IsHighSurrogate(text[i]) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
                {
                    i++;
                }
            }

            return false;
        }

        public static string TrimTrailingSeparator(string path)
        {
            var root = Path.GetPathRoot(path);
            if (root != null && path.Length <= root.Length)
            {
                return path;
            }

            return path.TrimEnd('\\');
        }

        private static bool IsNetworkDrive(string root)
        {
            try
            {
                return root.Length >= 2 && root[1] == ':' && new DriveInfo(root.Substring(0, 1)).DriveType == DriveType.Network;
            }
            catch (Exception ex) when (ex is ArgumentException || ex is IOException)
            {
                return false;
            }
        }

        /// <summary>
        /// Walks up to the longest existing prefix, resolves it through a handle and re-appends the
        /// not-yet-existing tail. Reports whether any existing component is a link (symlink/junction).
        /// </summary>
        private static (string Real, bool TraversesLink) ResolveRealPath(string apparent)
        {
            var tail = new Stack<string>();
            var current = apparent;
            while (!File.Exists(current) && !Directory.Exists(current))
            {
                var parent = Path.GetDirectoryName(current);
                if (parent == null)
                {
                    return (apparent, false);
                }

                tail.Push(Path.GetFileName(current));
                current = parent;
            }

            var traversesLink = false;
            var probe = current;
            while (probe != null)
            {
                FileSystemInfo info = Directory.Exists(probe) ? new DirectoryInfo(probe) : new FileInfo(probe);
                if (info.LinkTarget != null)
                {
                    traversesLink = true;
                    break;
                }

                probe = Path.GetDirectoryName(probe);
            }

            string resolved;
            using (var handle = NativeMethods.OpenForQuery(current))
            {
                resolved = NativeMethods.GetFinalPath(handle);
            }

            if (!string.Equals(TrimTrailingSeparator(resolved), TrimTrailingSeparator(current), StringComparison.OrdinalIgnoreCase))
            {
                // Different case is normalized above; any other difference means an indirection
                // (link, junction, SUBST drive, short 8.3 name) was involved.
                traversesLink |= !IsShortNameAlias(current, resolved);
            }

            while (tail.Count > 0)
            {
                resolved = Path.Combine(resolved, tail.Pop());
            }

            return (TrimTrailingSeparator(resolved), traversesLink);
        }

        private static bool IsShortNameAlias(string apparent, string resolved)
        {
            // An 8.3 short name ("PROGRA~1") resolves to the long name on the same volume without a link.
            // Treat it as an alias only when the apparent path contains a '~' component and roots match.
            return apparent.Contains('~', StringComparison.Ordinal)
                && string.Equals(Path.GetPathRoot(apparent), Path.GetPathRoot(resolved), StringComparison.OrdinalIgnoreCase);
        }
    }
}
