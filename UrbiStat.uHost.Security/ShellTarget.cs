// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Validates paths taken from configuration files before they are handed to the Windows shell (Explorer, file
    /// properties). Explorer opens a FILE with its default handler, follows URLs and connects to \\server\share: a
    /// crafted physicalPath in an applicationhost.config could otherwise run a program, leak NTLM credentials over SMB
    /// or open an external site when the user clicks "Explore". Only an existing local directory (or, for
    /// <see cref="RequireLocalFile"/>, file) is accepted.
    /// </summary>
    public static class ShellTarget
    {
        public static string RequireLocalDirectory(PathValidator validator, string path)
        {
            var apparent = RequireLocal(validator, path, out var real);
            if (!Directory.Exists(real))
            {
                throw new ArgumentException($"'{apparent}' is not an existing local folder.", nameof(path));
            }

            return apparent;
        }

        public static string RequireLocalFile(PathValidator validator, string path)
        {
            var apparent = RequireLocal(validator, path, out var real);
            if (!File.Exists(real))
            {
                throw new ArgumentException($"'{apparent}' is not an existing local file.", nameof(path));
            }

            return apparent;
        }

        private static string RequireLocal(PathValidator validator, string path, out string real)
        {
            if (string.IsNullOrWhiteSpace(path) || path.Contains('"', StringComparison.Ordinal) || path.Contains("://", StringComparison.Ordinal))
            {
                throw new ArgumentException("The path is not a local file system path.", nameof(path));
            }

            var validation = validator.Validate(path);
            if (!validation.IsValid || validation.IsNetwork || validation.RealPath.StartsWith(@"\\", StringComparison.Ordinal))
            {
                throw new ArgumentException($"The path cannot be opened in Explorer: {(validation.IsValid ? "network location" : validation.Message)}", nameof(path));
            }

            real = validation.RealPath;
            return validation.ApparentPath;
        }
    }
}
