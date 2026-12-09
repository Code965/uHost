// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Local development host names (for example "ugeo") defined in the Windows hosts file. A name counts as loopback
    /// only when EVERY entry for it maps to 127.0.0.0/8 or ::1: the Windows resolver answers hosts-file names before
    /// DNS, so such a name never leaves the machine. The file is read directly (no DNS query), it is only writable by
    /// administrators, and it is re-read when it changes.
    /// </summary>
    public static class HostsFile
    {
        private static readonly object Sync = new object();
        private static string _cachedPath = string.Empty;
        private static DateTime _cachedWrite;
        private static HashSet<string> _loopbackOnly = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public static string DefaultPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

        /// <summary>Overridable for tests.</summary>
        public static string FilePath { get; set; } = DefaultPath;

        public static bool IsLoopbackOnly(string host)
        {
            if (string.IsNullOrWhiteSpace(host) || host.Contains('*', StringComparison.Ordinal))
            {
                return false;
            }

            lock (Sync)
            {
                try
                {
                    var path = FilePath;
                    var write = File.Exists(path) ? File.GetLastWriteTimeUtc(path) : DateTime.MinValue;
                    if (!string.Equals(path, _cachedPath, StringComparison.OrdinalIgnoreCase) || write != _cachedWrite)
                    {
                        _loopbackOnly = write == DateTime.MinValue ? new HashSet<string>(StringComparer.OrdinalIgnoreCase) : Parse(File.ReadAllLines(path));
                        _cachedPath = path;
                        _cachedWrite = write;
                    }
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    return false;
                }

                return _loopbackOnly.Contains(host.Trim().TrimEnd('.'));
            }
        }

        internal static HashSet<string> Parse(IEnumerable<string> lines)
        {
            var loopback = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var other = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var raw in lines)
            {
                var hash = raw.IndexOf('#', StringComparison.Ordinal);
                var line = (hash >= 0 ? raw.Substring(0, hash) : raw).Trim();
                var fields = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length < 2 || !IPAddress.TryParse(fields[0], out var address))
                {
                    continue;
                }

                var target = IPAddress.IsLoopback(address) ? loopback : other;
                for (var i = 1; i < fields.Length; i++)
                {
                    target.Add(fields[i].TrimEnd('.'));
                }
            }

            loopback.ExceptWith(other);
            return loopback;
        }
    }
}
