// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace UrbiStat.uHost.Security
{
    public sealed class BackupEntry
    {
        public string Id { get; init; } = string.Empty;

        public string OriginalPath { get; init; } = string.Empty;

        public DateTimeOffset TimestampUtc { get; init; }

        public string User { get; init; } = string.Empty;

        public string? Project { get; init; }

        public string Operation { get; init; } = string.Empty;

        public string Sha256 { get; init; } = string.Empty;

        public long Size { get; init; }

        public bool Encrypted { get; init; }

        public bool Manual { get; init; }

        public string StoredFile { get; init; } = string.Empty;
    }

    public interface IBackupManager
    {
        BackupEntry? Backup(string originalPath, byte[] content, string operation, string? project, bool manual = false);

        IReadOnlyList<BackupEntry> List(string? originalPath = null);

        byte[] ReadContent(BackupEntry entry);
    }

    /// <summary>
    /// Versioned backups of configuration files in a private per-user folder. Content is protected with
    /// DPAPI (CurrentUser scope) by default because backups may contain connection strings and credentials.
    /// Backups are never written next to the original file and never include application sources.
    /// </summary>
    public sealed class BackupManager : IBackupManager
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("UrbiStat.uHost.Backup.v1");
        private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions { WriteIndented = true };
        private readonly string _root;
        private readonly Func<SecuritySettings> _settings;
        private readonly IAuditLogger _audit;
        private readonly object _lock = new object();

        /// <summary>Largest LCS table (cells) built by <see cref="Diff"/>: 4e6 ints, about 16 MB.</summary>
        public const long MaxDiffCells = 4_000_000;

        /// <summary>Single line returned by <see cref="Diff"/> when the changed part is too large to compare.</summary>
        public const string TooLargeToDiff = "! Files differ (too large to diff).";

        public BackupManager(string root, Func<SecuritySettings> settings, IAuditLogger audit)
        {
            _root = root;
            _settings = settings;
            _audit = audit;
        }

        public string Root => _root;

        public BackupEntry? Backup(string originalPath, byte[] content, string operation, string? project, bool manual = false)
        {
            var settings = _settings();
            if (!manual && !settings.EnableAutomaticBackup)
            {
                return null;
            }

            lock (_lock)
            {
                SecureDirectory.EnsurePrivate(_root);
                var folder = Path.Combine(_root, KeyFor(originalPath));
                SecureDirectory.EnsurePrivate(folder);
                var now = DateTimeOffset.UtcNow;
                var id = now.ToString("yyyyMMddTHHmmssfff", CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N").Substring(0, 8);
                var encrypt = settings.EncryptBackups;
                var payload = encrypt ? ProtectedData.Protect(content, Entropy, DataProtectionScope.CurrentUser) : content;
                var stored = Path.Combine(folder, id + (encrypt ? ".bak.dpapi" : ".bak"));
                AtomicFile.WriteAllBytes(stored, payload);
                var entry = new BackupEntry
                {
                    Id = id,
                    OriginalPath = originalPath,
                    TimestampUtc = now,
                    User = $"{Environment.UserDomainName}\\{Environment.UserName}",
                    Project = project,
                    Operation = SecretMasker.Redact(operation),
                    Sha256 = AtomicFile.Sha256Hex(content),
                    Size = content.LongLength,
                    Encrypted = encrypt,
                    Manual = manual,
                    StoredFile = Path.GetFileName(stored),
                };
                AtomicFile.WriteAllText(Path.Combine(folder, id + ".json"), JsonSerializer.Serialize(entry, JsonOptions));
                _audit.Write("Backup.Created", AuditSeverity.Information, operation, AuditOutcome.Success, originalPath, $"sha256={entry.Sha256}", project);
                ApplyRetention(folder);
                return entry;
            }
        }

        public IReadOnlyList<BackupEntry> List(string? originalPath = null)
        {
            if (!Directory.Exists(_root))
            {
                return Array.Empty<BackupEntry>();
            }

            var folders = originalPath == null
                ? Directory.GetDirectories(_root)
                : new[] { Path.Combine(_root, KeyFor(originalPath)) }.Where(Directory.Exists).ToArray();
            var result = new List<BackupEntry>();
            foreach (var folder in folders)
            {
                foreach (var meta in Directory.GetFiles(folder, "*.json"))
                {
                    try
                    {
                        var entry = JsonSerializer.Deserialize<BackupEntry>(File.ReadAllText(meta));
                        // Integrity: an entry is listed only if it lives in the folder derived from its own original
                        // path (ReadContent/Delete resolve it there) and its stored file is a plain name in that folder.
                        if (entry != null
                            && !string.IsNullOrEmpty(entry.OriginalPath)
                            && !string.IsNullOrEmpty(entry.StoredFile)
                            && string.Equals(entry.StoredFile, Path.GetFileName(entry.StoredFile), StringComparison.Ordinal)
                            && string.Equals(Path.GetFileName(folder), KeyFor(entry.OriginalPath), StringComparison.OrdinalIgnoreCase)
                            && File.Exists(Path.Combine(folder, entry.StoredFile)))
                        {
                            result.Add(entry);
                        }
                    }
                    catch (JsonException)
                    {
                    }
                }
            }

            return result.OrderByDescending(e => e.TimestampUtc).ToList();
        }

        public byte[] ReadContent(BackupEntry entry)
        {
            var folder = Path.Combine(_root, KeyFor(entry.OriginalPath));
            var stored = Path.Combine(folder, Path.GetFileName(entry.StoredFile));
            var raw = File.ReadAllBytes(stored);
            var content = entry.Encrypted ? ProtectedData.Unprotect(raw, Entropy, DataProtectionScope.CurrentUser) : raw;
            if (!string.Equals(AtomicFile.Sha256Hex(content), entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The backup is corrupted (hash mismatch) and cannot be used.");
            }

            return content;
        }

        /// <summary>Deletes one backup after explicit user confirmation (caller is responsible for asking).</summary>
        public void Delete(BackupEntry entry)
        {
            lock (_lock)
            {
                var folder = Path.Combine(_root, KeyFor(entry.OriginalPath));
                foreach (var file in new[] { Path.GetFileName(entry.StoredFile), entry.Id + ".json" })
                {
                    var path = Path.Combine(folder, file);
                    if (File.Exists(path))
                    {
                        File.Delete(path);
                    }
                }

                _audit.Write("Backup.Deleted", AuditSeverity.Warning, "Delete backup", AuditOutcome.Success, entry.OriginalPath, entry.Id, entry.Project);
            }
        }

        /// <summary>
        /// Line based comparison (LCS) between two texts, returned in a unified-like format.
        /// Intended for interactive display only; never written to logs.
        /// </summary>
        public static IReadOnlyList<string> Diff(string before, string after, int maxLines = 20000)
        {
            var a = before.Replace("\r\n", "\n").Split('\n');
            var b = after.Replace("\r\n", "\n").Split('\n');

            // Common leading and trailing lines need no LCS table: only the changed middle part is compared.
            var prefix = 0;
            while (prefix < a.Length && prefix < b.Length && a[prefix] == b[prefix])
            {
                prefix++;
            }

            var suffix = 0;
            while (suffix < a.Length - prefix && suffix < b.Length - prefix && a[a.Length - 1 - suffix] == b[b.Length - 1 - suffix])
            {
                suffix++;
            }

            var m = a.Length - prefix - suffix;
            var n = b.Length - prefix - suffix;

            // uHost: the LCS table is an int[m + 1, n + 1]; cap it (MaxDiffCells, about 16 MB) so that a large or
            // hostile file cannot make the UI allocate hundreds of megabytes.
            var cells = (long)(m + 1) * (n + 1);
            if (a.Length > maxLines || b.Length > maxLines || cells > MaxDiffCells)
            {
                return new[] { TooLargeToDiff };
            }

            var lcs = new int[m + 1, n + 1];
            for (var i = m - 1; i >= 0; i--)
            {
                for (var j = n - 1; j >= 0; j--)
                {
                    lcs[i, j] = a[prefix + i] == b[prefix + j] ? lcs[i + 1, j + 1] + 1 : Math.Max(lcs[i + 1, j], lcs[i, j + 1]);
                }
            }

            var result = new List<string>(prefix + suffix + m + n);
            for (var k = 0; k < prefix; k++)
            {
                result.Add("  " + a[k]);
            }

            int x = 0, y = 0;
            while (x < m && y < n)
            {
                if (a[prefix + x] == b[prefix + y])
                {
                    result.Add("  " + a[prefix + x]);
                    x++;
                    y++;
                }
                else if (lcs[x + 1, y] >= lcs[x, y + 1])
                {
                    result.Add("- " + a[prefix + x++]);
                }
                else
                {
                    result.Add("+ " + b[prefix + y++]);
                }
            }

            while (x < m)
            {
                result.Add("- " + a[prefix + x++]);
            }

            while (y < n)
            {
                result.Add("+ " + b[prefix + y++]);
            }

            for (var k = a.Length - suffix; k < a.Length; k++)
            {
                result.Add("  " + a[k]);
            }

            return result;
        }

        internal static string KeyFor(string originalPath)
        {
            var normalized = PathValidator.TrimTrailingSeparator(originalPath).ToUpperInvariant();
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized))).Substring(0, 16);
            var name = new string(Path.GetFileName(normalized).Where(c => char.IsLetterOrDigit(c) || c == '.' || c == '-' || c == '_').Take(40).ToArray());
            return $"{name}-{hash}";
        }

        private void ApplyRetention(string folder)
        {
            var settings = _settings();
            var entries = new List<(BackupEntry Entry, string Meta)>();
            foreach (var meta in Directory.GetFiles(folder, "*.json"))
            {
                try
                {
                    var entry = JsonSerializer.Deserialize<BackupEntry>(File.ReadAllText(meta));
                    if (entry != null)
                    {
                        entries.Add((entry, meta));
                    }
                }
                catch (JsonException)
                {
                }
            }

            var ordered = entries.OrderByDescending(e => e.Entry.TimestampUtc).ToList();
            var limit = DateTimeOffset.UtcNow.AddDays(-settings.BackupRetentionDays);

            // Manual snapshots are never removed automatically; the newest automatic backup is always kept.
            var automatic = ordered.Where(e => !e.Entry.Manual).ToList();
            for (var index = 1; index < automatic.Count; index++)
            {
                var (entry, meta) = automatic[index];
                if (index >= settings.BackupRetentionCount || entry.TimestampUtc < limit)
                {
                    var stored = Path.Combine(folder, Path.GetFileName(entry.StoredFile));
                    if (File.Exists(stored))
                    {
                        File.Delete(stored);
                    }

                    File.Delete(meta);
                    _audit.Write("Backup.Retention", AuditSeverity.Information, "Remove expired backup", AuditOutcome.Success, entry.OriginalPath, entry.Id, entry.Project);
                }
            }
        }
    }
}
