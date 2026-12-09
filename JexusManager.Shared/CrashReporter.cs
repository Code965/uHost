// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System;
    using System.Globalization;
    using System.IO;
    using System.Text;
    using UrbiStat.uHost.Security;

    /// <summary>
    /// Local-only error reports. Nothing is ever sent over the network (no Rollbar, no telemetry).
    /// Reports are masked and stored in %LOCALAPPDATA%\UrbiStat\uHost\crash with an owner-only ACL.
    /// </summary>
    public static class CrashReporter
    {
        /// <summary>Most recent reports kept (older ones are deleted after each new report).</summary>
        public const int MaxReports = 20;

        /// <summary>Reports older than this are deleted.</summary>
        public static readonly TimeSpan MaxAge = TimeSpan.FromDays(30);

        /// <summary>Maximum size of one report in bytes (UTF-8); longer reports are truncated.</summary>
        public const int MaxReportBytes = 256 * 1024;

        private const string ReportPattern = "crash-*.txt";
        private const string TruncatedMarker = "\r\n[... report truncated ...]\r\n";

        public static string Write(Exception exception, string operation)
        {
            var security = SecurityContext.Current;
            try
            {
                SecureDirectory.EnsurePrivate(security.Paths.DataDirectory);
                SecureDirectory.EnsurePrivate(security.Paths.CrashDirectory);
                var file = Path.Combine(
                    security.Paths.CrashDirectory,
                    $"crash-{DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture)}.txt");
                var builder = new StringBuilder()
                    .AppendLine($"{UHostBrand.ProductName} {UHostBrand.Version}")
                    .AppendLine($"Time (UTC): {DateTime.UtcNow:O}")
                    .AppendLine($"Operation: {SecretMasker.Redact(operation)}")
                    .AppendLine($"OS: {Environment.OSVersion}; 64-bit process: {Environment.Is64BitProcess}")
                    .AppendLine()
                    .AppendLine(SecretMasker.Redact(exception.ToString()));
                // Masking happens before truncation, so a secret can never be split by the cut and escape the mask.
                File.WriteAllText(file, Truncate(builder.ToString(), MaxReportBytes), Encoding.UTF8);
                security.Audit.Write("App.Error", AuditSeverity.Error, operation, AuditOutcome.Failure, Path.GetFileName(file), SecretMasker.Redact(exception));
                ApplyRetention(security.Paths.CrashDirectory, file);
                return file;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                return string.Empty;
            }
        }

        /// <summary>Truncates <paramref name="text"/> so that its UTF-8 encoding fits in <paramref name="maxBytes"/>.</summary>
        internal static string Truncate(string text, int maxBytes)
        {
            if (Encoding.UTF8.GetByteCount(text) <= maxBytes)
            {
                return text;
            }

            var budget = Math.Max(0, maxBytes - Encoding.UTF8.GetByteCount(TruncatedMarker));
            var length = Math.Min(text.Length, budget);
            while (length > 0 && Encoding.UTF8.GetByteCount(text.AsSpan(0, length)) > budget)
            {
                length -= Math.Max(1, length / 16);
            }

            // Do not cut a surrogate pair in half.
            if (length > 0 && char.IsHighSurrogate(text[length - 1]))
            {
                length--;
            }

            return text.Substring(0, Math.Max(0, length)) + TruncatedMarker;
        }

        /// <summary>Keeps at most <see cref="MaxReports"/> reports, none older than <see cref="MaxAge"/>.</summary>
        internal static void ApplyRetention(string directory, string keep)
        {
            FileInfo[] reports;
            try
            {
                reports = new DirectoryInfo(directory).GetFiles(ReportPattern, SearchOption.TopDirectoryOnly);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                return;
            }

            Array.Sort(reports, (x, y) => y.LastWriteTimeUtc.CompareTo(x.LastWriteTimeUtc));
            var cutoff = DateTime.UtcNow - MaxAge;
            for (var i = 0; i < reports.Length; i++)
            {
                var report = reports[i];
                if (string.Equals(report.FullName, Path.GetFullPath(keep), StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (i >= MaxReports || report.LastWriteTimeUtc < cutoff)
                {
                    try
                    {
                        report.Delete();
                    }
                    catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                    {
                        // Retention is housekeeping: a report that cannot be removed now is retried at the next one.
                    }
                }
            }
        }
    }
}
