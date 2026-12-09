// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace UrbiStat.uHost.Security
{
    public enum AuditSeverity
    {
        Information,
        Warning,
        Error,
        Critical,
    }

    public enum AuditOutcome
    {
        Success,
        Failure,
        Denied,
        Cancelled,
    }

    public sealed class AuditEvent
    {
        public DateTimeOffset TimestampUtc { get; init; } = DateTimeOffset.UtcNow;

        public string EventType { get; init; } = string.Empty;

        [JsonConverter(typeof(JsonStringEnumConverter))]
        public AuditSeverity Severity { get; init; }

        public string Operation { get; init; } = string.Empty;

        public string? Resource { get; init; }

        public string? Project { get; init; }

        public string User { get; init; } = string.Empty;

        [JsonConverter(typeof(JsonStringEnumConverter))]
        public AuditOutcome Outcome { get; init; }

        public string? Reason { get; init; }

        public string Version { get; init; } = string.Empty;

        public int ProcessId { get; init; }

        public string SessionId { get; init; } = string.Empty;
    }

    public interface IAuditLogger
    {
        void Write(string eventType, AuditSeverity severity, string operation, AuditOutcome outcome, string? resource = null, string? reason = null, string? project = null);

        AuditEvent? LastDenied { get; }

        IReadOnlyList<AuditEvent> Query(Func<AuditEvent, bool>? filter = null, int max = 1000);
    }

    /// <summary>
    /// Structured JSON-lines audit log with secret masking, size based rotation and retention.
    /// These are application logs: they are protected by the user profile ACL but are NOT tamper proof.
    /// Use Windows event logging / centralized collection for evidence that must survive a compromised account.
    /// </summary>
    public sealed class AuditLogger : IAuditLogger
    {
        private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions { WriteIndented = false };

        private readonly object _lock = new object();
        private readonly string _directory;
        private readonly Func<SecuritySettings> _settings;
        private readonly string _version;
        private readonly string _sessionId = Guid.NewGuid().ToString("N").Substring(0, 12);
        private readonly string _user;
        private AuditEvent? _lastDenied;

        public AuditLogger(string directory, Func<SecuritySettings> settings, string version)
        {
            _directory = directory;
            _settings = settings;
            _version = version;
            _user = $"{Environment.UserDomainName}\\{Environment.UserName}";
            SecureDirectory.EnsurePrivate(_directory);
        }

        public string Directory => _directory;

        public AuditEvent? LastDenied
        {
            get
            {
                lock (_lock)
                {
                    return _lastDenied;
                }
            }
        }

        public void Write(string eventType, AuditSeverity severity, string operation, AuditOutcome outcome, string? resource = null, string? reason = null, string? project = null)
        {
            var entry = new AuditEvent
            {
                EventType = SecretMasker.Redact(eventType),
                Severity = severity,
                Operation = SecretMasker.Redact(operation),
                Outcome = outcome,
                Resource = resource == null ? null : SecretMasker.Redact(resource),
                Reason = reason == null ? null : SecretMasker.Redact(reason),
                Project = project == null ? null : SecretMasker.Redact(project),
                User = _user,
                Version = _version,
                ProcessId = Environment.ProcessId,
                SessionId = _sessionId,
            };

            lock (_lock)
            {
                if (outcome == AuditOutcome.Denied)
                {
                    _lastDenied = entry;
                }

                if (!_settings().EnableAuditLog)
                {
                    return;
                }

                try
                {
                    var file = GetCurrentFile();
                    using var stream = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.Read);
                    var line = JsonSerializer.Serialize(entry, JsonOptions) + Environment.NewLine;
                    var bytes = Encoding.UTF8.GetBytes(line);
                    stream.Write(bytes, 0, bytes.Length);
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
                {
                    // Logging must never crash the application; the in-memory LastDenied is still updated.
                    System.Diagnostics.Trace.TraceError("uHost audit log write failed: " + SecretMasker.Redact(ex));
                }
            }
        }

        public IReadOnlyList<AuditEvent> Query(Func<AuditEvent, bool>? filter = null, int max = 1000)
        {
            var result = new List<AuditEvent>();
            lock (_lock)
            {
                if (!System.IO.Directory.Exists(_directory))
                {
                    return result;
                }

                foreach (var file in System.IO.Directory.GetFiles(_directory, "audit-*.jsonl").OrderByDescending(f => f, StringComparer.Ordinal))
                {
                    string[] lines;
                    try
                    {
                        using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                        using var reader = new StreamReader(stream, Encoding.UTF8);
                        lines = reader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries);
                    }
                    catch (IOException)
                    {
                        continue;
                    }

                    foreach (var line in lines.Reverse())
                    {
                        AuditEvent? entry;
                        try
                        {
                            entry = JsonSerializer.Deserialize<AuditEvent>(line, JsonOptions);
                        }
                        catch (JsonException)
                        {
                            continue;
                        }

                        if (entry != null && (filter == null || filter(entry)))
                        {
                            result.Add(entry);
                            if (result.Count >= max)
                            {
                                return result;
                            }
                        }
                    }
                }
            }

            return result;
        }

        /// <summary>Exports (already masked) events as JSON lines to a destination chosen by the user.</summary>
        public int Export(string destination, Func<AuditEvent, bool>? filter = null)
        {
            var events = Query(filter, int.MaxValue);
            var builder = new StringBuilder();
            foreach (var entry in events.OrderBy(e => e.TimestampUtc))
            {
                builder.AppendLine(JsonSerializer.Serialize(entry, JsonOptions));
            }

            File.WriteAllText(destination, builder.ToString(), Encoding.UTF8);
            return events.Count;
        }

        /// <summary>Deletes log files older than the retention period.</summary>
        public int ApplyRetention()
        {
            var limit = DateTime.UtcNow.AddDays(-Math.Max(1, _settings().AuditRetentionDays));
            var removed = 0;
            lock (_lock)
            {
                if (!System.IO.Directory.Exists(_directory))
                {
                    return 0;
                }

                foreach (var file in System.IO.Directory.GetFiles(_directory, "audit-*.jsonl"))
                {
                    if (File.GetLastWriteTimeUtc(file) < limit)
                    {
                        try
                        {
                            File.Delete(file);
                            removed++;
                        }
                        catch (IOException)
                        {
                        }
                    }
                }
            }

            return removed;
        }

        private string GetCurrentFile()
        {
            var day = DateTime.UtcNow.ToString("yyyyMMdd", CultureInfo.InvariantCulture);
            var max = Math.Max(64 * 1024, _settings().AuditMaxFileSizeBytes);
            for (var index = 0; ; index++)
            {
                var name = index == 0 ? $"audit-{day}.jsonl" : $"audit-{day}-{index:D3}.jsonl";
                var path = Path.Combine(_directory, name);
                if (!File.Exists(path) || new FileInfo(path).Length < max)
                {
                    return path;
                }
            }
        }
    }

    /// <summary>A no-op logger for components used outside the application (tests, tooling).</summary>
    public sealed class NullAuditLogger : IAuditLogger
    {
        public static readonly NullAuditLogger Instance = new NullAuditLogger();

        public AuditEvent? LastDenied { get; private set; }

        public void Write(string eventType, AuditSeverity severity, string operation, AuditOutcome outcome, string? resource = null, string? reason = null, string? project = null)
        {
            if (outcome == AuditOutcome.Denied)
            {
                LastDenied = new AuditEvent { EventType = eventType, Operation = operation, Outcome = outcome, Resource = resource, Reason = reason, Severity = severity };
            }
        }

        public IReadOnlyList<AuditEvent> Query(Func<AuditEvent, bool>? filter = null, int max = 1000) => Array.Empty<AuditEvent>();
    }
}
