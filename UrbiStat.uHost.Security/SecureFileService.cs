// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;

namespace UrbiStat.uHost.Security
{
    /// <summary>Context of a file operation, used for authorization prompts and audit records.</summary>
    public sealed class FileOperationContext
    {
        public static readonly FileOperationContext Default = new FileOperationContext();

        public string Operation { get; init; } = "File access";

        public string? Project { get; init; }

        public string? Reason { get; init; }

        /// <summary>When true, a denied access may be turned into an access request shown to the user.</summary>
        public bool Interactive { get; init; } = true;
    }

    public sealed class SecureFileAccessDeniedException : UnauthorizedAccessException
    {
        public SecureFileAccessDeniedException(string path, FilePermission permission, string reason)
            : base($"uHost denied {FilePermissionParser.Describe(permission)} access to '{path}': {reason}")
        {
            Path = path;
            Permission = permission;
            Reason = reason;
        }

        public SecureFileAccessDeniedException()
        {
            Path = string.Empty;
            Reason = string.Empty;
        }

        public SecureFileAccessDeniedException(string message)
            : base(message)
        {
            Path = string.Empty;
            Reason = message;
        }

        public SecureFileAccessDeniedException(string message, Exception innerException)
            : base(message, innerException)
        {
            Path = string.Empty;
            Reason = message;
        }

        public string Path { get; }

        public FilePermission Permission { get; }

        public string Reason { get; }
    }

    public interface ISecureFileService
    {
        bool IsAllowed(string path, FilePermission permission);

        string Authorize(string path, FilePermission permission, FileOperationContext? context = null);

        string ReadAllText(string path, FileOperationContext? context = null);

        byte[] ReadAllBytes(string path, FileOperationContext? context = null);

        Stream OpenRead(string path, FileOperationContext? context = null);

        bool Exists(string path, FileOperationContext? context = null);

        IReadOnlyList<string> EnumerateFiles(string directory, string pattern, FileOperationContext? context = null);

        IReadOnlyList<string> EnumerateDirectories(string directory, FileOperationContext? context = null);

        void WriteAllText(string path, string content, FileOperationContext? context = null);

        void WriteAllBytes(string path, byte[] content, FileOperationContext? context = null);

        void Delete(string path, FileOperationContext? context = null);

        void Restore(BackupEntry entry, FileOperationContext? context = null);
    }

    /// <summary>
    /// Central gate for file system operations performed by uHost on configuration and project files.
    /// Default deny; every decision is audited. Both the apparent path and the real destination
    /// (after links) must be authorized, and the real destination is re-checked on the opened handle.
    /// </summary>
    public sealed class SecureFileService : ISecureFileService
    {
        private readonly PathValidator _validator;
        private readonly Func<AccessPolicy> _policy;
        private readonly Func<SecuritySettings> _settings;
        private readonly IAuditLogger _audit;
        private readonly IBackupManager? _backup;
        private readonly PermissionManager? _permissions;

        public SecureFileService(PathValidator validator, Func<AccessPolicy> policy, Func<SecuritySettings> settings, IAuditLogger audit, IBackupManager? backup, PermissionManager? permissions)
        {
            _validator = validator;
            _policy = policy;
            _settings = settings;
            _audit = audit;
            _backup = backup;
            _permissions = permissions;
        }

        /// <summary>
        /// UI hook for access requests. Null (the default, used by tests and the CLI) means "deny".
        /// It is only consulted when the enterprise policy allows user path rules.
        /// </summary>
        public Func<AccessRequest, AccessRequestAnswer>? AccessRequestHandler { get; set; }

        public bool IsAllowed(string path, FilePermission permission)
        {
            var validation = _validator.Validate(path);
            return validation.IsValid
                && _policy().Evaluate(validation.ApparentPath, permission).Allowed
                && _policy().Evaluate(validation.RealPath, permission).Allowed;
        }

        public string Authorize(string path, FilePermission permission, FileOperationContext? context = null)
        {
            context ??= FileOperationContext.Default;
            var validation = _validator.Validate(path);
            if (!validation.IsValid)
            {
                Deny(path, permission, context, validation.Message, validation.IsNetwork ? "Security.NetworkPathDenied" : "Security.PathRejected");
            }

            var apparent = _policy().Evaluate(validation.ApparentPath, permission);
            var real = string.Equals(validation.ApparentPath, validation.RealPath, StringComparison.OrdinalIgnoreCase)
                ? apparent
                : _policy().Evaluate(validation.RealPath, permission);
            if (apparent.Allowed && real.Allowed)
            {
                if (permission != FilePermission.Read && permission != FilePermission.Enumerate)
                {
                    _audit.Write("File.Authorized", AuditSeverity.Information, context.Operation, AuditOutcome.Success, validation.ApparentPath, FilePermissionParser.Describe(permission), context.Project);
                }

                return validation.ApparentPath;
            }

            var decision = !apparent.Allowed ? apparent : real;
            if (decision.DenyRule == null && TryAskUser(validation, permission, context))
            {
                return validation.ApparentPath;
            }

            Deny(validation.ApparentPath, permission, context, decision.Reason, "Security.AccessDenied");
            return string.Empty; // unreachable
        }

        public string ReadAllText(string path, FileOperationContext? context = null)
        {
            var bytes = ReadAllBytes(path, context);
            using var reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        }

        public byte[] ReadAllBytes(string path, FileOperationContext? context = null)
        {
            using var stream = OpenRead(path, context);
            using var memory = new MemoryStream();
            stream.CopyTo(memory);
            return memory.ToArray();
        }

        public Stream OpenRead(string path, FileOperationContext? context = null)
        {
            context ??= FileOperationContext.Default;
            var canonical = Authorize(path, FilePermission.Read, context);
            var stream = new FileStream(canonical, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            try
            {
                VerifyHandle(stream, canonical, FilePermission.Read, context);
                if (stream.Length > _settings().MaxConfigurationFileBytes)
                {
                    Deny(canonical, FilePermission.Read, context, "The file exceeds the maximum configuration size allowed by policy.", "Security.FileTooLarge");
                }

                return stream;
            }
            catch
            {
                stream.Dispose();
                throw;
            }
        }

        public bool Exists(string path, FileOperationContext? context = null)
        {
            var validation = _validator.Validate(path);
            if (!validation.IsValid)
            {
                return false;
            }

            // Apparent AND real path, so links cannot be used as an existence oracle for unauthorized locations.
            return IsAllowed(path, FilePermission.Read) && File.Exists(validation.ApparentPath);
        }

        public IReadOnlyList<string> EnumerateFiles(string directory, string pattern, FileOperationContext? context = null)
        {
            var canonical = Authorize(directory, FilePermission.Enumerate, context);
            if (!Directory.Exists(canonical))
            {
                return Array.Empty<string>();
            }

            return Directory.GetFiles(canonical, pattern, SearchOption.TopDirectoryOnly)
                .Where(file => (File.GetAttributes(file) & FileAttributes.ReparsePoint) == 0 || _settings().AllowReparsePoints)
                .ToList();
        }

        /// <summary>Lists the immediate subdirectories; reparse points (junctions, links) are skipped unless policy allows them.</summary>
        public IReadOnlyList<string> EnumerateDirectories(string directory, FileOperationContext? context = null)
        {
            var canonical = Authorize(directory, FilePermission.Enumerate, context);
            if (!Directory.Exists(canonical))
            {
                return Array.Empty<string>();
            }

            return Directory.GetDirectories(canonical, "*", SearchOption.TopDirectoryOnly)
                .Where(folder => (File.GetAttributes(folder) & FileAttributes.ReparsePoint) == 0 || _settings().AllowReparsePoints)
                .ToList();
        }

        public void WriteAllText(string path, string content, FileOperationContext? context = null) =>
            WriteAllBytes(path, new UTF8Encoding(false).GetBytes(content), context);

        public void WriteAllBytes(string path, byte[] content, FileOperationContext? context = null)
        {
            context ??= FileOperationContext.Default;
            var validation = _validator.Validate(path);
            var exists = validation.IsValid && File.Exists(validation.ApparentPath);
            var canonical = Authorize(path, exists ? FilePermission.Write : FilePermission.Create, context);
            if (exists)
            {
                EnsureSafeWriteTarget(canonical, context);
                BackupExisting(canonical, context);
            }

            try
            {
                AtomicFile.WriteAllBytes(canonical, content);
                _audit.Write("File.Write", AuditSeverity.Information, context.Operation, AuditOutcome.Success, canonical, $"bytes={content.Length}; sha256={AtomicFile.Sha256Hex(content)}", context.Project);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                _audit.Write("File.Write", AuditSeverity.Error, context.Operation, AuditOutcome.Failure, canonical, SecretMasker.Redact(ex), context.Project);
                throw;
            }
        }

        public void Delete(string path, FileOperationContext? context = null)
        {
            context ??= FileOperationContext.Default;
            var canonical = Authorize(path, FilePermission.Delete, context);
            if (!File.Exists(canonical))
            {
                return;
            }

            EnsureSafeWriteTarget(canonical, context);
            BackupExisting(canonical, context);
            File.Delete(canonical);
            _audit.Write("File.Delete", AuditSeverity.Warning, context.Operation, AuditOutcome.Success, canonical, null, context.Project);
        }

        public void Restore(BackupEntry entry, FileOperationContext? context = null)
        {
            if (_backup == null)
            {
                throw new InvalidOperationException("Backups are not available.");
            }

            context ??= new FileOperationContext { Operation = $"Restore backup {entry.Id}", Project = entry.Project };
            var content = _backup.ReadContent(entry);
            WriteAllBytes(entry.OriginalPath, content, context);
            _audit.Write("Backup.Restored", AuditSeverity.Warning, context.Operation, AuditOutcome.Success, entry.OriginalPath, $"from {entry.Id}; sha256={entry.Sha256}", entry.Project);
        }

        private void BackupExisting(string canonical, FileOperationContext context)
        {
            if (_backup == null)
            {
                return;
            }

            byte[] current;
            using (var stream = new FileStream(canonical, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var memory = new MemoryStream())
            {
                stream.CopyTo(memory);
                current = memory.ToArray();
            }

            // Fail secure: if the automatic backup cannot be written, the modification is not performed.
            _backup.Backup(canonical, current, context.Operation, context.Project);
        }

        private void EnsureSafeWriteTarget(string canonical, FileOperationContext context)
        {
            var info = new FileInfo(canonical);
            if (info.LinkTarget != null && !_settings().AllowReparsePoints)
            {
                Deny(canonical, FilePermission.Write, context, "The target is a symbolic link; uHost does not write through links.", "Security.ReparsePointDenied");
            }

            using var handle = NativeMethods.OpenForQuery(canonical);
            if (NativeMethods.GetLinkCount(handle) > 1)
            {
                Deny(canonical, FilePermission.Write, context, "The target has multiple hard links; writing would silently modify another file.", "Security.HardLinkDenied");
            }

            var real = NativeMethods.GetFinalPath(handle);
            if (!_policy().Evaluate(real, FilePermission.Write).Allowed)
            {
                Deny(canonical, FilePermission.Write, context, "The real destination of the file is not authorized.", "Security.RealPathDenied");
            }
        }

        private void VerifyHandle(FileStream stream, string canonical, FilePermission permission, FileOperationContext context)
        {
            // TOCTOU mitigation: the object we actually opened is re-validated through its handle.
            // A file with several hard links has several names: the final path only reports the one used to open it,
            // so a link placed in an authorized folder could expose a file whose other name is denied (or outside the
            // whitelist). Such files are refused for every operation, reads included.
            if (NativeMethods.GetLinkCount(stream.SafeFileHandle) > 1)
            {
                Deny(canonical, permission, context, "The file has multiple hard links; uHost does not access files reachable through other names.", "Security.HardLinkDenied");
            }

            var real = NativeMethods.GetFinalPath(stream.SafeFileHandle);
            if (real.StartsWith(@"\\", StringComparison.Ordinal) && !_settings().AllowNetworkPaths)
            {
                Deny(canonical, permission, context, "The opened file resides on a network location.", "Security.NetworkPathDenied");
            }

            if (!_policy().Evaluate(real, permission).Allowed)
            {
                Deny(canonical, permission, context, $"The opened file resolves to an unauthorized location.", "Security.RealPathDenied");
            }
        }

        private bool TryAskUser(PathValidationResult validation, FilePermission permission, FileOperationContext context)
        {
            var handler = AccessRequestHandler;
            if (!context.Interactive || handler == null || _permissions == null || !_settings().AllowUserPathRules)
            {
                return false;
            }

            if ((permission & ~_settings().MaxUserPermission) != 0)
            {
                return false;
            }

            var request = new AccessRequest
            {
                Path = validation.ApparentPath,
                RealPath = string.Equals(validation.ApparentPath, validation.RealPath, StringComparison.OrdinalIgnoreCase) ? null : validation.RealPath,
                Permission = permission,
                Operation = context.Operation,
                Reason = context.Reason ?? context.Operation,
                Project = context.Project,
                CanGrantDirectory = !SensitivePaths.IsTooBroad(Path.GetDirectoryName(validation.ApparentPath) ?? validation.ApparentPath),
            };

            var answer = handler(request);
            _audit.Write("Security.AccessRequest", AuditSeverity.Warning, context.Operation, answer == AccessRequestAnswer.Deny ? AuditOutcome.Denied : AuditOutcome.Success,
                validation.ApparentPath, $"{FilePermissionParser.Describe(permission)} -> {answer}", context.Project);
            string? refusal = answer switch
            {
                AccessRequestAnswer.AllowOnce => _permissions.Grant(validation.ApparentPath, permission, isFile: true, recursive: false, persistent: false, context.Project, request.Reason, TimeSpan.FromMinutes(10)),
                AccessRequestAnswer.AllowFile => _permissions.Grant(validation.ApparentPath, permission, isFile: true, recursive: false, persistent: true, context.Project, request.Reason),
                AccessRequestAnswer.AllowDirectory when request.CanGrantDirectory => _permissions.Grant(Path.GetDirectoryName(validation.ApparentPath)!, permission, isFile: false, recursive: false, persistent: true, context.Project, request.Reason),
                _ => "Denied by the user.",
            };

            return refusal == null
                && _policy().Evaluate(validation.ApparentPath, permission).Allowed
                && _policy().Evaluate(validation.RealPath, permission).Allowed;
        }

        private void Deny(string path, FilePermission permission, FileOperationContext context, string reason, string eventType)
        {
            _audit.Write(eventType, AuditSeverity.Warning, context.Operation, AuditOutcome.Denied, path, $"{FilePermissionParser.Describe(permission)}: {reason}", context.Project);
            throw new SecureFileAccessDeniedException(path, permission, reason);
        }
    }
}
