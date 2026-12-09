// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Composition root of the security services. The desktop application, the CLI and the tests create one
    /// instance; shared libraries reach it through <see cref="Current"/>, which defaults to a fully restrictive
    /// context (no rules, no prompts) so that code paths running outside uHost fail secure.
    /// </summary>
    public sealed class SecurityContext
    {
        private static SecurityContext? _current;
        private SecuritySettings _settings;
        private AccessPolicy _policy;

        private const string NotInitializedReason = "the uHost security context was used before initialization";

        /// <summary>True for the fallback context: no allow rules at all (not even built-in ones), lockdown settings.</summary>
        private readonly bool _locked;

        public SecurityContext(SecurityPaths paths, string? version = null)
            : this(paths, version, locked: false)
        {
        }

        private SecurityContext(SecurityPaths paths, string? version, bool locked)
        {
            _locked = locked;
            Paths = paths;
            Version = version ?? typeof(SecurityContext).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "1.0.0";
            _settings = locked ? SecurityPolicyLoader.CreateLockdownSettings(NotInitializedReason) : SecurityPolicyLoader.Load(paths);
            Validator = new PathValidator(() => _settings.AllowNetworkPaths, () => _settings.AllowReparsePoints);
            Audit = new AuditLogger(paths.LogDirectory, () => _settings, Version);
            Backups = new BackupManager(paths.BackupDirectory, () => _settings, Audit);
            Permissions = new PermissionManager(paths, () => _settings, Reload, Audit, Validator);
            _policy = BuildPolicy();
            Files = new SecureFileService(Validator, () => _policy, () => _settings, Audit, Backups, Permissions);
            Network = new NetworkPolicy(() => _settings, Audit);
            Elevation = new ElevationGate(() => _settings, Audit);
            Processes = new SecureProcessLauncher(() => _settings, Audit, Validator);
        }

        public static SecurityContext Current
        {
            get => _current ??= CreateLocked();
            set => _current = value;
        }

        public static bool IsInitialized => _current != null;

        public SecurityPaths Paths { get; }

        public string Version { get; }

        public SecuritySettings Settings => _settings;

        public AccessPolicy Policy => _policy;

        public PathValidator Validator { get; }

        public AuditLogger Audit { get; }

        public BackupManager Backups { get; }

        public PermissionManager Permissions { get; }

        public SecureFileService Files { get; }

        public NetworkPolicy Network { get; }

        public ElevationGate Elevation { get; }

        public SecureProcessLauncher Processes { get; }

        /// <summary>Built-in rules needed for uHost to work at all; each one is granular and documented.</summary>
        public IReadOnlyList<PathRule> BuiltInRules { get; private set; } = Array.Empty<PathRule>();

        public void Reload()
        {
            _settings = _locked ? SecurityPolicyLoader.CreateLockdownSettings(NotInitializedReason) : SecurityPolicyLoader.Load(Paths);
            _policy = BuildPolicy();
            Audit.Write("Policy.Reloaded", _settings.LockdownApplied ? AuditSeverity.Warning : AuditSeverity.Information, "Reload security policy", AuditOutcome.Success, Paths.EnterprisePolicyFile,
                _settings.LockdownApplied ? "enterprise policy present but not usable - lockdown applied" : _settings.EnterprisePolicySource == null ? "no enterprise policy" : "enterprise policy applied");
        }

        public IReadOnlyList<PathRule> AllAllowRules() => BuiltInRules.Concat(_settings.AllowedPaths).Concat(Permissions.SessionRules).ToList();

        private AccessPolicy BuildPolicy()
        {
            BuiltInRules = CreateBuiltInRules();
            return new AccessPolicy(AllAllowRules, () => _settings.DeniedPaths);
        }

        private List<PathRule> CreateBuiltInRules()
        {
            if (_locked)
            {
                // Fallback context (Current read before initialization): nothing is authorized, not even IIS Express files.
                return new List<PathRule>();
            }

            var rules = new List<PathRule>
            {
                // uHost private data (settings, logs, backups, temp files).
                new PathRule(Normalize(Paths.DataDirectory), FilePermission.Full, isFile: false, recursive: true, RuleSource.BuiltIn) { Reason = "uHost data folder" },
            };

            // IIS Express per-user configuration folder (applicationhost.config, aspnet.config, redirection.config).
            var documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (!string.IsNullOrEmpty(documents))
            {
                var config = Path.Combine(documents, "IISExpress", "config");
                rules.Add(new PathRule(Normalize(config), FilePermission.ReadWrite, isFile: false, recursive: false, RuleSource.BuiltIn) { Reason = "IIS Express user configuration" });
                rules.Add(new PathRule(Normalize(Path.Combine(documents, "IISExpress", "Logs")), FilePermission.ReadOnly, isFile: false, recursive: true, RuleSource.BuiltIn) { Reason = "IIS Express logs" });
                rules.Add(new PathRule(Normalize(Path.Combine(documents, "IISExpress", "TraceLogFiles")), FilePermission.ReadOnly, isFile: false, recursive: true, RuleSource.BuiltIn) { Reason = "IIS Express failed request traces" });
            }

            // Read-only: IIS Express schemas and default configuration, .NET Framework machine-level configuration.
            foreach (var programFiles in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }.Select(Environment.GetFolderPath).Where(p => !string.IsNullOrEmpty(p)))
            {
                rules.Add(new PathRule(Normalize(Path.Combine(programFiles, "IIS Express")), FilePermission.ReadOnly, isFile: false, recursive: true, RuleSource.BuiltIn) { Reason = "IIS Express installation (read only)" });
            }

            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            foreach (var framework in new[] { "Framework", "Framework64" })
            {
                rules.Add(new PathRule(Normalize(Path.Combine(windows, "Microsoft.NET", framework, "v4.0.30319", "Config")), FilePermission.ReadOnly, isFile: false, recursive: false, RuleSource.BuiltIn) { Reason = ".NET Framework machine.config and root web.config (read only)" });
                rules.Add(new PathRule(Normalize(Path.Combine(windows, "Microsoft.NET", framework, "v2.0.50727", "CONFIG")), FilePermission.ReadOnly, isFile: false, recursive: false, RuleSource.BuiltIn) { Reason = ".NET Framework 2.0 configuration (read only)" });
            }

            // The application's own folder (bundled schemas), read only.
            rules.Add(new PathRule(Normalize(AppContext.BaseDirectory), FilePermission.ReadOnly, isFile: false, recursive: true, RuleSource.BuiltIn) { Reason = "uHost installation (read only)" });
            return rules;
        }

        private static string Normalize(string path) => PathValidator.TrimTrailingSeparator(Path.GetFullPath(path));

        /// <summary>
        /// Fully restrictive fallback: no allow rules (built-in, enterprise, user or session), lockdown settings, no policy
        /// or settings file read. Its private folder (audit log only) lives in the user's TEMP.
        /// </summary>
        private static SecurityContext CreateLocked()
        {
            var temp = Path.Combine(Path.GetTempPath(), "uHost-locked-" + Environment.ProcessId);
            return new SecurityContext(new SecurityPaths { DataDirectory = temp, EnterprisePolicyFile = Path.Combine(temp, "no-policy.json") }, null, locked: true);
        }

        /// <summary>Creates the fully restrictive fallback context (tests and diagnostics).</summary>
        public static SecurityContext CreateLockedContext() => CreateLocked();
    }
}
