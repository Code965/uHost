// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Locations of the policy, settings and data folders. Overridable for tests.
    /// </summary>
    public sealed class SecurityPaths
    {
        public string EnterprisePolicyFile { get; init; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UrbiStat", "uHost", "policy.json");

        public string DataDirectory { get; init; } = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "UrbiStat", "uHost");

        public string UserSettingsFile => Path.Combine(DataDirectory, "settings.json");

        public string LogDirectory => Path.Combine(DataDirectory, "logs");

        public string BackupDirectory => Path.Combine(DataDirectory, "backups");

        public string CrashDirectory => Path.Combine(DataDirectory, "crash");

        public string TempDirectory => Path.Combine(DataDirectory, "temp");

        public string ConnectionsFile => Path.Combine(DataDirectory, "connections.json");

        /// <summary>When true the enterprise ACL check is skipped (unit tests on temporary folders only).</summary>
        public bool SkipEnterpriseAclCheck { get; init; }
    }

    /// <summary>
    /// Loads and merges: built-in secure defaults → enterprise policy (%ProgramData%) → user settings (%LocalAppData%).
    /// The enterprise policy wins. A user can only make settings more restrictive and can only add
    /// path rules when the enterprise allows it, within the enterprise permission ceiling.
    /// When an enterprise policy is present but cannot be used (unreadable, locked, unparsable, untrusted, or with a
    /// deny rule that cannot be applied) the lockdown profile is enforced instead of the built-in defaults, because the
    /// defaults are more permissive than a typical enterprise policy (fail secure).
    /// </summary>
    public static class SecurityPolicyLoader
    {
        private static readonly JsonSerializerOptions JsonOptions = new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true,
            ReadCommentHandling = JsonCommentHandling.Skip,
            AllowTrailingCommas = true,
            MaxDepth = 16,
        };

        /// <summary>Folder tokens accepted in path rules: <c>%NAME%</c> with no path separator inside.</summary>
        private static readonly Regex TokenPattern = new Regex(@"%([^%\\/]+)%", RegexOptions.CultureInvariant);

        public const long MaxPolicyFileBytes = 1024 * 1024;

        /// <summary>Tokens resolved through Windows known folders (never through the process environment).</summary>
        public const string SupportedFolderTokens =
            "%USERPROFILE%, %APPDATA%, %LOCALAPPDATA%, %PROGRAMDATA%, %ALLUSERSPROFILE%, %PROGRAMFILES%, %PROGRAMFILES(X86)%, %SYSTEMROOT%, %WINDIR%, %SYSTEMDRIVE%";

        private const int ReadAttempts = 3;
        private const int RetryDelayMilliseconds = 100;

        public static SecuritySettings Load(SecurityPaths paths)
        {
            var warnings = new List<string>();
            var enterprise = ReadEnterprisePolicy(paths, warnings, out var state, out var lockdownReason);
            var user = File.Exists(paths.UserSettingsFile) ? ReadSection(paths.UserSettingsFile, warnings, "user settings") : null;

            if (state == EnterprisePolicyState.Applied)
            {
                var merged = Merge(enterprise, paths.EnterprisePolicyFile, user, EnterprisePolicyState.Applied, null, warnings, out var fatal);
                if (fatal == null)
                {
                    return merged;
                }

                // A deny rule the enterprise wants cannot be enforced: applying the rest would be more permissive than intended.
                state = EnterprisePolicyState.Lockdown;
                lockdownReason = fatal;
                warnings.Add(LockdownWarning(fatal));
            }

            return state == EnterprisePolicyState.Lockdown
                ? Merge(null, paths.EnterprisePolicyFile, user, EnterprisePolicyState.Lockdown, lockdownReason, warnings, out _)
                : Merge(null, null, user, EnterprisePolicyState.NotPresent, null, warnings, out _);
        }

        /// <summary>
        /// The lockdown profile without any enterprise or user input: no user path rules, ReadOnly ceiling, every Allow*
        /// switch off, protective switches on, built-in deny rules only. Used by the fallback context of
        /// <see cref="SecurityContext.Current"/> before initialization.
        /// </summary>
        public static SecuritySettings CreateLockdownSettings(string reason) =>
            Merge(null, null, null, EnterprisePolicyState.Lockdown, reason, new[] { "Lockdown profile in force: " + reason }, out _);

        public static SecuritySectionDocument? ReadUserSection(SecurityPaths paths)
        {
            var warnings = new List<string>();
            return File.Exists(paths.UserSettingsFile) ? ReadSection(paths.UserSettingsFile, warnings, "user settings") : null;
        }

        public static void WriteUserSection(SecurityPaths paths, SecuritySectionDocument section)
        {
            SecureDirectory.EnsurePrivate(paths.DataDirectory);
            var json = JsonSerializer.Serialize(new SecurityDocument { Security = section }, new JsonSerializerOptions { WriteIndented = true });
            AtomicFile.WriteAllText(paths.UserSettingsFile, json);
        }

        /// <summary>
        /// Expands the supported folder tokens (<see cref="SupportedFolderTokens"/>) through
        /// <see cref="Environment.GetFolderPath(Environment.SpecialFolder)"/>. Any other <c>%NAME%</c> (including
        /// %TEMP% and arbitrary variables) is refused, so a user cannot redirect a rule by changing the environment.
        /// </summary>
        public static bool TryExpandKnownFolders(string? path, out string? expanded, out string? error)
        {
            expanded = path;
            error = null;
            if (string.IsNullOrEmpty(path) || path.IndexOf('%') < 0)
            {
                return true;
            }

            string? failure = null;
            var result = TokenPattern.Replace(path, match =>
            {
                var token = match.Groups[1].Value;
                var value = ResolveKnownFolderToken(token);
                if (string.IsNullOrEmpty(value))
                {
                    failure ??= $"'%{token}%' is not a supported folder token (supported: {SupportedFolderTokens}).";
                    return match.Value;
                }

                return value;
            });

            if (failure != null)
            {
                expanded = null;
                error = failure;
                return false;
            }

            expanded = result;
            return true;
        }

        private static string? ResolveKnownFolderToken(string token)
        {
            string Folder(Environment.SpecialFolder folder) => Environment.GetFolderPath(folder, Environment.SpecialFolderOption.DoNotVerify);

            switch (token.ToUpperInvariant())
            {
                case "USERPROFILE":
                    return Folder(Environment.SpecialFolder.UserProfile);
                case "APPDATA":
                    return Folder(Environment.SpecialFolder.ApplicationData);
                case "LOCALAPPDATA":
                    return Folder(Environment.SpecialFolder.LocalApplicationData);
                case "PROGRAMDATA":
                case "ALLUSERSPROFILE":
                    return Folder(Environment.SpecialFolder.CommonApplicationData);
                case "PROGRAMFILES":
                    return Folder(Environment.SpecialFolder.ProgramFiles);
                case "PROGRAMFILES(X86)":
                    return Folder(Environment.SpecialFolder.ProgramFilesX86);
                case "SYSTEMROOT":
                case "WINDIR":
                    return Folder(Environment.SpecialFolder.Windows);
                case "SYSTEMDRIVE":
                    var windows = Folder(Environment.SpecialFolder.Windows);
                    var root = string.IsNullOrEmpty(windows) ? null : Path.GetPathRoot(windows);
                    return string.IsNullOrEmpty(root) ? null : root.TrimEnd(Path.DirectorySeparatorChar);
                default:
                    return null;
            }
        }

        private static string LockdownWarning(string reason) =>
            "Enterprise policy present but not usable: lockdown applied (" + reason + ")";

        /// <summary>
        /// Reads the enterprise policy. Returns null with <see cref="EnterprisePolicyState.NotPresent"/> only when the file
        /// genuinely does not exist; every other failure (sharing violation, access denied, too large, untrusted ACL or owner,
        /// invalid JSON) yields <see cref="EnterprisePolicyState.Lockdown"/>.
        /// </summary>
        private static SecuritySectionDocument? ReadEnterprisePolicy(SecurityPaths paths, List<string> warnings, out EnterprisePolicyState state, out string? reason)
        {
            var file = paths.EnterprisePolicyFile;
            string? text = null;
            var tooLarge = false;
            Exception? failure = null;
            for (var attempt = 1; attempt <= ReadAttempts; attempt++)
            {
                try
                {
                    text = ReadBounded(file, out tooLarge);
                    failure = null;
                    break;
                }
                catch (FileNotFoundException)
                {
                    state = EnterprisePolicyState.NotPresent;
                    reason = null;
                    return null;
                }
                catch (DirectoryNotFoundException)
                {
                    state = EnterprisePolicyState.NotPresent;
                    reason = null;
                    return null;
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException)
                {
                    // Sharing violation (being replaced by IT tooling), access denied, the path is a folder, ...
                    failure = ex;
                }

                if (attempt < ReadAttempts)
                {
                    Thread.Sleep(RetryDelayMilliseconds * attempt);
                }
            }

            if (failure != null)
            {
                return Lockdown("the file exists but cannot be read: " + SecretMasker.Redact(failure.Message), warnings, out state, out reason);
            }

            if (tooLarge || text == null)
            {
                return Lockdown("the file is too large", warnings, out state, out reason);
            }

            if (!paths.SkipEnterpriseAclCheck && IsUntrusted(file, warnings))
            {
                return Lockdown("the file is not protected (writable by standard users or not owned by SYSTEM/Administrators)", warnings, out state, out reason);
            }

            SecuritySectionDocument? section;
            try
            {
                section = JsonSerializer.Deserialize<SecurityDocument>(text, JsonOptions)?.Security;
            }
            catch (Exception ex) when (ex is JsonException || ex is NotSupportedException || ex is ArgumentException)
            {
                return Lockdown("the file cannot be parsed: " + SecretMasker.Redact(ex.Message), warnings, out state, out reason);
            }

            if (section == null)
            {
                return Lockdown("the file has no 'Security' section", warnings, out state, out reason);
            }

            state = EnterprisePolicyState.Applied;
            reason = null;
            return section;
        }

        private static SecuritySectionDocument? Lockdown(string why, List<string> warnings, out EnterprisePolicyState state, out string? reason)
        {
            warnings.Add(LockdownWarning(why));
            state = EnterprisePolicyState.Lockdown;
            reason = why;
            return null;
        }

        /// <summary>Reads at most <see cref="MaxPolicyFileBytes"/> while tolerating concurrent writers and deleters.</summary>
        private static string? ReadBounded(string file, out bool tooLarge)
        {
            tooLarge = false;
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length > MaxPolicyFileBytes)
            {
                tooLarge = true;
                return null;
            }

            var buffer = new byte[MaxPolicyFileBytes + 1];
            var total = 0;
            int read;
            while (total < buffer.Length && (read = stream.Read(buffer, total, buffer.Length - total)) > 0)
            {
                total += read;
            }

            if (total > MaxPolicyFileBytes)
            {
                tooLarge = true;
                return null;
            }

            using var reader = new StreamReader(new MemoryStream(buffer, 0, total), Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            return reader.ReadToEnd();
        }

        private static SecuritySettings Merge(
            SecuritySectionDocument? enterprise,
            string? enterpriseSource,
            SecuritySectionDocument? user,
            EnterprisePolicyState state,
            string? lockdownReason,
            IReadOnlyList<string> baseWarnings,
            out string? fatal)
        {
            var lockdown = state == EnterprisePolicyState.Lockdown;
            var warnings = new List<string>(baseWarnings);
            var validator = new PathValidator(() => false, () => true);

            // Deny rules only ever restrict: accept UNC/mapped-drive deny rules too instead of dropping them.
            var denyValidator = new PathValidator(() => true, () => true);
            var defaults = new SecuritySettings();

            // Flags: enterprise value (or secure default) AND user value. Users can restrict, never relax.
            // Lockdown: every Allow* switch is off.
            bool Restrictive(Func<SecuritySectionDocument, bool?> selector, bool builtIn)
            {
                if (lockdown)
                {
                    return false;
                }

                var ceiling = enterprise != null ? selector(enterprise) ?? builtIn : builtIn;
                var userValue = user != null ? selector(user) : null;
                return ceiling && (userValue ?? true);
            }

            // Protective switches (audit, backup, encryption): enterprise can force them on; users cannot turn them off
            // when the enterprise set them; otherwise the user may only turn them on. Lockdown forces them on.
            bool Protective(Func<SecuritySectionDocument, bool?> selector, bool builtIn, bool forcedInLockdown)
            {
                if (lockdown && forcedInLockdown)
                {
                    return true;
                }

                var enterpriseValue = enterprise != null ? selector(enterprise) : null;
                if (enterpriseValue.HasValue)
                {
                    return enterpriseValue.Value;
                }

                return builtIn || (user != null && selector(user) == true);
            }

            // Numeric limits: the enterprise value wins; otherwise the user may only move away from the built-in default
            // in the protective direction (more retention, larger audit files, smaller configuration size cap).
            int Number(Func<SecuritySectionDocument, int?> selector, string name, int builtIn, int min, int max, bool higherIsProtective)
            {
                var enterpriseValue = enterprise != null ? selector(enterprise) : null;
                if (enterpriseValue.HasValue)
                {
                    return Math.Clamp(enterpriseValue.Value, min, max);
                }

                var value = Math.Clamp(builtIn, min, max);
                var userValue = user != null ? selector(user) : null;
                if (userValue.HasValue)
                {
                    var candidate = Math.Clamp(userValue.Value, min, max);
                    if (higherIsProtective ? candidate >= value : candidate <= value)
                    {
                        value = candidate;
                    }
                    else
                    {
                        warnings.Add($"User setting {name} ignored: user settings can only make it more protective than {value}.");
                    }
                }

                return value;
            }

            long Long(Func<SecuritySectionDocument, long?> selector, string name, long builtIn, long min, long max, bool higherIsProtective)
            {
                var enterpriseValue = enterprise != null ? selector(enterprise) : null;
                if (enterpriseValue.HasValue)
                {
                    return Math.Clamp(enterpriseValue.Value, min, max);
                }

                var value = Math.Clamp(builtIn, min, max);
                var userValue = user != null ? selector(user) : null;
                if (userValue.HasValue)
                {
                    var candidate = Math.Clamp(userValue.Value, min, max);
                    if (higherIsProtective ? candidate >= value : candidate <= value)
                    {
                        value = candidate;
                    }
                    else
                    {
                        warnings.Add($"User setting {name} ignored: user settings can only make it more protective than {value}.");
                    }
                }

                return value;
            }

            if (enterprise?.DefaultAccess != null && !string.Equals(enterprise.DefaultAccess, "Deny", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add("DefaultAccess other than 'Deny' is not supported; Default Deny is enforced.");
            }

            if (user?.DefaultAccess != null && !string.Equals(user.DefaultAccess, "Deny", StringComparison.OrdinalIgnoreCase))
            {
                warnings.Add("User settings cannot change DefaultAccess; Default Deny is enforced.");
            }

            var maxUser = lockdown ? FilePermission.ReadOnly : defaults.MaxUserPermission;
            if (!lockdown && enterprise?.MaxUserPermission != null)
            {
                if (FilePermissionParser.TryParse(enterprise.MaxUserPermission, out var parsed))
                {
                    maxUser = parsed;
                }
                else
                {
                    maxUser = FilePermission.ReadOnly;
                    warnings.Add("Invalid MaxUserPermission in enterprise policy; ReadOnly is enforced.");
                }
            }

            var allowUserRules = Restrictive(s => s.AllowUserPathRules, defaults.AllowUserPathRules);

            var allowed = new List<PathRule>();
            var denied = new List<PathRule>();

            foreach (var location in SensitivePaths.GetDeniedLocations())
            {
                denied.Add(new PathRule(location, FilePermission.Full, isFile: false, recursive: true, RuleSource.BuiltIn) { Reason = "Sensitive location" });
            }

            var fatalRule = AddRules(enterprise?.DeniedPaths, RuleSource.Enterprise, denied, denyValidator, warnings, ceiling: FilePermission.Full, isDeny: true);
            AddRules(user?.DeniedPaths, RuleSource.User, denied, denyValidator, warnings, ceiling: FilePermission.Full, isDeny: true);
            AddRules(enterprise?.AllowedPaths, RuleSource.Enterprise, allowed, validator, warnings, ceiling: FilePermission.Full, isDeny: false);
            if (allowUserRules)
            {
                AddRules(user?.AllowedPaths, RuleSource.User, allowed, validator, warnings, ceiling: maxUser, isDeny: false);
            }
            else if (user?.AllowedPaths?.Count > 0)
            {
                warnings.Add(lockdown
                    ? "User path rules are disabled by the lockdown profile and were ignored."
                    : "User path rules are disabled by the enterprise policy and were ignored.");
            }

            var installPaths = (enterprise?.AdditionalIisExpressInstallPaths ?? new List<string>())
                .Select(p => validator.ValidateSyntax(p))
                .Where(r => r.IsValid)
                .Select(r => r.ApparentPath)
                .ToList();

            fatal = fatalRule;
            return new SecuritySettings
            {
                DefaultDeny = true,
                AllowNetworkPaths = Restrictive(s => s.AllowNetworkPaths, defaults.AllowNetworkPaths),
                AllowExternalConnections = Restrictive(s => s.AllowExternalConnections, defaults.AllowExternalConnections),
                AllowExternalLinks = Restrictive(s => s.AllowExternalLinks, defaults.AllowExternalLinks),
                AllowElevation = Restrictive(s => s.AllowElevation, defaults.AllowElevation),
                AllowUserPathRules = allowUserRules,
                AllowNonLocalBindings = Restrictive(s => s.AllowNonLocalBindings, defaults.AllowNonLocalBindings),
                AllowReparsePoints = Restrictive(s => s.AllowReparsePoints, defaults.AllowReparsePoints),
                EnableAuditLog = Protective(s => s.EnableAuditLog, defaults.EnableAuditLog, forcedInLockdown: true),

                // Not forced in lockdown: with user path rules disabled the restricted token would refuse to start most
                // sites (their folders could not be authorized) and it changes folder ACLs. The user may still turn it on.
                RestrictIisExpressToken = Protective(s => s.RestrictIisExpressToken, defaults.RestrictIisExpressToken, forcedInLockdown: false),
                EnableAutomaticBackup = Protective(s => s.EnableAutomaticBackup, defaults.EnableAutomaticBackup, forcedInLockdown: true),
                EncryptBackups = Protective(s => s.EncryptBackups, defaults.EncryptBackups, forcedInLockdown: true),
                BackupRetentionCount = Number(s => s.BackupRetentionCount, "BackupRetentionCount", defaults.BackupRetentionCount, 1, 10000, higherIsProtective: true),
                BackupRetentionDays = Number(s => s.BackupRetentionDays, "BackupRetentionDays", defaults.BackupRetentionDays, 1, 3650, higherIsProtective: true),
                AuditRetentionDays = Number(s => s.AuditRetentionDays, "AuditRetentionDays", defaults.AuditRetentionDays, 1, 3650, higherIsProtective: true),
                AuditMaxFileSizeBytes = Long(s => s.AuditMaxFileSizeBytes, "AuditMaxFileSizeBytes", defaults.AuditMaxFileSizeBytes, 64 * 1024, 1024L * 1024 * 1024, higherIsProtective: true),
                MaxConfigurationFileBytes = Long(s => s.MaxConfigurationFileBytes, "MaxConfigurationFileBytes", defaults.MaxConfigurationFileBytes, 64 * 1024, 256L * 1024 * 1024, higherIsProtective: false),
                MaxUserPermission = maxUser,
                AdditionalIisExpressInstallPaths = installPaths,
                PassThroughEnvironmentVariables = enterprise?.PassThroughEnvironmentVariables ?? new List<string>(),
                AllowedPaths = allowed,
                DeniedPaths = denied,
                EnterprisePolicySource = enterpriseSource,
                EnterprisePolicyRejected = lockdown,
                EnterprisePolicyState = state,
                LockdownReason = lockdown ? lockdownReason : null,
                Warnings = warnings,
            };
        }

        private static bool IsUntrusted(string file, List<string> warnings)
        {
            try
            {
                if (!SecureDirectory.IsAdministrativelyProtected(file, out var reason))
                {
                    warnings.Add("Enterprise policy not trusted: " + reason);
                    return true;
                }

                return false;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is InvalidOperationException)
            {
                warnings.Add("Cannot read the ACL of the enterprise policy: " + SecretMasker.Redact(ex));
                return true;
            }
        }

        private static SecuritySectionDocument? ReadSection(string file, List<string> warnings, string label)
        {
            try
            {
                var info = new FileInfo(file);
                if (info.Length > MaxPolicyFileBytes)
                {
                    warnings.Add($"The {label} file is too large and was ignored.");
                    return null;
                }

                var document = JsonSerializer.Deserialize<SecurityDocument>(File.ReadAllText(file), JsonOptions);
                return document?.Security;
            }
            catch (Exception ex) when (ex is JsonException || ex is IOException || ex is UnauthorizedAccessException || ex is NotSupportedException)
            {
                warnings.Add($"The {label} file is invalid and was ignored: {SecretMasker.Redact(ex.Message)}");
                return null;
            }
        }

        /// <summary>
        /// Adds valid rules to <paramref name="target"/>. Returns a reason when an enterprise deny rule cannot be applied
        /// (unsupported token, invalid path): the caller must then enforce the lockdown profile.
        /// </summary>
        private static string? AddRules(
            IEnumerable<PathRuleDocument>? documents,
            RuleSource source,
            List<PathRule> target,
            PathValidator validator,
            List<string> warnings,
            FilePermission ceiling,
            bool isDeny)
        {
            if (documents == null)
            {
                return null;
            }

            var mustApply = source == RuleSource.Enterprise && isDeny;
            string? fatal = null;
            foreach (var document in documents)
            {
                if (document == null)
                {
                    if (mustApply)
                    {
                        fatal ??= "an enterprise deny rule is empty";
                    }

                    continue;
                }

                if (!TryExpandKnownFolders(document.Path, out var path, out var tokenError))
                {
                    warnings.Add($"{source} rule '{document.Path}' ignored: {tokenError}");
                    if (mustApply)
                    {
                        fatal ??= $"the enterprise deny rule '{document.Path}' cannot be applied: {tokenError}";
                    }

                    continue;
                }

                var validation = validator.ValidateSyntax(path);
                if (!validation.IsValid)
                {
                    warnings.Add($"{source} rule '{document.Path}' ignored: {validation.Message}");
                    if (mustApply)
                    {
                        fatal ??= $"the enterprise deny rule '{document.Path}' cannot be applied: {validation.Message}";
                    }

                    continue;
                }

                FilePermission permission;
                if (isDeny)
                {
                    permission = FilePermission.Full;
                }
                else if (!FilePermissionParser.TryParse(document.Permission, out permission))
                {
                    warnings.Add($"{source} rule '{document.Path}' ignored: invalid permission '{document.Permission}'.");
                    continue;
                }

                if (!isDeny && (permission & ~ceiling) != 0)
                {
                    warnings.Add($"{source} rule '{document.Path}' reduced to the enterprise ceiling ({FilePermissionParser.Describe(ceiling)}).");
                    permission &= ceiling;
                    if (permission == FilePermission.None)
                    {
                        continue;
                    }
                }

                var isFile = string.Equals(document.Kind, "File", StringComparison.OrdinalIgnoreCase);
                if (source == RuleSource.User && !isDeny && !isFile && SensitivePaths.IsTooBroad(validation.ApparentPath))
                {
                    warnings.Add($"User rule '{document.Path}' ignored: the location is too broad to be authorized as a whole.");
                    continue;
                }

                target.Add(new PathRule(validation.ApparentPath, permission, isFile, document.Recursive || isDeny, source)
                {
                    Project = document.Project,
                    Reason = document.Reason,
                    ExpiresUtc = document.ExpiresUtc,
                });
            }

            return fatal;
        }
    }
}
