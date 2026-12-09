// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace UrbiStat.uHost.Security
{
    public sealed class IisExpressLaunchOptions
    {
        public string ConfigFile { get; init; } = string.Empty;

        public long SiteId { get; init; }

        /// <summary>Request the 32-bit IIS Express (x86) instead of the 64-bit one.</summary>
        public bool Use32Bit { get; init; }

        public IDictionary<string, string> ExtraEnvironment { get; init; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Required when the policy RestrictIisExpressToken is on: the private TEMP prepared (and granted to RESTRICTED)
        /// by <see cref="RestrictedIisExpressFolders.Prepare"/>. Without it the start is refused (fail secure).
        /// </summary>
        public string? RestrictedTempDirectory { get; init; }
    }

    public sealed class LaunchedProcess
    {
        public int ProcessId { get; init; }

        public DateTime StartTimeUtc { get; init; }

        public string Executable { get; init; } = string.Empty;

        public string ExpectedCommandSuffix { get; init; } = string.Empty;

        /// <summary>True when the kernel confirmed that the process runs inside the uHost Job Object.</summary>
        public bool ContainedInJob { get; init; }

        /// <summary>True when Windows reports that the process token is restricted (policy RestrictIisExpressToken).</summary>
        public bool RunsWithRestrictedToken { get; init; }
    }

    /// <summary>
    /// The only component allowed to start IIS Express. It never uses cmd.exe or ShellExecute, never elevates,
    /// accepts only validated, structured arguments, validates the executable (location + Microsoft Authenticode),
    /// uses a trusted working directory, scrubs secrets from the inherited environment and verifies process identity
    /// before stopping anything.
    /// </summary>
    public sealed class SecureProcessLauncher : IDisposable
    {
        private static readonly Regex SecretVariable = new Regex(
            @"(TOKEN|SECRET|PASSWORD|PASSWD|PWD|APIKEY|API_KEY|ACCESS_KEY|PRIVATE_KEY|CONNECTION_?STRING|CREDENTIAL)",
            RegexOptions.IgnoreCase | RegexOptions.Compiled,
            TimeSpan.FromMilliseconds(100));

        private static readonly string[] SecretVariablePrefixes = { "AWS_", "AZURE_CLIENT_", "ARM_CLIENT_", "GH_", "GITHUB_", "NUGET_", "NPM_", "DOCKER_", "VAULT_" };

        private readonly Func<SecuritySettings> _settings;
        private readonly IAuditLogger _audit;
        private readonly PathValidator _validator;
        private readonly ConcurrentDictionary<int, LaunchedProcess> _launched = new ConcurrentDictionary<int, LaunchedProcess>();
        private readonly ConcurrentDictionary<int, JobObject> _jobs = new ConcurrentDictionary<int, JobObject>();
        private readonly ConcurrentDictionary<string, string?> _verifiedExecutables = new ConcurrentDictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

        public SecureProcessLauncher(Func<SecuritySettings> settings, IAuditLogger audit, PathValidator validator)
        {
            _settings = settings;
            _audit = audit;
            _validator = validator;
        }

        public IReadOnlyCollection<LaunchedProcess> Launched => _launched.Values.ToList();

        /// <summary>Candidate IIS Express installations: standard Program Files locations plus enterprise-approved paths.</summary>
        public IReadOnlyList<string> GetIisExpressCandidates(bool use32Bit)
        {
            var standard = use32Bit
                ? new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) }
                : new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) };
            return standard
                .Where(p => !string.IsNullOrEmpty(p))
                .Select(p => Path.Combine(p, "IIS Express", "iisexpress.exe"))
                .Concat(_settings().AdditionalIisExpressInstallPaths.Select(p => Path.Combine(p, "iisexpress.exe")))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
        }

        /// <summary>Returns the first IIS Express executable passing all checks, or null with the reasons.</summary>
        public string? FindIisExpress(bool use32Bit, out IReadOnlyList<string> problems)
        {
            var list = new List<string>();
            foreach (var candidate in GetIisExpressCandidates(use32Bit))
            {
                if (!File.Exists(candidate))
                {
                    continue;
                }

                var problem = ValidateExecutable(candidate);
                if (problem == null)
                {
                    problems = list;
                    return candidate;
                }

                list.Add($"{candidate}: {problem}");
            }

            problems = list;
            return null;
        }

        /// <summary>Location, reparse and signature checks for an IIS Express executable. Cached per path.</summary>
        public string? ValidateExecutable(string executable)
        {
            return _verifiedExecutables.GetOrAdd(executable, path =>
            {
                var validation = _validator.Validate(path);
                if (!validation.IsValid)
                {
                    return validation.Message;
                }

                if (!string.Equals(Path.GetFileName(validation.ApparentPath), "iisexpress.exe", StringComparison.OrdinalIgnoreCase))
                {
                    return "Only iisexpress.exe can be started.";
                }

                var allowedDirectories = GetIisExpressCandidates(false).Concat(GetIisExpressCandidates(true)).Select(Path.GetDirectoryName);
                if (!allowedDirectories.Any(d => string.Equals(d, Path.GetDirectoryName(validation.RealPath), StringComparison.OrdinalIgnoreCase)))
                {
                    return "The executable is not in an approved IIS Express installation folder.";
                }

                // Per candidate: Program Files, or (enterprise-approved extra paths) an administratively protected
                // installation (owner and ACL of the file and of every ancestor). Configuring an extra path never
                // relaxes the check for the other candidates.
                if (!IsUnderProgramFiles(validation.RealPath))
                {
                    string? reason;
                    try
                    {
                        if (!SecureDirectory.IsAdministrativelyProtected(validation.RealPath, out reason))
                        {
                            return "The executable is in a user-writable location. " + reason;
                        }
                    }
                    catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is InvalidOperationException)
                    {
                        return "The permissions of the IIS Express installation cannot be verified.";
                    }
                }

                return AuthenticodeVerifier.Verify(validation.RealPath, "Microsoft Corporation");
            });
        }

        public static string BuildIisExpressArguments(string configFile, long siteId)
        {
            if (siteId < 1 || siteId > uint.MaxValue)
            {
                throw new ArgumentOutOfRangeException(nameof(siteId), "The site id is not valid.");
            }

            if (configFile.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0)
            {
                throw new ArgumentException("The configuration path contains forbidden characters.", nameof(configFile));
            }

            // A trailing backslash would escape the closing quote ("C:\dir\" -> C:\dir" ...) and shift the arguments.
            if (configFile.EndsWith('\\'))
            {
                throw new ArgumentException("The configuration path cannot end with a backslash.", nameof(configFile));
            }

            return string.Create(CultureInfo.InvariantCulture, $"/config:\"{configFile}\" /siteid:{siteId} /systray:false /trace:error");
        }

        /// <summary>
        /// Null when IIS Express may serve <paramref name="physicalPath"/> (an expanded site, application or virtual
        /// directory physical path); otherwise the reason. Applied to every start, whatever the RestrictIisExpressToken
        /// policy: network locations (UNC, mapped drives, links resolving to a share) are refused regardless of
        /// AllowNetworkPaths; so are folders that are too broad (drive roots, profile, Documents, AppData, Windows,
        /// Program Files, Users, TEMP), sensitive or denied locations, and folders that contain a sensitive location.
        /// No explicit SFAL allow rule is required. Links are followed and both the apparent and the real path are checked.
        /// </summary>
        public static string? CheckSitePhysicalPath(string physicalPath, SecuritySettings settings)
        {
            const string Network = "network locations (UNC paths, mapped network drives) cannot be served by IIS Express.";
            var validation = new PathValidator(() => false, () => true).Validate(physicalPath);
            if (!validation.IsValid)
            {
                return validation.IsNetwork ? Network : validation.Message;
            }

            foreach (var candidate in new[] { validation.ApparentPath, validation.RealPath }.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (candidate.StartsWith(@"\\", StringComparison.Ordinal))
                {
                    return Network;
                }

                if (SensitivePaths.IsTooBroad(candidate))
                {
                    return "the folder is too broad (drive root, user profile, Documents, AppData, Windows, Program Files, Users or TEMP); use a dedicated project folder.";
                }

                if (SensitivePaths.IsSensitive(candidate))
                {
                    return "the folder is a protected location (credentials, keys, browser data, Desktop, Downloads...).";
                }

                var deny = settings.DeniedPaths.FirstOrDefault(rule => !rule.IsExpired && AccessPolicy.Covers(rule, candidate, forDeny: true));
                if (deny != null)
                {
                    return $"the folder is denied by a {deny.Source} rule on '{deny.CanonicalPath}'.";
                }

                var contained = SensitivePaths.GetDeniedLocations().FirstOrDefault(location => PathValidator.IsSameOrDescendant(location, candidate));
                if (contained != null)
                {
                    return $"the folder contains the protected location '{contained}'.";
                }
            }

            return null;
        }

        public LaunchedProcess StartIisExpress(IisExpressLaunchOptions options, int startupTimeoutMilliseconds = 3000)
        {
            var executable = FindIisExpress(options.Use32Bit, out var problems)
                ?? throw new InvalidOperationException("No trusted IIS Express installation was found. " + string.Join(" ", problems));

            var config = _validator.Validate(options.ConfigFile);
            if (!config.IsValid)
            {
                throw new SecureFileAccessDeniedException(options.ConfigFile, FilePermission.Read, config.Message);
            }

            var arguments = BuildIisExpressArguments(config.ApparentPath, options.SiteId);
            var environment = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
            foreach (System.Collections.DictionaryEntry entry in Environment.GetEnvironmentVariables())
            {
                environment[(string)entry.Key] = entry.Value as string;
            }

            ScrubEnvironment(environment, _settings().PassThroughEnvironmentVariables);
            foreach (var pair in options.ExtraEnvironment)
            {
                environment[pair.Key] = pair.Value;
            }

            // Restricted token (policy): IIS Express and the hosted application lose access to everything granted only
            // to the user. ASP.NET temporary files go to a private TEMP granted to RESTRICTED.
            var restricted = _settings().RestrictIisExpressToken;
            if (restricted)
            {
                if (string.IsNullOrEmpty(options.RestrictedTempDirectory))
                {
                    throw new InvalidOperationException("The restricted IIS Express folders were not prepared; the site is not started.");
                }

                environment["TEMP"] = options.RestrictedTempDirectory;
                environment["TMP"] = options.RestrictedTempDirectory;
            }

            // Working folder = IIS Express installation (trusted, not writable by the user): no DLL planting
            // from the current directory. Only the output pipe and NUL are inherited by the child.
            // Every IIS Express runs in its own Job Object (kill on close, no breakaway, UI restrictions).
            var job = new JobObject();
            NativeProcess.Started started;
            var token = restricted ? RestrictedToken.CreateForIisExpress() : null;
            try
            {
                started = NativeProcess.Start(executable, arguments, Path.GetDirectoryName(executable)!, environment, job, token);
            }
            catch
            {
                job.Dispose();
                throw;
            }
            finally
            {
                token?.Dispose();
            }

            var process = started.Process;

            // IIS Express exits quickly when the configuration is invalid or the port is taken.
            if (process.WaitForExit(startupTimeoutMilliseconds))
            {
                System.Threading.Thread.Sleep(200); // let the reader drain the pipe
                var text = SecretMasker.Redact(started.Output());
                var exitCode = process.ExitCode;
                _audit.Write("IisExpress.Start", AuditSeverity.Error, "Start IIS Express", AuditOutcome.Failure, $"{config.ApparentPath} site {options.SiteId}", $"exit code {exitCode}");
                process.Dispose();
                job.Dispose();
                throw new InvalidOperationException($"IIS Express terminated during startup (exit code {exitCode}).{Environment.NewLine}{text}".TrimEnd());
            }

            var launched = new LaunchedProcess
            {
                ProcessId = process.Id,
                StartTimeUtc = process.StartTime.ToUniversalTime(),
                Executable = executable,
                ExpectedCommandSuffix = arguments,
                ContainedInJob = job.Contains(process.SafeHandle),
                RunsWithRestrictedToken = restricted && RestrictedToken.IsProcessRestricted(process),
            };
            if (restricted && !launched.RunsWithRestrictedToken)
            {
                process.Kill();
                job.Dispose();
                throw new InvalidOperationException("Windows does not report a restricted token for IIS Express; the site was stopped.");
            }
            _launched[process.Id] = launched;
            _jobs[process.Id] = job;

            // The job handle is released only after the process tree has exited (closing it earlier would kill it).
            process.EnableRaisingEvents = true;
            process.Exited += (_, _) =>
            {
                if (_jobs.TryRemove(launched.ProcessId, out var finished))
                {
                    finished.Dispose();
                }

                _launched.TryRemove(launched.ProcessId, out _);
                process.Dispose();
            };
            if (process.HasExited && _jobs.TryRemove(launched.ProcessId, out var exited))
            {
                exited.Dispose();
            }

            _audit.Write("IisExpress.Start", AuditSeverity.Information, "Start IIS Express", AuditOutcome.Success, $"{config.ApparentPath} site {options.SiteId}", $"pid={process.Id}; {(options.Use32Bit ? "x86" : "x64")}; job={(launched.ContainedInJob ? "yes" : "NO")}; token={(launched.RunsWithRestrictedToken ? "restricted" : "user")}");
            return launched;
        }

        /// <summary>
        /// Finds IIS Express processes for the given config/site owned by the current user. Identity is verified
        /// on executable path, command line and owner, not just on the process name.
        /// </summary>
        public IReadOnlyList<int> FindIisExpressProcesses(string configFile, long siteId)
        {
            var suffix = BuildIisExpressArguments(configFile, siteId);
            var result = new List<int>();
            var user = WindowsIdentity.GetCurrent().User?.Value;
            using var searcher = new ManagementObjectSearcher("SELECT ProcessId, ExecutablePath, CommandLine FROM Win32_Process WHERE Name = 'iisexpress.exe'");
            foreach (ManagementObject item in searcher.Get())
            {
                using (item)
                {
                    var commandLine = item["CommandLine"] as string;
                    var path = item["ExecutablePath"] as string;
                    if (commandLine == null || path == null || !commandLine.TrimEnd().EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (ValidateExecutable(path) != null)
                    {
                        continue;
                    }

                    var pid = Convert.ToInt32(item["ProcessId"], CultureInfo.InvariantCulture);
                    try
                    {
                        // Processes of other users cannot be opened for token query and are never returned.
                        using var process = Process.GetProcessById(pid);
                        var owner = NativeProcess.GetOwnerSid(process);
                        if (owner == null || user == null || !string.Equals(owner, user, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }
                    catch (ArgumentException)
                    {
                        continue; // exited meanwhile
                    }

                    result.Add(pid);
                }
            }

            return result;
        }

        /// <summary>
        /// Stops verified IIS Express processes for config/site. Processes not started by this uHost session require
        /// the <paramref name="confirmForeign"/> callback to return true.
        /// </summary>
        public int StopIisExpress(string configFile, long siteId, Func<int, bool>? confirmForeign = null)
        {
            var stopped = 0;
            foreach (var pid in FindIisExpressProcesses(configFile, siteId))
            {
                using var process = Process.GetProcessById(pid);
                var ours = _launched.TryGetValue(pid, out var launched) && launched.StartTimeUtc == process.StartTime.ToUniversalTime();
                if (!ours && !(confirmForeign?.Invoke(pid) ?? false))
                {
                    _audit.Write("IisExpress.Stop", AuditSeverity.Warning, "Stop IIS Express", AuditOutcome.Cancelled, $"{configFile} site {siteId}", $"pid={pid} not started by this session; not confirmed");
                    continue;
                }

                process.Kill();
                process.WaitForExit(10000);
                _launched.TryRemove(pid, out _);
                stopped++;
                _audit.Write("IisExpress.Stop", AuditSeverity.Information, "Stop IIS Express", AuditOutcome.Success, $"{configFile} site {siteId}", $"pid={pid}");
            }

            return stopped;
        }

        /// <summary>
        /// Closes every Job Object: the kernel terminates all IIS Express processes started by this launcher and their
        /// children. Called when uHost exits; also happens implicitly if uHost crashes (handles are closed by Windows).
        /// </summary>
        public void Dispose()
        {
            foreach (var pid in _jobs.Keys)
            {
                if (_jobs.TryRemove(pid, out var job))
                {
                    job.Dispose();
                    _audit.Write("IisExpress.Stop", AuditSeverity.Information, "Close IIS Express job", AuditOutcome.Success, $"pid={pid}", "uHost exit (kill on job close)");
                }
            }

            _launched.Clear();
        }

        /// <summary>Removes variables that look like credentials unless explicitly passed through by policy.</summary>
        public static IReadOnlyList<string> ScrubEnvironment(IDictionary<string, string?> environment, IReadOnlyList<string> passThrough)
        {
            var removed = new List<string>();
            foreach (var key in environment.Keys.ToList())
            {
                if (passThrough.Contains(key, StringComparer.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (SecretVariable.IsMatch(key) || SecretVariablePrefixes.Any(p => key.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
                {
                    environment.Remove(key);
                    removed.Add(key);
                }
            }

            return removed;
        }

        private static bool IsUnderProgramFiles(string path)
        {
            return new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
                .Select(Environment.GetFolderPath)
                .Where(p => !string.IsNullOrEmpty(p))
                .Any(p => PathValidator.IsSameOrDescendant(path, p));
        }
    }
}
