// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using UrbiStat.uHost.Security;

namespace Microsoft.Web.Administration
{
    /// <summary>
    /// The only way uHost may run the privileged helper (CertificateInstaller.exe) with UAC elevation.
    /// </summary>
    /// <remarks>
    /// Upstream built "cmd /c" command strings by concatenating configuration values (for example an unquoted
    /// binding host name) and ran them with "runas": a crafted applicationHost.config could inject commands that
    /// would execute elevated. Here:
    /// - every request goes through <see cref="ElevationGate"/> (disabled by default, per-operation confirmation, audited);
    /// - the helper is started directly (no cmd.exe) from the installation folder only;
    /// - only a fixed set of switches is accepted and every value is validated and quoted.
    /// </remarks>
    public static class PrivilegedHelper
    {
        private static readonly HashSet<string> AllowedSwitches = new HashSet<string>(StringComparer.Ordinal)
        {
            "h", "s", "i", "a", "o", "x", "u", "d",
        };

        public static (bool Success, string Message) Run(string operation, string reason, IReadOnlyList<KeyValuePair<string, string>> arguments, IEnumerable<string> resources)
        {
            string commandLine;
            try
            {
                commandLine = BuildArguments(arguments);
            }
            catch (ArgumentException ex)
            {
                SecurityContext.Current.Audit.Write("Elevation.Rejected", AuditSeverity.Error, operation, AuditOutcome.Denied, string.Join("; ", resources), ex.Message);
                return (false, $"{operation} refused: {ex.Message}");
            }

            var request = new ElevationRequest { Operation = operation, Reason = reason, Resources = resources.ToList() };
            if (!SecurityContext.Current.Elevation.Request(request, out var message))
            {
                return (false, message);
            }

            var helper = CertificateInstallerLocator.FileName;
            if (helper == null)
            {
                return (false, "The privileged helper is not installed with uHost.");
            }

            // A helper that a standard user could replace (or whose DLLs/configuration a standard user could replace)
            // must never be started elevated (portable/ZIP or dev build).
            var untrusted = GetUntrustedHelperReason(helper);
            if (untrusted != null)
            {
                var folder = Path.GetDirectoryName(helper);
                SecurityContext.Current.Audit.Write("Elevation.Rejected", AuditSeverity.Error, operation, AuditOutcome.Denied, helper, untrusted);
                return (false, $"{operation} refused: the privileged helper is not in an administratively protected installation ({folder}): {untrusted} Install uHost per machine (MSI).");
            }

            try
            {
                using var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = helper,
                        Arguments = commandLine,
                        Verb = "runas",
                        UseShellExecute = true,
                        CreateNoWindow = true,
                        WindowStyle = ProcessWindowStyle.Hidden,
                        WorkingDirectory = AppContext.BaseDirectory,
                    },
                };
                process.Start();
                process.WaitForExit();
                var success = process.ExitCode == 0;
                SecurityContext.Current.Audit.Write("Elevation.Executed", AuditSeverity.Critical, operation, success ? AuditOutcome.Success : AuditOutcome.Failure, string.Join("; ", request.Resources), $"exit code {process.ExitCode}");
                return (success, success ? string.Empty : $"{operation} failed (exit code {process.ExitCode}).");
            }
            catch (Win32Exception ex)
            {
                var cancelled = ex.NativeErrorCode == (int)Windows.Win32.Foundation.WIN32_ERROR.ERROR_CANCELLED;
                SecurityContext.Current.Audit.Write("Elevation.Executed", AuditSeverity.Warning, operation, cancelled ? AuditOutcome.Cancelled : AuditOutcome.Failure, string.Join("; ", request.Resources), SecretMasker.Redact(ex));
                return (false, cancelled ? "The UAC prompt was cancelled." : $"{operation} failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Null when <paramref name="helper"/> may be started elevated; otherwise the reason why not. Required:
        /// the helper folder is below Program Files; the helper, its folder and every ancestor are owned by and only
        /// modifiable by SYSTEM/Administrators/TrustedInstaller (<see cref="SecureDirectory.IsAdministrativelyProtected"/>);
        /// the same holds for every subfolder and every file the helper can load from its folder (*.dll, *.json, *.exe).
        /// Never throws: an unreadable ACL is a refusal.
        /// </summary>
        public static string GetUntrustedHelperReason(string helper)
        {
            try
            {
                var full = Path.GetFullPath(helper);
                var folder = Path.GetDirectoryName(full);
                if (folder == null)
                {
                    return "the helper folder cannot be determined.";
                }

                var underProgramFiles = new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
                    .Select(Environment.GetFolderPath)
                    .Where(p => !string.IsNullOrEmpty(p))
                    .Any(p => PathValidator.IsSameOrDescendant(folder, p) && !string.Equals(PathValidator.TrimTrailingSeparator(folder), PathValidator.TrimTrailingSeparator(p), StringComparison.OrdinalIgnoreCase));
                if (!underProgramFiles)
                {
                    return "the helper is not installed below Program Files.";
                }

                if (!SecureDirectory.IsAdministrativelyProtected(full, out var reason))
                {
                    return reason ?? "the helper is not administratively protected.";
                }

                foreach (var directory in Directory.EnumerateDirectories(folder, "*", SearchOption.AllDirectories))
                {
                    if (!SecureDirectory.IsAdministrativelyProtected(directory, out reason))
                    {
                        return reason ?? $"{directory} is not administratively protected.";
                    }
                }

                var loadable = new[] { ".dll", ".json", ".exe" };
                foreach (var file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
                {
                    if (loadable.Contains(Path.GetExtension(file), StringComparer.OrdinalIgnoreCase)
                        && !SecureDirectory.IsAdministrativelyProtected(file, out reason))
                    {
                        return reason ?? $"{file} is not administratively protected.";
                    }
                }

                return null;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException || ex is NotSupportedException || ex is System.Security.SecurityException || ex is InvalidOperationException)
            {
                return "the permissions of the helper installation cannot be verified (" + SecretMasker.Redact(ex.Message) + ").";
            }
        }

        /// <summary>Builds the quoted command line; throws <see cref="ArgumentException"/> on any unsafe value.</summary>
        public static string BuildArguments(IReadOnlyList<KeyValuePair<string, string>> arguments)
        {
            var builder = new StringBuilder();
            foreach (var pair in arguments)
            {
                if (!AllowedSwitches.Contains(pair.Key))
                {
                    throw new ArgumentException($"Switch '/{pair.Key}' is not allowed.");
                }

                var value = pair.Value ?? string.Empty;
                if (value.Any(c => char.IsControl(c) || c == '"') || value.EndsWith('\\') || value.Length > 2048)
                {
                    throw new ArgumentException($"The value of '/{pair.Key}' contains characters that are not allowed.");
                }

                if (builder.Length > 0)
                {
                    builder.Append(' ');
                }

                builder.Append('/').Append(pair.Key).Append(":\"").Append(value).Append('"');
            }

            return builder.ToString();
        }

        public static KeyValuePair<string, string> Arg(string name, object value) =>
            new KeyValuePair<string, string>(name, Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? string.Empty);
    }
}
