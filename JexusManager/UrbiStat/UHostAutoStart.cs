// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Linq;
    using System.Runtime.InteropServices;
    using Microsoft.Web.Administration;
    using Microsoft.Win32;
    using UrbiStat.uHost.Security;

    /// <summary>
    /// "Start sites at sign-in": one per-user entry in HKCU\...\Run starts uHost in the background (notification area)
    /// at Windows sign-in; uHost then starts every site whose "Start Automatically" flag (IIS <c>serverAutoStart</c>,
    /// default true) is set, through the normal start path (all security checks, audit, Job Object), and keeps them
    /// running while it stays in the notification area. No service, no elevation, no scheduled task.
    /// </summary>
    internal static class UHostAutoStart
    {
        public const string BackgroundArgument = "--background";

        private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
        private const string ValueName = "uHost";
        private const string LegacyShortcutPattern = "IIS Express - *.lnk";

        /// <summary>The command written in the Run key: this uHost.exe, quoted, with the background switch.</summary>
        public static string Command
        {
            get
            {
                var exe = Environment.ProcessPath;
                if (string.IsNullOrEmpty(exe) || !string.Equals(Path.GetFileName(exe), "uHost.exe", StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException("Start at sign-in is available only when uHost runs from uHost.exe.");
                }

                return $"\"{exe}\" {BackgroundArgument}";
            }
        }

        /// <summary>True when the Run entry exists (whatever uHost.exe it points to).</summary>
        public static bool IsEnabled
        {
            get
            {
                using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: false);
                return key?.GetValue(ValueName) is string value && value.Length > 0;
            }
        }

        /// <summary>The uHost.exe the Run entry points to, if any (shown to the user).</summary>
        public static string RegisteredCommand
        {
            get
            {
                using var key = Registry.CurrentUser.OpenSubKey(RunKey, writable: false);
                return key?.GetValue(ValueName) as string;
            }
        }

        public static void SetEnabled(bool enabled)
        {
            var audit = SecurityContext.Current.Audit;
            using var key = Registry.CurrentUser.CreateSubKey(RunKey, writable: true)
                ?? throw new InvalidOperationException("The Windows Run key cannot be opened.");
            if (enabled)
            {
                var command = Command;
                key.SetValue(ValueName, command, RegistryValueKind.String);
                audit.Write("AutoStart.Enable", AuditSeverity.Information, "Start sites at sign-in", AuditOutcome.Success, @"HKCU\" + RunKey + @"\" + ValueName, command);
            }
            else
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
                audit.Write("AutoStart.Disable", AuditSeverity.Information, "Start sites at sign-in", AuditOutcome.Success, @"HKCU\" + RunKey + @"\" + ValueName);
            }
        }

        /// <summary>
        /// Configuration files uHost knows: the user's global IIS Express applicationhost.config and the saved
        /// IIS Express connections (same sources as the Connections tree).
        /// </summary>
        public static IReadOnlyList<string> ConfigurationFiles()
        {
            var files = new List<string>();
            var global = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "IISExpress", "config", "applicationhost.config");
            if (File.Exists(global))
            {
                files.Add(global);
            }

            if (File.Exists(DialogHelper.ListIisExpress))
            {
                var lines = SecurityContext.Current.Files
                    .ReadAllText(DialogHelper.ListIisExpress, new FileOperationContext { Operation = "Load connections" })
                    .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                foreach (var line in lines)
                {
                    var parts = line.Split('|');
                    if (parts.Length == 2 && File.Exists(parts[1]))
                    {
                        files.Add(parts[1]);
                    }
                }
            }

            return files.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        public sealed class Result
        {
            public List<string> Started { get; } = new List<string>();

            public List<string> AlreadyRunning { get; } = new List<string>();

            public List<string> Failed { get; } = new List<string>();
        }

        /// <summary>
        /// Starts every site flagged "Start Automatically" that is not running. Each start goes through
        /// <see cref="Site.Start"/> (same checks, audit and Job Object as the Start button); failures are collected,
        /// never retried with weaker settings.
        /// </summary>
        public static Result StartSites()
        {
            var result = new Result();
            foreach (var file in ConfigurationFiles())
            {
                ServerManager server;
                List<Site> sites;
                try
                {
                    server = new IisExpressServerManager(file);
                    sites = server.Sites.Cast<Site>().ToList();
                }
                catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is COMException || ex is InvalidOperationException || ex is System.Xml.XmlException)
                {
                    result.Failed.Add($"{Path.GetFileName(file)}: {SecretMasker.Redact(ex.Message)}");
                    continue;
                }

                foreach (var site in sites)
                {
                    if (!site.ServerAutoStart)
                    {
                        continue;
                    }

                    try
                    {
                        if (site.State == ObjectState.Started)
                        {
                            result.AlreadyRunning.Add(site.Name);
                            continue;
                        }

                        site.Start();
                        result.Started.Add(site.Name);
                    }
                    catch (Exception ex) when (ex is COMException || ex is InvalidOperationException || ex is UnauthorizedAccessException || ex is IOException)
                    {
                        result.Failed.Add($"{site.Name}: {SecretMasker.Redact(ex.Message)}");
                    }
                }
            }

            SecurityContext.Current.Audit.Write(
                "AutoStart.Sites",
                result.Failed.Count == 0 ? AuditSeverity.Information : AuditSeverity.Warning,
                "Start sites at sign-in",
                result.Failed.Count == 0 ? AuditOutcome.Success : AuditOutcome.Failure,
                string.Join(", ", result.Started),
                $"started={result.Started.Count} running={result.AlreadyRunning.Count} failed={result.Failed.Count}");
            return result;
        }

        /// <summary>
        /// Shortcuts "IIS Express - &lt;site&gt;.lnk" in the user's Startup folder start iisexpress.exe directly (/site:Name),
        /// outside uHost: with start at sign-in they would race uHost for the same port.
        /// </summary>
        public static IReadOnlyList<string> LegacyStartupShortcuts()
        {
            var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
            return Directory.Exists(startup)
                ? Directory.GetFiles(startup, LegacyShortcutPattern, SearchOption.TopDirectoryOnly)
                : Array.Empty<string>();
        }

        /// <summary>
        /// Moves the legacy Startup shortcuts to uHost's private folder (reversible: move them back to restore).
        /// Returns the backup folder.
        /// </summary>
        public static string DisableLegacyStartupShortcuts()
        {
            var backup = Path.Combine(Path.GetDirectoryName(DialogHelper.ListIisExpress)!, "..", "startup-shortcuts-backup");
            backup = Path.GetFullPath(backup);
            Directory.CreateDirectory(backup);
            foreach (var shortcut in LegacyStartupShortcuts())
            {
                var target = Path.Combine(backup, Path.GetFileName(shortcut));
                File.Move(shortcut, target, overwrite: true);
                SecurityContext.Current.Audit.Write("AutoStart.LegacyShortcut", AuditSeverity.Information, "Start sites at sign-in", AuditOutcome.Success, shortcut, "moved to " + target);
            }

            return backup;
        }
    }
}
