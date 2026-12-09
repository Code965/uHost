// Copyright (c) Lex Li. All rights reserved. 
//  
// Licensed under the MIT license. See LICENSE file in the project root for full license information. 

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using JexusManager;
using UrbiStat.uHost.Security;
using Microsoft.Extensions.Logging;
using Exception = System.Exception;

namespace Microsoft.Web.Administration
{
    public sealed class IisExpressServerManager : ServerManager
    {
        private static readonly ILogger _logger = LogHelper.GetLogger("IisExpressServerManager");

        public Version Version { get; }

        public string PrimaryExecutable { get; }

        public override bool SupportsSni => Version >= Version.Parse("8.0") && Environment.OSVersion.Version >= Version.Parse("6.2");

        public override bool SupportsWildcard => Version >= Version.Parse("10.0") && Environment.OSVersion.Version >= Version.Parse("10.0");

        public static bool ServerInstalled
        {
            get
            {
                return GetPrimaryExecutable() != null;
            }
        }

        public IisExpressServerManager(string applicationHostConfigurationPath)
            : this(false, applicationHostConfigurationPath)
        {
        }

        public IisExpressServerManager(bool readOnly, string applicationHostConfigurationPath)
            : base(readOnly, applicationHostConfigurationPath)
        {
            Mode = WorkingMode.IisExpress;
            PrimaryExecutable = GetPrimaryExecutable();
            Version = GetIisExpressVersion();
        }

        private static string GetPrimaryExecutable()
        {
            var directory = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "IIS Express");
            if (!Directory.Exists(directory))
            {
                // IMPORTANT: for x86 IIS 7 Express
                directory = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                    "IIS Express");
                if (!Directory.Exists(directory))
                {
                    return null;
                }
            }

            var fileName = Path.Combine(directory, "iisexpress.exe");
            return File.Exists(fileName) ? fileName : null;
        }

        private Version GetIisExpressVersion()
        {
            if (PrimaryExecutable != null && File.Exists(PrimaryExecutable))
            {
                if (Version.TryParse(FileVersionInfo.GetVersionInfo(PrimaryExecutable).ProductVersion, out Version result))
                {
                    return result;
                }
            }

            return Version.Parse("0.0.0.0");
        }

        /// <summary>
        /// UI hook asked before stopping an IIS Express process that this uHost session did not start
        /// (for example one launched by Visual Studio). Null means "do not stop it".
        /// </summary>
        public static Func<int, bool> ForeignProcessConfirmation { get; set; }

        private static SecurityContext Security => SecurityContext.Current;

        internal override bool GetSiteState(Site site)
        {
            _logger.LogInformation("Getting state for site {SiteName} (ID: {SiteId})", site.Name, site.Id);
            try
            {
                var running = Security.Processes.FindIisExpressProcesses(site.FileContext.FileName, site.Id).Count > 0;
                _logger.LogInformation("Site {SiteName} state: {State}", site.Name, running ? "Running" : "Stopped");
                return running;
            }
            catch (Exception ex) when (ex is ArgumentException || ex is System.Management.ManagementException || ex is UnauthorizedAccessException || ex is InvalidOperationException)
            {
                _logger.LogWarning("Cannot determine the state of site {SiteName}: {Error}", site.Name, SecretMasker.Redact(ex));
                return false;
            }
        }

        internal override bool GetPoolState(ApplicationPool pool)
        {
            return true;
        }

        internal override void Start(Site site)
        {
            _logger.LogInformation("Starting site {SiteName} (ID: {SiteId})", site.Name, site.Id);
            StartInner(site, false);
        }

        private void StartInner(Site site, bool restart)
        {
            // uHost never elevates IIS Express: an elevated IIS Express would also run the hosted application elevated.
            if (site.Bindings.ElevationRequired && !PublicNativeMethods.IsProcessElevated)
            {
                Security.Audit.Write("IisExpress.Start", AuditSeverity.Warning, "Start IIS Express", AuditOutcome.Denied, site.Name, "binding requires administrative rights");
                throw new InvalidOperationException(
                    $"Windows (HTTP.sys) lets a standard user listen only on localhost with a port above 1024. Missing URL reservation for: {site.Bindings.MissingReservations}. " +
                    "uHost does not start IIS Express elevated. Use a binding such as *:8080:localhost, or have an administrator run " +
                    "tools\\windows-hardening\\Set-UHostLocalHostName.ps1 once (hosts entry + URL reservation for your account).");
            }

            foreach (Binding binding in site.Bindings)
            {
                var refusal = Security.Network.CheckBinding(binding.BindingInformation, site.Name);
                if (refusal != null)
                {
                    throw new InvalidOperationException($"Binding {binding.Protocol}://{binding.BindingInformation}: {refusal}");
                }
            }

            Application application = site.Applications[0];
            var pool = application.GetPool();
            if (pool == null)
            {
                _logger.LogError("Application pool {PoolName} not found for site {SiteName}", application.ApplicationPoolName, site.Name);
                throw new InvalidOperationException($"The application pool {application.ApplicationPoolName} does not exist.");
            }

            // uHost: every physical path of the site (applications and virtual directories, expanded as IIS Express
            // does) is checked on every start, whatever the RestrictIisExpressToken policy: no network locations, no
            // too-broad folders (drive root, profile, Windows, Program Files...), no sensitive or denied locations.
            // Checked before a restart stops the running instance. No explicit SFAL allow rule is required.
            var folders = site.Applications
                .SelectMany(app => app.VirtualDirectories
                    .Where(vdir => !string.IsNullOrWhiteSpace(vdir.PhysicalPath))
                    .Select(vdir => vdir.PhysicalPath.ExpandIisExpressEnvironmentVariables(app.GetActualExecutable())))
                .Where(path => !string.IsNullOrWhiteSpace(path))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            foreach (var folder in folders)
            {
                var refusal = SecureProcessLauncher.CheckSitePhysicalPath(folder, Security.Settings);
                if (refusal != null)
                {
                    Security.Audit.Write("IisExpress.Start", AuditSeverity.Warning, "Start IIS Express", AuditOutcome.Denied, $"{site.Name}: {folder}", "physical path refused: " + refusal);
                    throw new InvalidOperationException($"The site {site.Name} is not started: the physical path {folder} cannot be served: {refusal}");
                }
            }

            if (restart)
            {
                Security.Processes.StopIisExpress(site.FileContext.FileName, site.Id, ForeignProcessConfirmation);
            }

            var actualExecutable = application.GetActualExecutable();
            var environment = AspNetCoreHelper.GetLauncherEnvironment(site, actualExecutable);
            string restrictedTemp = null;
            if (Security.Settings.RestrictIisExpressToken)
            {
                // The SFAL authorization of the config and site folders becomes an OS permission for RESTRICTED.
                restrictedTemp = RestrictedIisExpressFolders.Prepare(Security, site.FileContext.FileName, folders, site.Name).TempDirectory;
            }
            try
            {
                var launched = Security.Processes.StartIisExpress(new IisExpressLaunchOptions
                {
                    ConfigFile = site.FileContext.FileName,
                    SiteId = site.Id,
                    Use32Bit = pool.Enable32BitAppOnWin64,
                    ExtraEnvironment = environment,
                    RestrictedTempDirectory = restrictedTemp,
                });

                site.State = ObjectState.Started;
                pool.WorkerProcesses.Clear();
                var workerProcess = pool.WorkerProcesses.CreateElement();
                workerProcess["processId"] = launched.ProcessId;
                workerProcess["appPoolName"] = pool.Name;
                _logger.LogInformation("Site {SiteName} started (iisexpress.exe PID {ProcessId})", site.Name, launched.ProcessId);
            }
            catch (Exception ex) when (ex is InvalidOperationException || ex is Win32Exception || ex is UnauthorizedAccessException || ex is ArgumentException)
            {
                site.State = ObjectState.Stopped;
                _logger.LogError("Cannot start site {SiteName}: {Error}", site.Name, SecretMasker.Redact(ex));
                throw new COMException($"cannot start site: {SecretMasker.Redact(ex.Message)}");
            }
        }

        internal override void Stop(Site site)
        {
            _logger.LogInformation("Stopping site {SiteName} (ID: {SiteId})", site.Name, site.Id);
            try
            {
                Security.Processes.StopIisExpress(site.FileContext.FileName, site.Id, ForeignProcessConfirmation);
                if (Security.Processes.FindIisExpressProcesses(site.FileContext.FileName, site.Id).Count == 0)
                {
                    site.State = ObjectState.Stopped;
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException || ex is Win32Exception || ex is ArgumentException || ex is System.Management.ManagementException)
            {
                _logger.LogError("Error stopping site {SiteName}: {Error}", site.Name, SecretMasker.Redact(ex));
            }
        }

        internal override void Restart(Site site)
        {
            _logger.LogInformation("Restarting site {SiteName} (ID: {SiteId})", site.Name, site.Id);
            StartInner(site, true);
        }

        internal override IEnumerable<string> GetSchemaFiles()
        {
            var extra = Path.Combine(AppContext.BaseDirectory, "schemas");
            var files = Directory.Exists(extra) ? Directory.GetFiles(extra) : Array.Empty<string>();

            // IMPORTANT: for x64 IIS 7 Express
            var directory = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                    "IIS Express",
                    "config",
                    "schema");
            if (Directory.Exists(directory))
            {
                return Directory.GetFiles(directory).Concat(files);
            }

            // IMPORTANT: for x86 IIS 7 Express
            var x86 = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                "IIS Express",
                "config",
                "schema");
            return Directory.Exists(x86) ? Directory.GetFiles(x86) : base.GetSchemaFiles();
        }
    }
}
