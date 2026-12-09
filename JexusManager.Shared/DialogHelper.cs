// Copyright (c) Lex Li. All rights reserved.
// 
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace JexusManager
{
    using JexusManager.Services;
    using JexusManager.Notifications;
    using Microsoft.Web.Administration;
    using System;
    using System.ComponentModel;
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using System.Runtime.InteropServices;
    using System.Security.Cryptography;
    using System.Security.Cryptography.X509Certificates;
    using System.Windows.Forms;
    using Microsoft.Extensions.Logging;
    using System.Net;
    using System.Collections.Generic;
    using Site = Microsoft.Web.Administration.Site;

    public static class DialogHelper
    {
        private static readonly ILogger _logger = LogHelper.GetLogger("DialogHelper");

        public static string[] Conditions = new[]
                            {
                        "ALL_HTTP",
                        "ALL_RAW",
                        "APPL_MD_PATH",
                        "APPL_PHYSICAL_PATH",
                        "AUTH_PASSWORD",
                        "AUTH_TYPE",
                        "AUTH_USER",
                        "CERT_COOKIE",
                        "CERT_FLAGS",
                        "CERT_ISSUER",
                        "CERT_KEYSIZE",
                        "CERT_SECRETKEYSIZE",
                        "CERT_SERIALNUMBER",
                        "CERT_SERVER_ISSUER",
                        "CERT_SERVER_SUBJECT",
                        "CERT_SUBJECT",
                        "CONTENT_LENGTH",
                        "CONTENT_TYPE",
                        "GATEWAY_INTERFACE",
                        "HTTP_ACCEPT",
                        "HTTP_ACCEPT_ENCODING",
                        "HTTP_ACCEPT_LANGUAGE",
                        "HTTP_CONNECTION",
                        "HTTP_COOKIE",
                        "HTTP_HOST",
                        "HTTP_METHOD",
                        "HTTP_REFERER",
                        "HTTP_URL",
                        "HTTP_USER_AGENT",
                        "HTTP_VERSION",
                        "HTTPS",
                        "HTTPS_KEYSIZE",
                        "HTTPS_SECRETKEYSIZE",
                        "HTTPS_SERVER_ISSUER",
                        "HTTPS_SERVER_SUBJECT",
                        "INSTANCE_ID",
                        "INSTANCE_META_PATH",
                        "LOCAL_ADDR",
                        "LOGON_USER",
                        "PATH_INFO",
                        "PATH_TRANSLATED",
                        "QUERY_STRING",
                        "REMOTE_ADDR",
                        "REMOTE_HOST",
                        "REMOTE_PORT",
                        "REMOTE_USER",
                        "REQUEST_METHOD",
                        "SCRIPT_NAME",
                        "SERVER_NAME",
                        "SERVER_PORT",
                        "SERVER_PORT_SECURE",
                        "SERVER_PROTOCOL",
                        "SERVER_SOFTWARE",
                        "UNMAPPED_REMOTE_USER",
                        "URL"
                            };
        public static void ShowBrowseDialog(TextBox textBox, string executable)
        {
            var fallback = new FolderBrowserDialog { SelectedPath = textBox.Text.ExpandIisExpressEnvironmentVariables(executable) };
            if (fallback.ShowDialog() == DialogResult.Cancel)
            {
                return;
            }

            textBox.Text = fallback.SelectedPath;
        }

        public static void ShowOpenFileDialog(TextBox textBox, string filter, string executable)
        {
            var initial = textBox.Text.ExpandIisExpressEnvironmentVariables(executable);
            string initialDirectory;
            try
            {
                initialDirectory = string.IsNullOrEmpty(initial) ? string.Empty : Path.GetDirectoryName(initial);
            }
            catch (ArgumentException)
            {
                initialDirectory = string.Empty;
            }

            var dialog = new OpenFileDialog
            {
                InitialDirectory = initialDirectory,
                Filter = filter
            };
            try
            {
                if (dialog.ShowDialog() == DialogResult.Cancel)
                {
                    return;
                }
            }
            catch (COMException ex)
            {
                if (ex.StackTrace.Contains("System.Windows.Forms.OpenFileDialog.CreateVistaDialog()"))
                {
                    // IMPORTANT: use a workaround to suppress failure.
                    dialog.AutoUpgradeEnabled = false;
                    if (dialog.ShowDialog() == DialogResult.Cancel)
                    {
                        return;
                    }
                }
            }

            textBox.Text = dialog.FileName;
        }

        public static string ShowSaveFileDialog(TextBox textBox, string filter, string executable)
        {
            var initial = textBox?.Text.ExpandIisExpressEnvironmentVariables(executable);
            string initialDirectory;
            try
            {
                initialDirectory = string.IsNullOrEmpty(initial) ? string.Empty : Path.GetDirectoryName(initial);
            }
            catch (ArgumentException)
            {
                initialDirectory = string.Empty;
            }

            var dialog = new SaveFileDialog
            {
                InitialDirectory = initialDirectory,
                Filter = filter,
                FileName = textBox?.Text
            };
            try
            {
                if (dialog.ShowDialog() == DialogResult.Cancel)
                {
                    return string.Empty;
                }
            }
            catch (COMException ex)
            {
                if (ex.StackTrace.Contains("System.Windows.Forms.SaveFileDialog.CreateVistaDialog()"))
                {
                    // IMPORTANT: use a workaround to suppress failure.
                    dialog.AutoUpgradeEnabled = false;
                    if (dialog.ShowDialog() == DialogResult.Cancel)
                    {
                        return string.Empty;
                    }
                }
            }

            if (textBox != null)
            {
                textBox.Text = dialog.FileName;
            }

            return dialog.FileName;
        }

        public static bool GetImageArchitecture(string filepath)
        {
            // uHost: only an existing local file is read (never a UNC path, which would contact the network), using the
            // PE reader built into .NET instead of the removed TraceEvent dependency.
            var local = UrbiStat.uHost.Security.ShellTarget.RequireLocalFile(UrbiStat.uHost.Security.SecurityContext.Current.Validator, filepath);
            using var stream = new FileStream(local, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var reader = new System.Reflection.PortableExecutable.PEReader(stream);
            var headers = reader.PEHeaders;
            if (headers.CorHeader != null)
            {
                throw new BadImageFormatException(".NET assembly is not supported.");
            }

            return headers.PEHeader == null || headers.PEHeader.Magic != System.Reflection.PortableExecutable.PEMagic.PE32Plus;
        }

        public static void DisplayCertificate(X509Certificate2 x509Certificate2, IntPtr handle)
        {
            if (!Helper.IsRunningOnMono())
            {
                X509Certificate2UI.DisplayCertificate(x509Certificate2, handle);
                return;
            }

            // uHost: Windows only; the Mono fallback (export to a temp file + explorer) is not used.
            X509Certificate2UI.DisplayCertificate(x509Certificate2, handle);
        }

        public static void Explore(string folder)
        {
            try
            {
                // IMPORANT: to avoid jumping to another folder with ".com"
                // More info can be found in https://forums.iis.net/p/1239773/2144186.aspx?
                // uHost: absolute explorer.exe path, never resolved through the current directory or PATH. The folder
                // usually comes from a configuration file (physicalPath): only an existing local directory is passed,
                // never a file (Explorer would run it), a UNC path (SMB/NTLM) or a URL.
                var target = UrbiStat.uHost.Security.ShellTarget.RequireLocalDirectory(UrbiStat.uHost.Security.SecurityContext.Current.Validator, folder);
                Process.Start(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), $"\"{target}\"");
            }
            catch (Exception ex)
            {
                // TODO: use dialog service.
                MessageBox.Show(UrbiStat.uHost.Security.SecretMasker.Redact(ex.Message), "uHost", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        public static void LoadCertificates(ComboBox comboBox, byte[] hash, string store, IConfigurationService service)
        {
            comboBox.Items.Add("No selected");
            comboBox.SelectedIndex = 0;
            if (service == null)
            {
                throw new InvalidOperationException("null service");
            }


            using (X509Store store1 = new X509Store("MY", StoreLocation.LocalMachine))
            {
                try
                {
                    store1.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                    foreach (var certificate in store1.Certificates)
                    {
                        var index = comboBox.Items.Add(new CertificateInfo(certificate, store1.Name));
                        if (hash != null &&
                            hash.SequenceEqual(certificate.GetCertHash()) &&
                            store1.Name == store)
                        {
                            comboBox.SelectedIndex = index;
                        }
                    }

                    store1.Close();
                }
                catch (CryptographicException ex)
                {
                    if (ex.HResult != Microsoft.Web.Administration.NativeMethods.NonExistingStore)
                    {
                        _logger.LogWarning(ex, "Error accessing MY certificate store. HResult: {HResult}", ex.HResult);
                        throw;
                    }
                }
            }

            if (Environment.OSVersion.Version < Version.Parse("6.2"))
            {
                // IMPORTANT: WebHosting store is available since Windows 8.
                return;
            }

            using X509Store store2 = new X509Store("WebHosting", StoreLocation.LocalMachine);
            try
            {
                store2.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                foreach (var certificate1 in store2.Certificates)
                {
                    var index1 = comboBox.Items.Add(new CertificateInfo(certificate1, store2.Name));
                    if (hash != null &&
                        hash.SequenceEqual(certificate1.GetCertHash()) &&
                        store2.Name == store)
                    {
                        comboBox.SelectedIndex = index1;
                    }
                }

                store2.Close();
            }
            catch (CryptographicException ex)
            {
                if (ex.HResult != Microsoft.Web.Administration.NativeMethods.NonExistingStore)
                {
                    _logger.LogWarning(ex, "Error accessing WebHosting certificate store. HResult: {HResult}", ex.HResult);
                    throw;
                }
            }
        }

        public static void LoadAddresses(ComboBox cbAddress)
        {
            const string DefaultBinding = "All Unassigned";
            cbAddress.Items.Add(DefaultBinding);
            foreach (
                IPAddress address in
                    Dns.GetHostEntry(string.Empty).AddressList.Where(address => !address.IsIPv6LinkLocal))
            {
                cbAddress.Items.Add(address);
            }

            cbAddress.Text = DefaultBinding;
        }

        public static string GetTempFileName()
        {
            return GetSpecialFolder("temp", "temp");
        }

        private static string GetSpecialFolder(string name, string file)
        {
            // uHost: all private data lives in %LOCALAPPDATA%\UrbiStat\uHost with an owner-only ACL
            // (upstream used Documents\Jexus Manager, which is often synchronized to the cloud).
            var result = Path.Combine(UrbiStat.uHost.Security.SecurityContext.Current.Paths.DataDirectory, name);
            try
            {
                UrbiStat.uHost.Security.SecureDirectory.EnsurePrivate(UrbiStat.uHost.Security.SecurityContext.Current.Paths.DataDirectory);
                UrbiStat.uHost.Security.SecureDirectory.EnsurePrivate(result);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                // uHost: fail closed. A private folder that cannot be created or secured is never used.
                _logger.LogError(ex, "Error creating directory {Path}", result);
                throw;
            }

            return Path.Combine(result, file);
        }

        public static string GetPrivateKeyFile(string file)
        {
            return GetSpecialFolder("PrivateKey", $"{file.Replace('*', '_')}.txt");
        }

        public static string ListIisExpress => GetSpecialFolder("lists", "iisExpressList");

        public static string DebugLog => GetSpecialFolder("crash", "debug.txt");

        /// <summary>
        /// Opens a URL in the default browser.
        /// </summary>
        /// <remarks>
        /// uHost: only http/https; loopback URLs (the sites being developed) are always allowed, external links only
        /// when the policy allows them. The upstream JEXUSMANAGER_BROWSER environment variable (which let any
        /// environment value choose the executable to launch) is no longer honored.
        /// </remarks>
        public static void ProcessStart(string url)
        {
            var security = UrbiStat.uHost.Security.SecurityContext.Current;
            if (!security.Network.CanOpenInBrowser(url, out var reason))
            {
                try
                {
                    Clipboard.SetText(url);
                    reason += " The address has been copied to the clipboard.";
                }
                catch (ExternalException)
                {
                }

                MessageBox.Show($"{reason}{Environment.NewLine}{Environment.NewLine}{url}", "uHost", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            try
            {
                using var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = new Uri(url).AbsoluteUri,
                        UseShellExecute = true
                    }
                };
                process.Start();
            }
            catch (Win32Exception ex)
            {
                _logger.LogWarning("Cannot open browser: {Error}", ex.Message);
            }
        }

        public static void BrowseFile(string file)
        {
            var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            if (File.Exists(path))
            {
                try
                {
                    var target = UrbiStat.uHost.Security.ShellTarget.RequireLocalFile(UrbiStat.uHost.Security.SecurityContext.Current.Validator, file);
                    Process.Start(path, $"/select,\"{target}\"");
                }
                catch (ArgumentException ex)
                {
                    MessageBox.Show(UrbiStat.uHost.Security.SecretMasker.Redact(ex.Message), "uHost", MessageBoxButtons.OK, MessageBoxIcon.Error);
                }

                return;
            }

            _logger.LogWarning("Windows Explorer not found at {Path}", path);
        }

        /// <summary>Shows the shell "Properties" sheet of a local folder taken from the configuration (validated).</summary>
        public static void ShowProperties(string folder)
        {
            try
            {
                var target = UrbiStat.uHost.Security.ShellTarget.RequireLocalDirectory(UrbiStat.uHost.Security.SecurityContext.Current.Validator, folder);
                Microsoft.Web.Administration.NativeMethods.ShowFileProperties(target);
            }
            catch (ArgumentException ex)
            {
                MessageBox.Show(UrbiStat.uHost.Security.SecretMasker.Redact(ex.Message), "uHost", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        public static void SiteStart(Site site, IMainForm form)
        {
            site.Start();
            if (site.Server.Mode == WorkingMode.IisExpress)
            {
                var pid = site.Applications[0].GetPool()?.WorkerProcesses[0]?.ProcessId;
                MessageBoxShow($"Worker process {pid} has been started for {site.Name}.", form);
            }
        }

        internal static void SiteRestart(Site site, IMainForm form)
        {
            site.Restart();
            if (site.Server.Mode == WorkingMode.IisExpress)
            {
                var pid = site.Applications[0].GetPool()?.WorkerProcesses[0]?.ProcessId;
                MessageBoxShow($"Worker process {pid} has been started for {site.Name}.", form);
            }
        }

        public static void MessageBoxShow(string message, IMainForm form, bool error = false)
        {
            // Get the active form to show notification on
            Form activeForm = (Form)form;
            if (activeForm == null)
            {
                // Fall back to creating a simple message box if no active form
                MessageBox.Show(message, "uHost", MessageBoxButtons.OK,
                    error ? MessageBoxIcon.Error : MessageBoxIcon.Information);
                return;
            }

            // Create notification manager for the active form
            var notificationManager = NotificationManager.GetInstance(activeForm,
                NotificationManager.NotificationPosition.BottomCenter);

            // Determine notification type based on error flag
            var notificationType = error
                ? NotificationControl.NotificationType.Error
                : NotificationControl.NotificationType.Info;

            // Show the notification
            notificationManager.Show(
                title: "uHost",
                message: message,
                type: notificationType,
                displayDuration: 10000, // 10 seconds, matching previous implementation
                fadeDuration: 500);
        }

        public static void HandleGrouping(ListView listView1, string selectedGroup, Func<ListViewItem, string, string> GetGroupKey)
        {
            // Clear existing groups and items
            listView1.Groups.Clear();
            foreach (ListViewItem item in listView1.Items)
            {
                item.Group = null;
            }

            if (selectedGroup == "No Grouping")
            {
                // No grouping, return
                return;
            }

            // Create groups based on the selected option
            Dictionary<string, ListViewGroup> groups = new Dictionary<string, ListViewGroup>();
            foreach (ListViewItem item in listView1.Items)
            {
                string groupKey = GetGroupKey(item, selectedGroup);
                if (string.IsNullOrWhiteSpace(groupKey))
                {
                    groupKey = "Other";
                }

                if (!groups.ContainsKey(groupKey))
                {
                    // Create a new group if it doesn't exist
                    ListViewGroup group = new ListViewGroup(groupKey, groupKey);
                    groups[groupKey] = group;
                    listView1.Groups.Add(group);
                }

                // Assign the item to the appropriate group
                item.Group = groups[groupKey];
            }
        }
    }
}
