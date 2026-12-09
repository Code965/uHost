// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System;
    using System.Collections.Generic;
    using System.Drawing;
    using System.Globalization;
    using System.IO;
    using System.Linq;
    using System.Reflection;
    using System.Text;
    using System.Windows.Forms;
    using UrbiStat.uHost.Security;

    /// <summary>
    /// Security Center: protection status (application vs operating system, never claiming more than is enforced),
    /// authorized/denied paths with revoke, the security log with search/export, and configuration backups
    /// (compare, restore, manual snapshot, controlled deletion).
    /// </summary>
    internal sealed class SecurityCenterForm : Form
    {
        private readonly SecurityContext _security = SecurityContext.Current;
        private readonly TabControl _tabs = new TabControl { Dock = DockStyle.Fill };
        private readonly ListView _status = CreateList("Area", "State", "Layer", "Detail");
        private readonly ListView _rules = CreateList("Path", "Scope", "Permission", "Source", "Project", "Expires");
        private readonly ListView _audit = CreateList("Time (local)", "Severity", "Event", "Outcome", "Resource", "Reason");
        private readonly ListView _backups = CreateList("Time (local)", "File", "Operation", "Project", "Type", "SHA-256");
        private readonly ListView _components = CreateList("Component", "Version", "Location");
        private readonly TextBox _auditFilter = new TextBox { Width = 260, PlaceholderText = "Search (event, resource, reason)" };
        private readonly CheckBox _onlyDenied = new CheckBox { Text = "Only denied", AutoSize = true };
        private readonly Label _lastDenied = new Label { AutoSize = true, ForeColor = Color.DarkRed, Padding = new Padding(4) };

        private SecurityCenterForm(Page page)
        {
            Text = $"{UHostBrand.ProductName} - Security Center";
            StartPosition = FormStartPosition.CenterParent;
            AutoScaleMode = AutoScaleMode.Dpi;
            Size = new Size(1100, 640);
            MinimumSize = new Size(800, 450);
            KeyPreview = true;
            KeyDown += (_, e) =>
            {
                if (e.KeyCode == Keys.F5)
                {
                    RefreshAll();
                }
            };

            _tabs.TabPages.Add(BuildStatusPage());
            _tabs.TabPages.Add(BuildRulesPage());
            _tabs.TabPages.Add(BuildAuditPage());
            _tabs.TabPages.Add(BuildBackupsPage());
            _tabs.TabPages.Add(BuildComponentsPage());
            Controls.Add(_tabs);
            _tabs.SelectedIndex = (int)page;
            RefreshAll();
        }

        public enum Page
        {
            Status = 0,
            Rules = 1,
            Audit = 2,
            Backups = 3,
        }

        public static void Show(IWin32Window owner, Page page)
        {
            using var form = new SecurityCenterForm(page);
            form.ShowDialog(owner);
        }

        private static ListView CreateList(params string[] columns)
        {
            var list = new ListView { View = View.Details, FullRowSelect = true, Dock = DockStyle.Fill, HideSelection = false, MultiSelect = false };
            foreach (var column in columns)
            {
                list.Columns.Add(column, column is "Detail" or "Reason" or "Resource" or "Path" or "Location" ? 360 : 130);
            }

            return list;
        }

        private static FlowLayoutPanel Toolbar(params Control[] controls)
        {
            var panel = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(4) };
            panel.Controls.AddRange(controls);
            return panel;
        }

        private static Button Button(string text, EventHandler handler)
        {
            var button = new Button { Text = text, AutoSize = true };
            button.Click += handler;
            return button;
        }

        private TabPage BuildStatusPage()
        {
            var page = new TabPage("Status");
            var legend = new Label
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                Padding = new Padding(6),
                Text = "Active = enforced now. Application = enforced by uHost code (not a sandbox). OperatingSystem = enforced by Windows. " +
                       "Not configured = not provided by this release; see WINDOWS_ISOLATION.md.",
            };
            page.Controls.Add(_status);
            page.Controls.Add(_lastDenied);
            page.Controls.Add(Toolbar(Button("&Refresh (F5)", (_, _) => RefreshAll()), Button("Reload &policy", (_, _) => { _security.Reload(); RefreshAll(); })));
            page.Controls.Add(legend);
            return page;
        }

        private TabPage BuildRulesPage()
        {
            var page = new TabPage("Authorized paths");
            page.Controls.Add(_rules);
            page.Controls.Add(Toolbar(
                Button("&Add project folder (read only)...", (_, _) => AddRule(FilePermission.ReadOnly)),
                Button("Add project folder (read/&write)...", (_, _) => AddRule(FilePermission.ReadWrite)),
                Button("Re&voke selected", (_, _) => RevokeSelected()),
                Button("&Validate rules", (_, _) => ValidateRules())));
            return page;
        }

        private TabPage BuildAuditPage()
        {
            var page = new TabPage("Security log");
            _auditFilter.TextChanged += (_, _) => LoadAudit();
            _onlyDenied.CheckedChanged += (_, _) => LoadAudit();
            page.Controls.Add(_audit);
            page.Controls.Add(Toolbar(_auditFilter, _onlyDenied, Button("E&xport (masked)...", (_, _) => ExportAudit()), Button("Open log &folder", (_, _) => DialogHelper.Explore(_security.Paths.LogDirectory))));
            return page;
        }

        private TabPage BuildBackupsPage()
        {
            var page = new TabPage("Backups");
            page.Controls.Add(_backups);
            page.Controls.Add(Toolbar(
                Button("&Compare with current...", (_, _) => CompareBackup()),
                Button("&Restore selected...", (_, _) => RestoreBackup()),
                Button("Manual &snapshot of a file...", (_, _) => Snapshot()),
                Button("&Delete selected...", (_, _) => DeleteBackup())));
            return page;
        }

        private TabPage BuildComponentsPage()
        {
            var page = new TabPage("Components");
            page.Controls.Add(_components);
            return page;
        }

        private void RefreshAll()
        {
            _status.BeginUpdate();
            _status.Items.Clear();
            foreach (var item in SecurityStatus.Build(_security))
            {
                var row = new ListViewItem(new[] { item.Area, item.State.ToString(), item.Layer.ToString(), item.Detail });
                row.ForeColor = item.State switch
                {
                    ProtectionState.Active => Color.DarkGreen,
                    ProtectionState.Warning => Color.DarkOrange,
                    ProtectionState.Disabled => Color.DarkRed,
                    _ => SystemColors.GrayText,
                };
                _status.Items.Add(row);
            }

            _status.EndUpdate();
            var last = _security.Audit.LastDenied;
            _lastDenied.Text = last == null ? "No access denied in this session." : $"Last denied: {last.TimestampUtc.ToLocalTime():G} - {last.Operation} - {last.Resource} - {last.Reason}";

            _rules.BeginUpdate();
            _rules.Items.Clear();
            foreach (var rule in _security.AllAllowRules())
            {
                _rules.Items.Add(new ListViewItem(new[]
                {
                    rule.CanonicalPath,
                    rule.IsFile ? "File" : rule.Recursive ? "Folder + subfolders" : "Folder",
                    FilePermissionParser.Describe(rule.Permission),
                    rule.Source.ToString(),
                    rule.Project ?? string.Empty,
                    rule.ExpiresUtc?.ToLocalTime().ToString("G", CultureInfo.CurrentCulture) ?? string.Empty,
                }) { Tag = rule });
            }

            foreach (var rule in _security.Settings.DeniedPaths)
            {
                _rules.Items.Add(new ListViewItem(new[] { rule.CanonicalPath, "DENY (recursive)", "None", rule.Source.ToString(), rule.Project ?? string.Empty, string.Empty })
                {
                    Tag = rule,
                    ForeColor = Color.DarkRed,
                });
            }

            _rules.EndUpdate();
            LoadAudit();
            LoadBackups();
            LoadComponents();
        }

        private void LoadAudit()
        {
            var filter = _auditFilter.Text.Trim();
            var onlyDenied = _onlyDenied.Checked;
            var events = _security.Audit.Query(e =>
                (!onlyDenied || e.Outcome == AuditOutcome.Denied) &&
                (filter.Length == 0 ||
                 e.EventType.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                 (e.Resource?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false) ||
                 (e.Reason?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false)), 2000);
            _audit.BeginUpdate();
            _audit.Items.Clear();
            foreach (var e in events)
            {
                _audit.Items.Add(new ListViewItem(new[] { e.TimestampUtc.ToLocalTime().ToString("G", CultureInfo.CurrentCulture), e.Severity.ToString(), e.EventType, e.Outcome.ToString(), e.Resource ?? string.Empty, e.Reason ?? string.Empty })
                {
                    ForeColor = e.Outcome == AuditOutcome.Denied ? Color.DarkRed : SystemColors.WindowText,
                });
            }

            _audit.EndUpdate();
        }

        private void LoadBackups()
        {
            _backups.BeginUpdate();
            _backups.Items.Clear();
            foreach (var entry in _security.Backups.List())
            {
                _backups.Items.Add(new ListViewItem(new[]
                {
                    entry.TimestampUtc.ToLocalTime().ToString("G", CultureInfo.CurrentCulture),
                    entry.OriginalPath,
                    entry.Operation,
                    entry.Project ?? string.Empty,
                    (entry.Manual ? "Manual" : "Automatic") + (entry.Encrypted ? ", encrypted" : string.Empty),
                    entry.Sha256,
                }) { Tag = entry });
            }

            _backups.EndUpdate();
        }

        private void LoadComponents()
        {
            _components.BeginUpdate();
            _components.Items.Clear();
            _components.Items.Add(new ListViewItem(new[] { UHostBrand.WindowTitle, UHostBrand.Version, AppContext.BaseDirectory }));
            _components.Items.Add(new ListViewItem(new[] { ".NET runtime", Environment.Version.ToString(), System.Runtime.InteropServices.RuntimeEnvironment.GetRuntimeDirectory() }));
            foreach (var assembly in AppDomain.CurrentDomain.GetAssemblies().Where(a => !a.IsDynamic).OrderBy(a => a.GetName().Name, StringComparer.OrdinalIgnoreCase))
            {
                var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? assembly.GetName().Version?.ToString() ?? string.Empty;
                _components.Items.Add(new ListViewItem(new[] { assembly.GetName().Name ?? string.Empty, version, assembly.Location }));
            }

            _components.EndUpdate();
        }

        private void AddRule(FilePermission permission)
        {
            using var dialog = new FolderBrowserDialog { Description = "Select a single project or configuration folder (subfolders are not included)." };
            if (dialog.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            var project = Path.GetFileName(dialog.SelectedPath);
            var recursive = MessageBox.Show(this, "Also authorize all subfolders (recursive)?\n\nChoose No unless the project really needs it.", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            var refusal = _security.Permissions.Grant(dialog.SelectedPath, permission, isFile: false, recursive, persistent: true, project, "Added in Security Center");
            if (refusal != null)
            {
                MessageBox.Show(this, refusal, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }

            RefreshAll();
        }

        private void RevokeSelected()
        {
            if (_rules.SelectedItems.Count == 0 || _rules.SelectedItems[0].Tag is not PathRule rule)
            {
                return;
            }

            if (rule.Source is RuleSource.BuiltIn or RuleSource.Enterprise)
            {
                MessageBox.Show(this, $"{rule.Source} rules are managed by uHost/IT and cannot be revoked here.", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            if (MessageBox.Show(this, $"Revoke access to\n{rule.CanonicalPath}?", Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) == DialogResult.Yes)
            {
                _security.Permissions.Revoke(rule);
                RefreshAll();
            }
        }

        private void ValidateRules()
        {
            var issues = _security.Permissions.ValidateRules();
            MessageBox.Show(this, issues.Count == 0 ? "No problems found in the configured rules." : string.Join(Environment.NewLine, issues), Text, MessageBoxButtons.OK,
                issues.Count == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }

        private void ExportAudit()
        {
            using var dialog = new SaveFileDialog { Filter = "JSON lines (*.jsonl)|*.jsonl", FileName = $"uhost-audit-{DateTime.Now:yyyyMMdd}.jsonl" };
            if (dialog.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            var count = _security.Audit.Export(dialog.FileName);
            _security.Audit.Write("Audit.Exported", AuditSeverity.Information, "Export security log", AuditOutcome.Success, dialog.FileName, $"{count} events");
            MessageBox.Show(this, $"{count} masked events exported.", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private BackupEntry SelectedBackup() => _backups.SelectedItems.Count == 0 ? null : _backups.SelectedItems[0].Tag as BackupEntry;

        private void CompareBackup()
        {
            var entry = SelectedBackup();
            if (entry == null)
            {
                return;
            }

            try
            {
                var before = Encoding.UTF8.GetString(_security.Backups.ReadContent(entry));
                var current = _security.Files.ReadAllText(entry.OriginalPath, new FileOperationContext { Operation = "Compare backup", Project = entry.Project });
                var diff = BackupManager.Diff(before, current).Where(l => !l.StartsWith("  ", StringComparison.Ordinal)).ToList();
                using var viewer = new Form { Text = $"Backup {entry.Id} vs current - {entry.OriginalPath}", Size = new Size(900, 600), StartPosition = FormStartPosition.CenterParent };
                viewer.Controls.Add(new TextBox
                {
                    Multiline = true,
                    ReadOnly = true,
                    ScrollBars = ScrollBars.Both,
                    WordWrap = false,
                    Dock = DockStyle.Fill,
                    Font = new Font(FontFamily.GenericMonospace, 9),
                    Text = diff.Count == 0 ? "No differences." : "- = only in backup, + = only in current file\r\n\r\n" + string.Join("\r\n", diff),
                });
                viewer.ShowDialog(this);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is InvalidDataException || ex is System.Security.Cryptography.CryptographicException)
            {
                MessageBox.Show(this, SecretMasker.Redact(ex.Message), Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void RestoreBackup()
        {
            var entry = SelectedBackup();
            if (entry == null)
            {
                return;
            }

            if (MessageBox.Show(this, $"Restore\n{entry.OriginalPath}\nto the version of {entry.TimestampUtc.ToLocalTime():G}?\n\nThe current content is backed up first. Restart IIS Express sites that use this file afterwards.",
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            {
                return;
            }

            try
            {
                _security.Files.Restore(entry);
                MessageBox.Show(this, "Configuration restored.", Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is InvalidDataException || ex is System.Security.Cryptography.CryptographicException)
            {
                MessageBox.Show(this, SecretMasker.Redact(ex.Message), Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }

            RefreshAll();
        }

        private void Snapshot()
        {
            using var dialog = new OpenFileDialog { Filter = "Configuration files (*.config)|*.config|All files (*.*)|*.*" };
            if (dialog.ShowDialog(this) != DialogResult.OK)
            {
                return;
            }

            try
            {
                var content = _security.Files.ReadAllBytes(dialog.FileName, new FileOperationContext { Operation = "Manual snapshot" });
                _security.Backups.Backup(Path.GetFullPath(dialog.FileName), content, "Manual snapshot", project: null, manual: true);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                MessageBox.Show(this, SecretMasker.Redact(ex.Message), Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }

            RefreshAll();
        }

        private void DeleteBackup()
        {
            var entry = SelectedBackup();
            if (entry == null)
            {
                return;
            }

            if (MessageBox.Show(this, $"Permanently delete the backup of {entry.TimestampUtc.ToLocalTime():G} for\n{entry.OriginalPath}?\n\nThis cannot be undone.",
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes)
            {
                _security.Backups.Delete(entry);
                RefreshAll();
            }
        }
    }
}
