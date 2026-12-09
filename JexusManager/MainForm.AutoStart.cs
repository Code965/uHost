// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.
//
// "Start sites at sign-in" (UHostAutoStart / UHostAppContext): File menu switch, per-site "Start Automatically"
// switch in the site menu, hide-to-tray on close while the option is on.

namespace JexusManager
{
    using System;
    using System.Linq;
    using System.Windows.Forms;
    using JexusManager.Tree;
    using Microsoft.Extensions.Logging;
    using UrbiStat.uHost.Security;

    public sealed partial class MainForm
    {
        private bool _exitRequested;
        private ToolStripMenuItem _autoStartMenu;
        private ToolStripMenuItem _siteAutoStartMenu;

        /// <summary>When it returns true, closing the window hides it (uHost keeps running in the notification area).</summary>
        [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
        internal Func<bool> HideOnClose { get; set; }

        internal event EventHandler AutoStartChanged;

        /// <summary>Real exit (tray menu, File &gt; Exit): asks about running sites as before, then quits.</summary>
        internal void ExitApplication()
        {
            _exitRequested = true;
            if (!Visible)
            {
                Show();
            }

            Close();
            if (!IsDisposed && Visible)
            {
                _exitRequested = false; // cancelled by the user (e.g. unsaved connections)
            }
        }

        internal void RefreshSiteStates()
        {
            try
            {
                RefreshSelectedNode();
            }
            catch (Exception ex) when (ex is InvalidOperationException || ex is System.Runtime.InteropServices.COMException)
            {
                LogHelper.GetLogger<MainForm>().LogWarning("Refresh after auto start failed: {Error}", SecretMasker.Redact(ex.Message));
            }
        }

        /// <summary>Returns true when the close must only hide the window.</summary>
        private bool HideInsteadOfClose(FormClosingEventArgs e)
        {
            if (_exitRequested || e.CloseReason != CloseReason.UserClosing || HideOnClose == null || !HideOnClose())
            {
                return false;
            }

            e.Cancel = true;
            Hide();
            return true;
        }

        private void AttachAutoStartMenus()
        {
            _autoStartMenu = new ToolStripMenuItem("Start sites at sign-in")
            {
                CheckOnClick = false,
                ToolTipText = "Start uHost in the notification area when you sign in to Windows and start every site marked \"Start automatically\". The sites keep running when the window is closed.",
            };
            _autoStartMenu.Click += (_, _) => ToggleAutoStart();
            var index = fileToolStripMenuItem.DropDownItems.IndexOf(toolStripMenuItem21);
            fileToolStripMenuItem.DropDownItems.Insert(Math.Max(0, index), _autoStartMenu);
            fileToolStripMenuItem.DropDownOpening += (_, _) => _autoStartMenu.Checked = UHostAutoStart.IsEnabled;

            _siteAutoStartMenu = new ToolStripMenuItem("Start automatically")
            {
                ToolTipText = "Start this site when uHost starts at sign-in (IIS \"serverAutoStart\").",
            };
            _siteAutoStartMenu.Click += (_, _) => ToggleSiteAutoStart();
            var manage = manageWebsiteToolStripMenuItem.DropDownItems;
            manage.Insert(manage.IndexOf(toolStripMenuItem26), _siteAutoStartMenu);
            manageWebsiteToolStripMenuItem.DropDownOpening += (_, _) =>
            {
                var site = (treeView1.SelectedNode as SiteTreeNode)?.Site;
                _siteAutoStartMenu.Enabled = site != null;
                _siteAutoStartMenu.Checked = site?.ServerAutoStart ?? false;
            };
        }

        private void ToggleAutoStart()
        {
            try
            {
                if (UHostAutoStart.IsEnabled)
                {
                    UHostAutoStart.SetEnabled(false);
                    UIService.ShowMessage(
                        "uHost will no longer start at sign-in. Closing the window now exits uHost and stops the sites it started.",
                        Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                else
                {
                    var confirm = UIService.ShowMessage(
                        "uHost will start in the notification area when you sign in to Windows and start every site marked \"Start automatically\" " +
                        "(all sites by default; change it in the site menu: Manage Website > Start automatically).\n\n" +
                        "Closing the window will keep uHost and the sites running; use File > Exit or the tray icon to quit.\n\n" +
                        "Command registered for your account only (HKCU Run):\n" + UHostAutoStart.Command,
                        Text, MessageBoxButtons.OKCancel, MessageBoxIcon.Question);
                    if (confirm != DialogResult.OK)
                    {
                        return;
                    }

                    UHostAutoStart.SetEnabled(true);
                    OfferToDisableLegacyShortcuts();
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException || ex is UnauthorizedAccessException || ex is System.Security.SecurityException || ex is System.IO.IOException)
            {
                UIService.ShowMessage("Cannot change the start at sign-in setting: " + SecretMasker.Redact(ex.Message), Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
            }

            AutoStartChanged?.Invoke(this, EventArgs.Empty);
        }

        private void OfferToDisableLegacyShortcuts()
        {
            var shortcuts = UHostAutoStart.LegacyStartupShortcuts();
            if (shortcuts.Count == 0)
            {
                return;
            }

            var names = string.Join("\n", shortcuts.Select(System.IO.Path.GetFileName));
            var answer = UIService.ShowMessage(
                "These Startup shortcuts start IIS Express directly, outside uHost, and would compete with uHost for the same ports:\n\n" +
                names + "\n\nMove them to uHost's private folder (they can be moved back at any time)?",
                Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer == DialogResult.Yes)
            {
                var backup = UHostAutoStart.DisableLegacyStartupShortcuts();
                UIService.ShowMessage("Shortcuts moved to:\n" + backup, Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void ToggleSiteAutoStart()
        {
            if (!(treeView1.SelectedNode is SiteTreeNode node))
            {
                return;
            }

            node.Site.ServerAutoStart = !node.Site.ServerAutoStart;
            node.ServerManager.CommitChanges();
        }
    }
}
