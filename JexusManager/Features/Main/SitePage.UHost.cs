// Copyright (c) 2026 uHost contributors.
//
// uHost redesign of the site page (docs/design/uhost-redesign): site header card, feature tiles, Actions panel.
// The original controls stay in place: the action tool strip and its context menu are still filled by Tasks.Fill,
// and every button of the new panel invokes the corresponding original item (PerformClick), so commands, enabled
// state and error handling are exactly the ones uHost already had. The old list view stays populated but hidden.

namespace JexusManager.Features.Main
{
    using System;
    using System.Collections.Generic;
    using System.Drawing;
    using System.Linq;
    using System.Windows.Forms;

    using JexusManager.Services;
    using Microsoft.Web.Administration;
    using Microsoft.Web.Management.Client;
    using UrbiStat.uHost.Ui;

    internal partial class SitePage
    {
        private Panel _uhostScroll;
        private SiteHeaderCard _uhostHeader;
        private FeaturesView _uhostFeatures;
        private ActionsPanel _uhostActions;

        private int D(int value) => LogicalToDeviceUnits(value);

        private void BuildUHostView()
        {
            // Center: scrollable column with the site card and the features.
            _uhostHeader = new SiteHeaderCard();
            _uhostHeader.BrowseClicked += (s, e) => InvokeOriginal(item => item.Text.StartsWith("Browse ", StringComparison.Ordinal));
            _uhostHeader.RestartClicked += (s, e) => InvokeOriginal(item => item.Text == "Restart");
            _uhostHeader.MoreClicked += (s, e) =>
            {
                var button = (Control)s;
                cmsActionPanel.Show(button, new Point(0, button.Height));
            };

            _uhostFeatures = new FeaturesView();
            _uhostFeatures.FeatureOpened += (s, page) =>
            {
                var service = (IConfigurationService)GetService(typeof(IConfigurationService));
                service.Form.LoadPage(new ModulePageInfoListViewItem((ModulePageInfo)page).Page); // same as the original list double-click
            };
            _uhostFeatures.VisibleCountChanged += (s, e) => PublishStatus();

            _uhostScroll = new Panel
            {
                Dock = DockStyle.Fill,
                AutoScroll = true,
                BackColor = UHostTheme.BgApp,
                Padding = new Padding(D(28), D(28), D(28), D(28)),
                Tag = UHostTheme.NoThemeTag,
            };
            // Vertical scrolling only: the column always fits the width.
            _uhostScroll.AutoScroll = false;
            _uhostScroll.HorizontalScroll.Maximum = 0;
            _uhostScroll.HorizontalScroll.Enabled = false;
            _uhostScroll.HorizontalScroll.Visible = false;
            _uhostScroll.AutoScroll = true;
            _uhostScroll.Controls.Add(_uhostFeatures);
            _uhostScroll.Controls.Add(_uhostHeader);
            _uhostScroll.Resize += (s, e) => LayoutUHostColumn();
            _uhostFeatures.Resize += (s, e) => LayoutUHostColumn();
            _uhostHeader.Resize += (s, e) => LayoutUHostColumn();

            txtTitle.Visible = false;
            pictureBox1.Visible = false;
            panel2.Visible = false; // original feature list (kept, populated, hidden)
            splitContainer1.Panel1.Controls.Add(_uhostScroll);
            splitContainer1.Panel1.BackColor = UHostTheme.BgApp;

            // Right: Actions panel built from the original action tool strip.
            _uhostActions = new ActionsPanel { Dock = DockStyle.Fill };
            tableLayoutPanel1.Visible = false; // original action tool strip (kept, filled, hidden)
            splitContainer1.Panel2.Controls.Add(_uhostActions);
            splitContainer1.Panel2.BackColor = UHostTheme.BgPanel;
            splitContainer1.FixedPanel = FixedPanel.Panel2;
            splitContainer1.SplitterWidth = 1;
            splitContainer1.BackColor = UHostTheme.Border;
            splitContainer1.SizeChanged += (s, e) => KeepActionsWidth();
            ParentChanged += (s, e) =>
            {
                if (Parent != null)
                {
                    PublishStatus();
                }
            };
        }

        private void KeepActionsWidth()
        {
            int width = D(UHostTheme.ActionsPanelWidth);
            int distance = splitContainer1.Width - width - splitContainer1.SplitterWidth;
            if (distance > splitContainer1.Panel1MinSize && splitContainer1.SplitterDistance != distance)
            {
                splitContainer1.SplitterDistance = distance;
            }
        }

        private void LayoutUHostColumn()
        {
            if (_uhostScroll == null)
            {
                return;
            }

            // Width without the vertical scroll bar, so the column never needs a horizontal one.
            int width = _uhostScroll.Width - _uhostScroll.Padding.Horizontal - SystemInformation.VerticalScrollBarWidth;
            int x = _uhostScroll.Padding.Left + _uhostScroll.AutoScrollPosition.X;
            int y = _uhostScroll.Padding.Top + _uhostScroll.AutoScrollPosition.Y;
            _uhostHeader.SetBounds(x, y, width, _uhostHeader.MeasureHeight());
            _uhostFeatures.SetBounds(x, _uhostHeader.Bottom + D(32), width, _uhostFeatures.Height);
            _uhostScroll.AutoScrollMinSize = new Size(0, _uhostHeader.Height + D(32) + _uhostFeatures.Height + _uhostScroll.Padding.Vertical);
        }

        /// <summary>Feature tiles from the same page list the original list view shows (each page once).</summary>
        private void FillUHostFeatures()
        {
            var service = (IControlPanel)GetService(typeof(IControlPanel));
            var pages = new List<(object, string, string)>();
            for (int index = 0; index < service.Pages.Count; index++)
            {
                var info = service.Pages[index];
                pages.Add((info, info.Title, info.Description));
            }

            _uhostFeatures.SetFeatures(pages);
            LayoutUHostColumn();
        }

        /// <summary>Clicks the original Actions item that matches (same handler, same checks as before).</summary>
        private void InvokeOriginal(Func<ToolStripItem, bool> match)
        {
            var item = tsActionPanel.Items.OfType<ToolStripButton>().FirstOrDefault(i => match(i));
            if (item != null && item.Enabled)
            {
                item.PerformClick();
            }
        }

        private static string ActionIcon(string text)
        {
            var t = text.TrimEnd('.', ' ');
            switch (t)
            {
                case "Explore": return "actions/explore";
                case "Edit Permissions": return "actions/edit-permissions";
                case "Bindings": return "actions/bindings";
                case "Basic Settings": return "actions/basic-settings";
                case "Advanced Settings": return "actions/basic-settings";
                case "View Applications": return "actions/view-applications";
                case "View Virtual Directories": return "actions/view-virtual-directories";
                case "Failed Request Tracing": return "actions/failed-request-tracing";
                case "Limits": return "actions/limits";
                case "Binding Diagnostics": return "actions/bindings";
                case "ASP.NET Core Diagnostics": return "actions/diagnostics";
                case "Project Diagnostics": return "actions/project-diagnostics";
                case "Help": return "actions/help";
                case "Restart": return "actions/restart";
                case "Start": return "actions/start";
                case "Stop": return "actions/stop";
                default: return t.StartsWith("Browse", StringComparison.Ordinal) ? "actions/browse" : "actions/chevron-right";
            }
        }

        /// <summary>Rebuilds header and Actions from the freshly filled original tool strip (called after Tasks.Fill).</summary>
        private void UpdateUHostView()
        {
            if (_uhostActions == null)
            {
                return;
            }

            // Original commands, in order, each text once (the original strip may list a command twice).
            var commands = new List<ActionCommand>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in tsActionPanel.Items.OfType<ToolStripButton>())
            {
                if (string.IsNullOrEmpty(item.Text) || !seen.Add(item.Text))
                {
                    continue;
                }

                var original = item;
                commands.Add(new ActionCommand(item.Text, ActionIcon(item.Text), item.Enabled, () =>
                {
                    if (original.Enabled)
                    {
                        original.PerformClick();
                    }
                }));
            }

            ActionCommand Take(string text)
            {
                var found = commands.FirstOrDefault(c => c.Text == text);
                if (found != null)
                {
                    commands.Remove(found);
                }

                return found;
            }

            List<ActionCommand> TakeAll(Func<ActionCommand, bool> match)
            {
                var found = commands.Where(match).ToList();
                foreach (var c in found)
                {
                    commands.Remove(c);
                }

                return found;
            }

            // 1. Manage website card.
            var restart = Take("Restart");
            var start = Take("Start");
            var stop = Take("Stop");
            var buttons = new List<ManageButton>();
            if (restart != null)
            {
                buttons.Add(new ManageButton(restart, UHostTheme.Accent));
            }

            if (start != null)
            {
                buttons.Add(new ManageButton(start, UHostTheme.Success));
            }

            if (stop != null)
            {
                buttons.Add(new ManageButton(stop, UHostTheme.Danger));
            }

            var browse = TakeAll(c => c.Text.StartsWith("Browse ", StringComparison.Ordinal));
            var cardRows = browse.Select(c => new ActionRow(c)).ToList();
            var advanced = Take("Advanced Settings...");
            if (advanced != null)
            {
                cardRows.Add(new ActionRow(advanced));
            }

            var items = new List<Control>();
            if (buttons.Count > 0 || cardRows.Count > 0)
            {
                items.Add(new ManageCard(buttons, cardRows));
            }

            // 2-4. Sections in the order of the brief; 5. anything else uHost offers, so nothing is lost.
            void Section(string title, params string[] texts)
            {
                var rows = texts.Select(Take).Where(c => c != null).ToList();
                if (rows.Count == 0)
                {
                    return;
                }

                items.Add(new ActionHeading(title, false));
                items.AddRange(rows.Select(c => new ActionRow(c)));
            }

            Section("Edit site", "Explore", "Edit Permissions...", "Bindings...", "Basic Settings...", "View Applications", "View Virtual Directories");
            Section("Configure", "Failed Request Tracing...", "Limits...");
            Section("Troubleshooting", "Binding Diagnostics", "ASP.NET Core Diagnostics", "Project Diagnostics");
            var help = Take("Help");
            if (commands.Count > 0)
            {
                items.Add(new ActionHeading("More", false));
                items.AddRange(commands.Select(c => new ActionRow(c)));
            }

            var footer = new List<Control>();
            if (help != null)
            {
                footer.Add(new ActionRow(help));
            }

            _uhostActions.SetContent(items, footer);

            // Header card.
            bool? running = null;
            try
            {
                running = _feature?.IsStarted ?? (_site.State == ObjectState.Started);
            }
            catch (Exception)
            {
                running = null; // state unknown: the pill is not shown
            }

            var http = _site.Bindings.FirstOrDefault(b => b.Protocol == "http" || b.Protocol == "https");
            string port = null;
            try
            {
                port = http?.EndPoint?.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            catch (Exception)
            {
                port = null;
            }

            var browseButton = tsActionPanel.Items.OfType<ToolStripButton>().FirstOrDefault(i => i.Text.StartsWith("Browse ", StringComparison.Ordinal));
            var restartButton = tsActionPanel.Items.OfType<ToolStripButton>().FirstOrDefault(i => i.Text == "Restart");
            _uhostHeader.SetSite(
                _site.Name,
                running,
                port != null ? "Browse :" + port : "Browse",
                browseButton != null && browseButton.Enabled,
                restartButton != null && restartButton.Enabled,
                SiteDetails());
            LayoutUHostColumn();
            PublishStatus();
        }

        private List<(string, string)> SiteDetails()
        {
            string bindings = string.Join("\n", _site.Bindings.Select(b => b.Protocol + " · " + b.BindingInformation));
            string pool = null;
            string path = null;
            try
            {
                Microsoft.Web.Administration.Application root = _site.Applications.FirstOrDefault(a => a.Path == "/");
                pool = root?.ApplicationPoolName;
                path = root?.VirtualDirectories.FirstOrDefault(v => v.Path == "/")?.PhysicalPath;
            }
            catch (Exception)
            {
                // Display only: a site without a root application shows "—".
            }

            return new List<(string, string)>
            {
                ("Binding", bindings),
                ("Application pool", pool),
                ("Physical path", path),
                ("Config scope", "Global"),
            };
        }

        private void PublishStatus()
        {
            if (_uhostFeatures == null || Parent == null)
            {
                return;
            }

            ShellStatus.Publish(_uhostFeatures.VisibleCount, "Global", _site.Name, _uhostHeader?.Running);
        }
    }
}
