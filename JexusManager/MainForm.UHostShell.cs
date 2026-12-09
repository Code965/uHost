// Copyright (c) 2026 uHost contributors.
//
// uHost redesign of the main window shell (docs/design/uhost-redesign-green/IMPLEMENTATION.md §3-4): title bar with logo,
// menu and search; breadcrumb bar with connection pill and Refresh; Connections panel with filter, custom drawn tree
// and connection card; status bar with feature count, scope and site state. Only presentation changes: every
// control and command of the original window stays where the code expects it (same fields, same handlers).

namespace JexusManager
{
    using System;
    using System.Drawing;
    using System.Runtime.InteropServices;
    using System.Linq;
    using System.Windows.Forms;

    using JexusManager.Tree;
    using UrbiStat.uHost.Ui;

    public sealed partial class MainForm
    {
        private TitleBar _titleBar;
        private SearchBoxStub _search;
        private StatusPill _connectionPill;
        private ToolStripControlHost _connectionPillHost;
        private ToolStripButton _refreshButton;
        private FilterBox _treeFilter;
        private ConnectionCard _connectionCard;
        private ToolStripStatusLabel _readyLabel;
        private ToolStripStatusLabel _statusFeatures;
        private ToolStripStatusLabel _statusScope;
        private ToolStripStatusLabel _statusSite;

        private void ApplyUHostShell()
        {
            SuspendLayout();
            UHostTheme.Apply(this);
            Icon = UHostTheme.AppIcon ?? Icon;
            MinimumSize = new Size(Math.Min(D(1100), Screen.FromControl(this).WorkingArea.Width), Math.Min(D(680), Screen.FromControl(this).WorkingArea.Height));

            BuildTitleBar();
            BuildBreadcrumbBar();
            BuildConnectionsPanel();
            BuildStatusBar();

            // Docking order: the control at the back of the z-order docks first (topmost).
            tsTop.SendToBack();
            _titleBar.SendToBack();
            statusStrip1.SendToBack();
            _logSplitter.BringToFront();
            ResumeLayout(true);

            ShellStatus.Changed += OnShellStatusChanged;
            FormClosed += (s, e) => ShellStatus.Changed -= OnShellStatusChanged;
        }

        // ---- title bar: logo + wordmark, File/View/Help, search -------------------------------------------------------
        private void BuildTitleBar()
        {
            _titleBar = new TitleBar();
            Controls.Remove(menuStrip1);
            menuStrip1.Dock = DockStyle.None;
            menuStrip1.AutoSize = true;
            menuStrip1.BackColor = UHostTheme.TitleBar;
            menuStrip1.Padding = new Padding(0);
            menuStrip1.Font = UHostTheme.UiFont;
            foreach (ToolStripItem item in menuStrip1.Items)
            {
                item.ForeColor = UHostTheme.MenuText;
                item.Padding = new Padding(D(8), 0, D(8), 0);
                item.AutoSize = false;
                item.Size = new Size(TextRenderer.MeasureText(item.Text.Replace("&", string.Empty), UHostTheme.UiFont).Width + D(24), D(32));
            }

            _search = new SearchBoxStub();
            _titleBar.Controls.Add(menuStrip1);
            _titleBar.Controls.Add(_search);
            _titleBar.Layout += (s, e) => LayoutTitleBar();
            Controls.Add(_titleBar);
            MainMenuStrip = menuStrip1;
        }

        private void LayoutTitleBar()
        {
            int brand = _titleBar.BrandRight;
            menuStrip1.Location = new Point(brand, (_titleBar.Height - menuStrip1.Height) / 2);
            int searchWidth = Math.Min(D(380), Math.Max(D(160), _titleBar.Width - menuStrip1.Right - D(160)));
            int centered = (_titleBar.Width - searchWidth) / 2;
            _search.SetBounds(Math.Max(menuStrip1.Right + D(24), centered), (_titleBar.Height - _search.Height) / 2, searchWidth, _search.Height);
        }

        // ---- breadcrumb bar: Back/Forward, path, connection pill, Refresh ------------------------------------------------
        private void BuildBreadcrumbBar()
        {
            tsTop.AutoSize = false;
            tsTop.Height = D(UHostTheme.BreadcrumbBarHeight);
            tsTop.GripStyle = ToolStripGripStyle.Hidden;
            tsTop.Padding = new Padding(D(12), 0, D(12), 0);
            tsTop.BackColor = UHostTheme.BgApp;
            tsTop.Paint += (s, e) =>
            {
                using (var pen = new Pen(UHostTheme.Border))
                {
                    e.Graphics.DrawLine(pen, 0, tsTop.Height - 1, tsTop.Width, tsTop.Height - 1);
                }
            };

            StyleIconItem(toolStripButton1, "actions/back", actBack);
            StyleIconItem(toolStripButton2, "actions/forward", actForward);

            var breadcrumb = tsbPath.BreadcrumbControl;
            breadcrumb.BackColor = UHostTheme.BgApp;
            breadcrumb.ForeColor = UHostTheme.TextMuted;
            breadcrumb.ItemColor = UHostTheme.TextMuted;
            breadcrumb.CurrentItemColor = UHostTheme.Accent;
            breadcrumb.HighlightColor = UHostTheme.TextMuted;
            breadcrumb.Font = UHostTheme.UiFont;
            breadcrumb.BorderStyle = BorderStyle.None;
            tsbPath.BackColor = UHostTheme.BgApp;
            tsbPath.ForeColor = UHostTheme.TextMuted;
            tsbPath.HighlightColor = UHostTheme.TextMuted;
            tsbPath.Margin = new Padding(D(12), 0, 0, 0);
            tsbPath.Height = D(32);

            _refreshButton = new ToolStripButton("Refresh", null, (s, e) => RefreshSelectedNode())
            {
                Alignment = ToolStripItemAlignment.Right,
                ToolTipText = "Refresh",
                AccessibleName = "Refresh",
            };
            StyleIconItem(_refreshButton, "actions/refresh");

            _connectionPill = new StatusPill { Text = "Connected · localhost" };
            _connectionPill.Width = _connectionPill.PreferredWidth;
            _connectionPillHost = new ToolStripControlHost(_connectionPill)
            {
                Alignment = ToolStripItemAlignment.Right,
                AutoSize = false,
                Size = new Size(_connectionPill.PreferredWidth, _connectionPill.Height),
                Margin = new Padding(0, (D(UHostTheme.BreadcrumbBarHeight) - _connectionPill.Height) / 2, D(8), 0),
            };

            tsTop.Items.Add(_refreshButton);
            tsTop.Items.Add(_connectionPillHost);
            tsTop.Resize += (s, e) => LayoutBreadcrumb();
            LayoutBreadcrumb();
        }

        /// <summary>Icon-only 36 px button with a stroke icon; an Action bound to the item gets the same image.</summary>
        private void StyleIconItem(ToolStripItem item, string icon, Crad.Windows.Forms.Actions.Action action = null, int size = 36)
        {
            var image = SvgIcon.Render(icon, D(size == 36 ? 18 : 16), UHostTheme.TextMuted);
            if (action != null)
            {
                action.Image = image;
            }

            item.DisplayStyle = ToolStripItemDisplayStyle.Image;
            item.AutoSize = false;
            item.Size = new Size(D(size), D(size));
            item.ImageScaling = ToolStripItemImageScaling.None;
            item.Image = image;
            if (string.IsNullOrEmpty(item.ToolTipText))
            {
                item.ToolTipText = item.Text;
            }

            item.AccessibleName = item.Text;
        }

        private int D(int logical) => LogicalToDeviceUnits(logical);

        private void LayoutBreadcrumb()
        {
            if (tsbPath == null || _connectionPillHost == null)
            {
                return;
            }

            int used = tsTop.Padding.Horizontal + toolStripButton1.Width + toolStripButton2.Width + _refreshButton.Width + _connectionPillHost.Width + D(60);
            tsbPath.Width = Math.Max(D(120), tsTop.Width - used);
        }

        /// <summary>Refresh = the existing Refresh command of the selected node's context menu.</summary>
        private void RefreshSelectedNode()
        {
            var menu = treeView1.SelectedNode?.ContextMenuStrip;
            var refresh = menu?.Items.OfType<ToolStripMenuItem>().FirstOrDefault(i => i.Text.Replace("&", string.Empty).StartsWith("Refresh", StringComparison.OrdinalIgnoreCase));
            if (refresh != null && refresh.Enabled)
            {
                refresh.PerformClick();
            }
        }

        // ---- Connections panel ------------------------------------------------------------------------------------------
        private void BuildConnectionsPanel()
        {
            scMain.SplitterWidth = 1;
            scMain.BackColor = UHostTheme.Border;
            scMain.Panel1.BackColor = UHostTheme.BgPanel;
            scMain.SplitterDistance = D(UHostTheme.ConnectionsPanelWidth);
            scMain.Panel1MinSize = D(200);
            tableLayoutPanel1.BackColor = UHostTheme.BgPanel;
            tableLayoutPanel1.RowStyles[0] = new RowStyle(SizeType.Absolute, D(56));
            for (int i = 2; i < tableLayoutPanel1.RowStyles.Count; i++)
            {
                tableLayoutPanel1.RowStyles[i] = new RowStyle(SizeType.Absolute, 0F);
            }

            // Header: "CONNECTIONS" + Add connection / Save / Up / Disconnect (the existing tool bar, restyled).
            panel1.BackColor = UHostTheme.BgPanel;
            label1.Text = "CONNECTIONS";
            label1.Font = UHostTheme.SectionLabelFont;
            label1.ForeColor = UHostTheme.TextMuted;
            label1.Location = new Point(D(16), D(22));
            panel2.Controls.Remove(toolStrip2);
            toolStrip2.Dock = DockStyle.Right;
            toolStrip2.AutoSize = true; // width follows the visible buttons, so the last one sits on the right edge
            toolStrip2.CanOverflow = false;
            toolStrip2.BackColor = UHostTheme.BgPanel;
            toolStrip2.GripStyle = ToolStripGripStyle.Hidden;
            toolStrip2.Padding = new Padding(0, D(12), D(6), 0);
            toolStrip2.RightToLeft = RightToLeft.No;
            StyleIconItem(toolStripButton3, "actions/add", null, 32);
            StyleIconItem(btnSave, "actions/save", actSave, 32);
            StyleIconItem(btnUp, "actions/back", actUp, 32);
            StyleIconItem(btnDisconnect, "actions/disconnect", actDisconnect, 32);
            foreach (ToolStripItem item in toolStrip2.Items)
            {
                if (item is ToolStripSeparator)
                {
                    item.Visible = false; // spacing comes from the 32 px buttons
                }
            }

            panel1.Controls.Add(toolStrip2);

            // Filter, tree, connection card.
            panel2.BackColor = UHostTheme.BgPanel;
            panel2.Padding = new Padding(0);
            _treeFilter = new FilterBox("actions/filter", "Filter connections", 34) { Dock = DockStyle.Top };
            _treeFilter.TextChanged += (s, e) => treeView1.Invalidate();
            _treeFilter.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter)
                {
                    e.SuppressKeyPress = true;
                    SelectNextTreeMatch();
                }
                else if (e.KeyCode == Keys.Escape)
                {
                    _treeFilter.Text = string.Empty;
                }
            };
            var filterHost = new Panel { Dock = DockStyle.Top, Height = D(46), Padding = new Padding(D(12), 0, D(12), D(12)), BackColor = UHostTheme.BgPanel, Tag = UHostTheme.NoThemeTag };
            filterHost.Controls.Add(_treeFilter);

            _connectionCard = new ConnectionCard();
            panel2.Controls.Add(filterHost);
            panel2.Controls.Add(_connectionCard);
            treeView1.BringToFront();

            ConfigureTree();
        }

        private void ConfigureTree()
        {
            treeView1.DrawMode = TreeViewDrawMode.OwnerDrawAll;
            treeView1.ItemHeight = D(UHostTheme.TreeRowHeight);
            treeView1.Indent = D(16);
            treeView1.ShowLines = false;
            treeView1.ShowPlusMinus = false;
            treeView1.ShowRootLines = false;
            treeView1.FullRowSelect = true;
            treeView1.HotTracking = true;
            treeView1.BackColor = UHostTheme.BgPanel;
            treeView1.BorderStyle = BorderStyle.None;
            treeView1.Font = UHostTheme.UiFont;
            treeView1.DrawNode += TreeView1_DrawNode;
            treeView1.MouseDown += TreeView1_ChevronMouseDown;
            // Native double buffering: no flicker when rows repaint on hover.
            treeView1.HandleCreated += (s, e) => EnableTreeDoubleBuffer();
            if (treeView1.IsHandleCreated)
            {
                EnableTreeDoubleBuffer();
            }

            treeView1.MouseMove += (s, e) =>
            {
                var hot = treeView1.GetNodeAt(e.Location);
                if (!ReferenceEquals(hot, _hotNode))
                {
                    InvalidateTreeRow(_hotNode);
                    _hotNode = hot;
                    InvalidateTreeRow(_hotNode);
                }
            };
            treeView1.MouseLeave += (s, e) =>
            {
                InvalidateTreeRow(_hotNode);
                _hotNode = null;
            };
            treeView1.KeyDown += (s, e) =>
            {
                _treeKeyboard = true;
                treeView1.Invalidate();
            };
            treeView1.MouseDown += (s, e) => _treeKeyboard = false;
            treeView1.GotFocus += (s, e) => treeView1.Invalidate();
            treeView1.LostFocus += (s, e) => treeView1.Invalidate();
        }

        private const int TvmSetExtendedStyle = 0x112C;
        private const int TvsExDoubleBuffer = 0x0004;

        [DllImport("user32.dll")]
        private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

        private void EnableTreeDoubleBuffer()
        {
            SendMessage(treeView1.Handle, TvmSetExtendedStyle, (IntPtr)TvsExDoubleBuffer, (IntPtr)TvsExDoubleBuffer);
        }

        /// <summary>Repaints only the full-width row of <paramref name="node"/> (hover changes).</summary>
        private void InvalidateTreeRow(TreeNode node)
        {
            if (node == null || node.TreeView != treeView1 || !node.IsVisible)
            {
                return;
            }

            var bounds = node.Bounds;
            treeView1.Invalidate(new Rectangle(0, bounds.Top, treeView1.ClientSize.Width, bounds.Height));
        }

        private TreeNode _hotNode;
        private bool _treeKeyboard; // focus ring only after keyboard navigation (mouse users see the selection fill)

        private Rectangle ChevronBounds(TreeNode node, Rectangle row)
        {
            int x = D(14) + node.Level * D(16);
            return new Rectangle(x, row.Y + (row.Height - D(16)) / 2, D(16), D(16));
        }

        private void TreeView1_ChevronMouseDown(object sender, MouseEventArgs e)
        {
            var node = treeView1.GetNodeAt(e.Location);
            if (node == null || node.Nodes.Count == 0 || e.Button != MouseButtons.Left)
            {
                return;
            }

            var row = new Rectangle(0, node.Bounds.Y, treeView1.ClientSize.Width, node.Bounds.Height);
            var chevron = ChevronBounds(node, row);
            chevron.Inflate(D(4), D(6));
            if (chevron.Contains(e.Location))
            {
                node.Toggle(); // BeforeExpand still loads children exactly as before
            }
        }

        private void TreeView1_DrawNode(object sender, DrawTreeNodeEventArgs e)
        {
            var node = e.Node;
            if (node == null || e.Bounds.Height <= 0)
            {
                return;
            }

            var g = e.Graphics;
            var row = new Rectangle(0, e.Bounds.Y, treeView1.ClientSize.Width, e.Bounds.Height);
            using (var back = new SolidBrush(UHostTheme.BgPanel))
            {
                g.FillRectangle(back, row);
            }

            bool selected = node.IsSelected;
            bool hot = ReferenceEquals(node, _hotNode);
            var pill = new Rectangle(row.X + D(8), row.Y + 1, row.Width - D(16), row.Height - 2);
            if (selected)
            {
                UHostTheme.FillRounded(g, pill, D(UHostTheme.RadiusControl), UHostTheme.AccentSelectedOpaque(UHostTheme.BgPanel));
            }
            else if (hot)
            {
                UHostTheme.FillRounded(g, pill, D(UHostTheme.RadiusControl), UHostTheme.BgRowHover);
            }

            if (selected && treeView1.Focused && _treeKeyboard)
            {
                UHostTheme.DrawFocusRing(g, pill, D(UHostTheme.RadiusControl));
            }

            var filter = _treeFilter?.Text?.Trim();
            bool matches = string.IsNullOrEmpty(filter) || node.Text.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0;

            var chevron = ChevronBounds(node, row);
            if (node.Nodes.Count > 0)
            {
                SvgIcon.Draw(g, node.IsExpanded ? "actions/chevron-down" : "actions/chevron-right",
                    new RectangleF(chevron.X + D(3), chevron.Y + D(3), D(10), D(10)), UHostTheme.TextSubtle);
            }

            int x = chevron.Right + D(4);
            var iconColor = selected ? UHostTheme.Accent : UHostTheme.TextSubtle;
            var icon = TreeIcon(node);
            if (icon != null)
            {
                SvgIcon.Draw(g, icon, new RectangleF(x, row.Y + (row.Height - D(16)) / 2f, D(16), D(16)), iconColor);
            }
            else if (treeView1.ImageList != null && node.ImageIndex >= 0 && node.ImageIndex < treeView1.ImageList.Images.Count)
            {
                g.DrawImage(treeView1.ImageList.Images[node.ImageIndex], x, row.Y + (row.Height - D(16)) / 2, D(16), D(16));
            }

            x += D(26);

            // Right side: port of a site, number of sites.
            string badge = TreeBadge(node);
            int badgeWidth = 0;
            if (badge != null)
            {
                var font = node is SiteTreeNode ? UHostTheme.MonoFontSmall : UHostTheme.UiFontSmall;
                badgeWidth = TextRenderer.MeasureText(badge, font).Width + D(8);
                TextRenderer.DrawText(g, badge, font, new Rectangle(pill.Right - badgeWidth - D(6), row.Y, badgeWidth, row.Height),
                    selected ? UHostTheme.PortOnSelected : UHostTheme.TextSubtle, TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }

            var textColor = !matches ? UHostTheme.TextDisabled : selected ? UHostTheme.AccentText : hot ? UHostTheme.Text : UHostTheme.TextSecondary;
            var textFont = selected ? UHostTheme.UiFontSemibold : UHostTheme.UiFont;
            var textBounds = new Rectangle(x, row.Y, Math.Max(D(10), pill.Right - x - badgeWidth - D(10)), row.Height);
            TextRenderer.DrawText(g, node.Text, textFont, textBounds, textColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);

            // Truncated text (for example "Global (DOMAIN\user)") keeps its full value in the tooltip.
            node.ToolTipText = TextRenderer.MeasureText(node.Text, textFont).Width > textBounds.Width ? node.Text : string.Empty;
        }

        private string TreeIcon(TreeNode node)
        {
            switch (node)
            {
                case SiteTreeNode _:
                    return "actions/site";
                case SitesTreeNode _:
                    return "actions/sites";
                case ApplicationPoolsTreeNode _:
                    return "actions/application-pools";
                case ServerTreeNode _:
                    return "actions/config";
                case ApplicationTreeNode _:
                    return "actions/view-applications";
                case VirtualDirectoryTreeNode _:
                    return "actions/view-virtual-directories";
                case PhysicalDirectoryTreeNode _:
                    return "actions/explore";
                case PlaceholderTreeNode placeholder:
                    return ReferenceEquals(placeholder, StartPage) ? "actions/start-page" : "actions/server";
                default:
                    return null;
            }
        }

        private static string TreeBadge(TreeNode node)
        {
            if (node is SiteTreeNode siteNode)
            {
                try
                {
                    var binding = siteNode.Site.Bindings.FirstOrDefault();
                    var endPoint = binding?.EndPoint;
                    return endPoint != null ? ":" + endPoint.Port : null;
                }
                catch (Exception)
                {
                    return null; // badge is decoration only: a binding that cannot be parsed shows no port
                }
            }

            if (node is SitesTreeNode && node.Nodes.Count > 0 && !(node.Nodes.Count == 1 && node.Nodes[0].Name == ManagerTreeNode.TempNodeName))
            {
                return node.Nodes.Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }

            return null;
        }

        private void SelectNextTreeMatch()
        {
            var filter = _treeFilter.Text.Trim();
            if (filter.Length == 0)
            {
                return;
            }

            var all = new System.Collections.Generic.List<TreeNode>();
            void Walk(TreeNodeCollection nodes)
            {
                foreach (TreeNode n in nodes)
                {
                    all.Add(n);
                    Walk(n.Nodes);
                }
            }

            Walk(treeView1.Nodes);
            int start = treeView1.SelectedNode == null ? -1 : all.IndexOf(treeView1.SelectedNode);
            for (int i = 1; i <= all.Count; i++)
            {
                var candidate = all[(start + i + all.Count) % all.Count];
                if (candidate.Text.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    candidate.EnsureVisible();
                    treeView1.SelectedNode = candidate;
                    return;
                }
            }
        }

        // ---- status bar ------------------------------------------------------------------------------------------------
        private void BuildStatusBar()
        {
            statusStrip1.AutoSize = false;
            statusStrip1.Height = D(UHostTheme.StatusBarHeight);
            statusStrip1.BackColor = UHostTheme.BgPanel;
            statusStrip1.SizingGrip = false;
            statusStrip1.Font = UHostTheme.UiFontSmall;
            statusStrip1.Padding = new Padding(D(12), 0, D(12), 0);

            _readyLabel = new ToolStripStatusLabel("Ready")
            {
                Image = DotImage(UHostTheme.Accent, D(12)),
                ImageScaling = ToolStripItemImageScaling.None,
                ForeColor = UHostTheme.TextMuted,
            };
            var spring = new ToolStripStatusLabel { Spring = true };
            _statusFeatures = new ToolStripStatusLabel { ForeColor = UHostTheme.TextMuted };
            _statusScope = new ToolStripStatusLabel { ForeColor = UHostTheme.TextMuted, Font = UHostTheme.MonoFontSmall };
            _statusSite = new ToolStripStatusLabel { ForeColor = UHostTheme.TextMuted };
            statusStrip1.Items.Insert(0, _readyLabel);
            statusStrip1.Items.Add(spring);
            statusStrip1.Items.Add(_statusFeatures);
            statusStrip1.Items.Add(_statusScope);
            statusStrip1.Items.Add(_statusSite);

            // "Ready" while no operation message (txtInfo) is shown.
            txtInfo.VisibleChanged += (s, e) => _readyLabel.Visible = !txtInfo.Visible;
            txtInfo.ForeColor = UHostTheme.TextMuted;
            txtInfo.Image = DotImage(UHostTheme.Accent, D(12));
            txtInfo.ImageScaling = ToolStripItemImageScaling.None;
            OnShellStatusChanged(null, EventArgs.Empty);
        }

        private static Bitmap DotImage(Color color, int size)
        {
            var bitmap = new Bitmap(size, size);
            using (var g = Graphics.FromImage(bitmap))
            {
                UHostTheme.DrawDot(g, new PointF(size / 2f, size / 2f), size * 0.58f, color);
            }

            return bitmap;
        }

        private void OnShellStatusChanged(object sender, EventArgs e)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action(() => OnShellStatusChanged(sender, e)));
                return;
            }

            _statusFeatures.Text = ShellStatus.FeatureCount.HasValue ? string.Format("{0} features", ShellStatus.FeatureCount.Value) : string.Empty;
            _statusScope.Text = string.IsNullOrEmpty(ShellStatus.Scope) ? string.Empty : "·  " + ShellStatus.Scope + "  ·  applicationhost.config";
            _statusSite.Text = ShellStatus.SiteName == null
                ? string.Empty
                : "·  " + ShellStatus.SiteName + (ShellStatus.SiteRunning.HasValue ? " · " + (ShellStatus.SiteRunning.Value ? "Running" : "Stopped") : string.Empty);

            bool disabled = IisExpressRoot != null && IisExpressRoot.Text.EndsWith("(Disabled)", StringComparison.Ordinal);
            _connectionPill.Text = disabled ? "IIS Express not available" : "Connected · localhost";
            _connectionPill.DotColor = disabled ? UHostTheme.TextSubtle : UHostTheme.Success;
            _connectionPill.Width = _connectionPill.PreferredWidth;
            _connectionPillHost.Width = _connectionPill.PreferredWidth;
            _connectionCard.Connected = !disabled;
            _connectionCard.Invalidate();
            LayoutBreadcrumb();
        }
    }
}
