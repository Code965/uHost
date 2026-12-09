// Copyright (c) 2026 uHost contributors.
//
// Controls of the redesigned site page (docs/design/uhost-redesign-green/IMPLEMENTATION.md §4.4-4.6): site header card,
// feature tiles with filter and By category / A–Z grouping, Actions panel. They present data and forward clicks to
// the commands the page already has; they hold no business logic.

#pragma warning disable WFO1000 // code-only controls

namespace UrbiStat.uHost.Ui
{
    using System;
    using System.Collections.Generic;
    using System.Drawing;
    using System.Drawing.Drawing2D;
    using System.Linq;
    using System.Text;
    using System.Windows.Forms;

    internal static class TextLayout
    {
        /// <summary>Wraps text to a width, breaking anywhere when a word (a path) is too long. Values are never truncated.</summary>
        public static List<string> Wrap(string text, Font font, int width)
        {
            var lines = new List<string>();
            foreach (var paragraph in (text ?? string.Empty).Replace("\r", string.Empty).Split('\n'))
            {
                var line = new StringBuilder();
                foreach (char c in paragraph)
                {
                    line.Append(c);
                    if (line.Length > 1 && TextRenderer.MeasureText(line.ToString(), font, Size.Empty, TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix).Width > width)
                    {
                        // Prefer breaking after a separator in the current line.
                        var current = line.ToString();
                        int cut = current.LastIndexOfAny(new[] { ' ', '\\', '/', '·', ',', ':' }, current.Length - 2);
                        cut = cut > 0 ? cut + 1 : current.Length - 1;
                        lines.Add(current.Substring(0, cut).TrimEnd());
                        line.Clear();
                        line.Append(current.Substring(cut).TrimStart());
                    }
                }

                lines.Add(line.ToString());
            }

            return lines;
        }

        public static int LineHeight(Font font)
        {
            return TextRenderer.MeasureText("Ag", font, Size.Empty, TextFormatFlags.NoPadding).Height;
        }

        public static void DrawLines(Graphics g, IEnumerable<string> lines, Font font, Point origin, Color color)
        {
            int y = origin.Y;
            int h = LineHeight(font);
            foreach (var line in lines)
            {
                TextRenderer.DrawText(g, line, font, new Point(origin.X, y), color, TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
                y += h;
            }
        }
    }

    // ---- Features ------------------------------------------------------------------------------------------------------

    /// <summary>A feature tile: icon chip, name and description. Click or Enter opens the feature page.</summary>
    internal sealed class FeatureTile : UHostClickable
    {
        public FeatureTile(object page, string title, string description, string category, string icon)
        {
            Page = page;
            Text = title;
            Description = description;
            Category = category;
            Icon = icon;
            AccessibleName = title;
            AccessibleDescription = description;
            AccessibleRole = AccessibleRole.PushButton;
            ToolTipText = title;
        }

        public object Page { get; }

        public string Description { get; }

        public string Category { get; }

        public string Icon { get; }

        public bool Matches(string filter)
        {
            return string.IsNullOrWhiteSpace(filter)
                || Text.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0
                || (Description ?? string.Empty).IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0
                || (Category ?? string.Empty).IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private int TextLeft => Px(14 + 36 + 14);

        public int MeasureHeight(int width)
        {
            int textWidth = Math.Max(Px(40), width - TextLeft - Px(14));
            int title = TextLayout.Wrap(Text, UHostTheme.TileTitleFont, textWidth).Count * TextLayout.LineHeight(UHostTheme.TileTitleFont);
            int description = TextLayout.Wrap(Description, UHostTheme.UiFontSmall, textWidth).Count * TextLayout.LineHeight(UHostTheme.UiFontSmall);
            return Math.Max(Px(UHostTheme.FeatureTileMinHeight), Px(14) + title + Px(4) + description + Px(16));
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            var bounds = ClientRectangle;
            UHostTheme.FillRounded(g, bounds, Pf(UHostTheme.RadiusTile), Hover ? UHostTheme.BgTileHover : UHostTheme.BgSurface, Hover ? UHostTheme.Accent : UHostTheme.BorderSubtle);
            var chip = new RectangleF(Pf(14), Pf(14), Pf(36), Pf(36));
            UHostTheme.FillRounded(g, chip, Pf(10), UHostTheme.AccentSoft);
            SvgIcon.Draw(g, Icon, new RectangleF(chip.X + Pf(9), chip.Y + Pf(9), Pf(18), Pf(18)), UHostTheme.Accent);

            int textWidth = Math.Max(Px(40), Width - TextLeft - Px(14));
            var titleLines = TextLayout.Wrap(Text, UHostTheme.TileTitleFont, textWidth);
            TextLayout.DrawLines(g, titleLines, UHostTheme.TileTitleFont, new Point(TextLeft, Px(14)), UHostTheme.Text);
            int y = Px(14) + titleLines.Count * TextLayout.LineHeight(UHostTheme.TileTitleFont) + Px(4);
            TextLayout.DrawLines(g, TextLayout.Wrap(Description, UHostTheme.UiFontSmall, textWidth), UHostTheme.UiFontSmall, new Point(TextLeft, y), UHostTheme.TextMuted);
            if (ShowFocus)
            {
                UHostTheme.DrawFocusRing(g, bounds, Pf(UHostTheme.RadiusTile));
            }
        }
    }

    /// <summary>Section label with count and a horizontal rule ("HTTP FEATURES  6 ———").</summary>
    internal sealed class GroupHeader : UHostControl
    {
        public GroupHeader(string text, int count)
        {
            Text = text;
            Count = count;
            Height = Px(36);
        }

        public int Count { get; set; }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            var label = Text.ToUpperInvariant();
            int y = Px(8);
            var size = TextRenderer.MeasureText(g, label, UHostTheme.SectionLabelFont, Size.Empty, TextFormatFlags.NoPadding);
            TextRenderer.DrawText(g, label, UHostTheme.SectionLabelFont, new Point(0, y), UHostTheme.TextMuted, TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            var count = Count.ToString(System.Globalization.CultureInfo.InvariantCulture);
            int x = size.Width + Px(10);
            TextRenderer.DrawText(g, count, UHostTheme.UiFontSmall, new Point(x, y), UHostTheme.TextSubtle, TextFormatFlags.NoPadding);
            x += TextRenderer.MeasureText(g, count, UHostTheme.UiFontSmall, Size.Empty, TextFormatFlags.NoPadding).Width + Px(12);
            using (var pen = new Pen(UHostTheme.Border))
            {
                int line = y + size.Height / 2;
                g.DrawLine(pen, x, line, Width, line);
            }
        }
    }

    /// <summary>"No features match …" dashed box with a Clear filter button.</summary>
    internal sealed class EmptyFeatures : UHostControl
    {
        private readonly UHostButton _clear;

        public EmptyFeatures(Action clear)
        {
            Height = Px(132);
            _clear = new UHostButton("Clear filter", null, UHostButtonStyle.Secondary);
            _clear.Click += (s, e) => clear();
            Controls.Add(_clear);
        }

        public string Filter { get; set; }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            if (_clear == null)
            {
                return; // called by the base constructor
            }

            _clear.Width = _clear.PreferredWidth;
            _clear.Location = new Point((Width - _clear.Width) / 2, Height - _clear.Height - Px(22));
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var r = new RectangleF(0.5f, 0.5f, Width - 1, Height - 1);
            using (var path = UHostTheme.RoundedRect(r, Pf(UHostTheme.RadiusTile)))
            using (var pen = new Pen(UHostTheme.BorderStrong) { DashStyle = DashStyle.Dash })
            {
                e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                e.Graphics.DrawPath(pen, path);
            }

            TextRenderer.DrawText(e.Graphics, string.Format("No features match “{0}”", Filter), UHostTheme.UiFont,
                new Rectangle(0, Px(24), Width, Px(30)), UHostTheme.TextMuted, TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
        }
    }

    /// <summary>
    /// Features section: toolbar (title, count, filter, By category | A–Z) and the grouped tile grid.
    /// Each page appears once; filter matches name, description and category; groups without matches disappear.
    /// </summary>
    internal sealed class FeaturesView : Control
    {
        private readonly List<FeatureTile> _tiles = new List<FeatureTile>();
        private readonly List<GroupHeader> _headers = new List<GroupHeader>();
        private readonly FilterBox _filter;
        private readonly SegmentedControl _mode;
        private readonly EmptyFeatures _empty;
        private readonly Control _toolbar;
        private int _visible;

        public FeaturesView()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
            Tag = UHostTheme.NoThemeTag;
            BackColor = UHostTheme.BgApp;

            _toolbar = new ToolbarCanvas(this) { Height = D(56) };
            _filter = new FilterBox("actions/search", "Filter features") { Width = D(280) };
            _filter.TextChanged += (s, e) => Rebuild();
            _filter.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Escape)
                {
                    _filter.Text = string.Empty;
                }
            };
            _mode = new SegmentedControl("By category", "A–Z");
            _mode.SelectedIndexChanged += (s, e) => Rebuild();
            _toolbar.Controls.Add(_filter);
            _toolbar.Controls.Add(_mode);
            _empty = new EmptyFeatures(() => _filter.Text = string.Empty) { Visible = false };
            Controls.Add(_toolbar);
            Controls.Add(_empty);
        }

        /// <summary>Raised with the ModulePageInfo of the tile the user opened.</summary>
        public event EventHandler<object> FeatureOpened;

        /// <summary>Raised when the number of visible features changes (status bar).</summary>
        public event EventHandler VisibleCountChanged;

        public int VisibleCount => _visible;

        public int TotalCount => _tiles.Count;

        public bool AlphabeticalMode
        {
            get => _mode.SelectedIndex == 1;
            set => _mode.SelectedIndex = value ? 1 : 0;
        }

        private int D(int value) => LogicalToDeviceUnits(value);

        public void SetFeatures(IEnumerable<(object Page, string Title, string Description)> pages)
        {
            SuspendLayout();
            foreach (var tile in _tiles)
            {
                Controls.Remove(tile);
                tile.Dispose();
            }

            _tiles.Clear();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var page in pages)
            {
                if (string.IsNullOrEmpty(page.Title) || !seen.Add(page.Title))
                {
                    continue; // each feature once
                }

                var entry = FeatureCatalog.Find(page.Title, page.Description);
                var tile = new FeatureTile(page.Page, page.Title, entry.Category == FeatureCatalog.Other ? page.Description : entry.Description, entry.Category, entry.Icon);
                tile.Click += (s, e) => FeatureOpened?.Invoke(this, ((FeatureTile)s).Page);
                _tiles.Add(tile);
                Controls.Add(tile);
            }

            ResumeLayout(false);
            Rebuild();
        }

        private void Rebuild()
        {
            SuspendLayout();
            foreach (var header in _headers)
            {
                Controls.Remove(header);
                header.Dispose();
            }

            _headers.Clear();
            var filter = _filter.Text.Trim();
            foreach (var tile in _tiles)
            {
                tile.Visible = tile.Matches(filter);
            }

            foreach (var group in Groups())
            {
                var header = new GroupHeader(group.Name, group.Tiles.Count);
                _headers.Add(header);
                Controls.Add(header);
            }

            var visible = _tiles.Where(t => t.Visible).ToList();
            _visible = visible.Count;
            _empty.Filter = filter;
            _empty.Visible = visible.Count == 0;
            ResumeLayout(false);
            PerformLayout();
            Invalidate(true);
            VisibleCountChanged?.Invoke(this, EventArgs.Empty);
        }

        private IEnumerable<(string Name, List<FeatureTile> Tiles)> Groups()
        {
            var visible = _tiles.Where(t => t.Visible).ToList();
            if (AlphabeticalMode)
            {
                yield return ("All features, A–Z", visible.OrderBy(t => t.Text, StringComparer.CurrentCultureIgnoreCase).ToList());
                yield break;
            }

            foreach (var category in FeatureCatalog.Categories)
            {
                var tiles = visible.Where(t => t.Category == category).OrderBy(t => t.Text, StringComparer.CurrentCultureIgnoreCase).ToList();
                if (tiles.Count > 0)
                {
                    yield return (category, tiles);
                }
            }
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            if (_toolbar == null)
            {
                return;
            }

            int width = ClientSize.Width;
            _toolbar.SetBounds(0, 0, width, D(56));
            _mode.Location = new Point(width - _mode.Width, (D(56) - _mode.Height) / 2);
            _filter.Width = Math.Min(D(280), Math.Max(D(140), width - _mode.Width - D(260)));
            _filter.Location = new Point(_mode.Left - _filter.Width - D(12), (D(56) - _filter.Height) / 2);

            int y = D(56) + D(12);
            int gap = D(12);
            int columns = Math.Max(1, (width + gap) / (D(UHostTheme.FeatureTileMinWidth) + gap));
            int tileWidth = (width - gap * (columns - 1)) / columns;
            int index = 0;
            foreach (var group in Groups())
            {
                if (index >= _headers.Count)
                {
                    break; // Rebuild pending
                }

                var header = _headers[index++];
                header.SetBounds(0, y, width, header.Height);
                y += header.Height + D(4);
                for (int i = 0; i < group.Tiles.Count; i += columns)
                {
                    var row = group.Tiles.Skip(i).Take(columns).ToList();
                    int rowHeight = row.Max(t => t.MeasureHeight(tileWidth));
                    for (int c = 0; c < row.Count; c++)
                    {
                        row[c].SetBounds(c * (tileWidth + gap), y, tileWidth, rowHeight);
                    }

                    y += rowHeight + gap;
                }

                y += D(12);
            }

            if (_empty.Visible)
            {
                _empty.SetBounds(0, y, width, _empty.Height);
                y += _empty.Height + D(12);
            }

            // Keep tab order = visual order.
            int tab = 2;
            foreach (var tile in Groups().SelectMany(gr => gr.Tiles))
            {
                tile.TabIndex = tab++;
            }

            if (Height != y)
            {
                Height = y;
            }
        }

        private sealed class ToolbarCanvas : Control
        {
            private readonly FeaturesView _owner;

            public ToolbarCanvas(FeaturesView owner)
            {
                _owner = owner;
                SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint | ControlStyles.ResizeRedraw, true);
                BackColor = UHostTheme.BgApp;
                Tag = UHostTheme.NoThemeTag;
            }

            protected override void OnPaint(PaintEventArgs e)
            {
                var g = e.Graphics;
                g.Clear(UHostTheme.BgApp);
                var title = TextRenderer.MeasureText(g, "Features", UHostTheme.DisplayFont, Size.Empty, TextFormatFlags.NoPadding);
                int y = (Height - title.Height) / 2;
                TextRenderer.DrawText(g, "Features", UHostTheme.DisplayFont, new Point(0, y), UHostTheme.Text, TextFormatFlags.NoPadding);
                var count = _owner.VisibleCount.ToString(System.Globalization.CultureInfo.InvariantCulture);
                int w = TextRenderer.MeasureText(g, count, UHostTheme.UiFontSmall).Width + LogicalToDeviceUnits(12);
                int h = LogicalToDeviceUnits(22);
                var pill = new Rectangle(title.Width + LogicalToDeviceUnits(12), (Height - h) / 2, w, h);
                UHostTheme.FillRounded(g, pill, h / 2f, Color.Transparent, UHostTheme.BorderStrong);
                TextRenderer.DrawText(g, count, UHostTheme.UiFontSmall, pill, UHostTheme.TextMuted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            }
        }
    }

    // ---- Site header -------------------------------------------------------------------------------------------------

    /// <summary>Site card: icon chip, "SITE", name, Running/Stopped pill, Browse/Restart/More, details grid.</summary>
    internal sealed class SiteHeaderCard : UHostControl
    {
        private readonly UHostButton _browse;
        private readonly UHostButton _restart;
        private readonly IconButton _more;

        public SiteHeaderCard()
        {
            BackColor = UHostTheme.BgApp;
            _browse = new UHostButton("Browse", "actions/browse", UHostButtonStyle.Primary);
            _restart = new UHostButton("Restart", "actions/restart", UHostButtonStyle.Secondary);
            _more = new IconButton("actions/more", "More site actions", 40);
            _browse.Click += (s, e) => BrowseClicked?.Invoke(this, EventArgs.Empty);
            _restart.Click += (s, e) => RestartClicked?.Invoke(this, EventArgs.Empty);
            _more.Click += (s, e) => MoreClicked?.Invoke(_more, EventArgs.Empty);
            Controls.Add(_browse);
            Controls.Add(_restart);
            Controls.Add(_more);
        }

        public event EventHandler BrowseClicked;

        public event EventHandler RestartClicked;

        public event EventHandler MoreClicked;

        public string SiteName { get; private set; } = string.Empty;

        public bool? Running { get; private set; }

        public IReadOnlyList<(string Label, string Value)> Details { get; private set; } = Array.Empty<(string, string)>();

        public void SetSite(string name, bool? running, string browseText, bool browseEnabled, bool restartEnabled, IReadOnlyList<(string, string)> details)
        {
            SiteName = name ?? string.Empty;
            Running = running;
            Details = details;
            _browse.Text = browseText;
            _browse.Enabled = browseEnabled;
            _restart.Enabled = restartEnabled;
            AccessibleName = string.Format("Site {0}, {1}", SiteName, running == true ? "Running" : running == false ? "Stopped" : "state unknown");
            PerformLayout();
            Invalidate();
        }

        private Rectangle Card => new Rectangle(0, 0, Width, Height);

        private int GridTop => Px(24) + Px(56) + Px(24);

        private List<(string Label, List<string> Lines)> LayoutDetails(int cellWidth)
        {
            return Details.Select(d => (d.Label, TextLayout.Wrap(string.IsNullOrEmpty(d.Value) ? "—" : d.Value, UHostTheme.MonoFont, cellWidth - Px(32)))).ToList();
        }

        private int CellWidth => Details.Count == 0 ? 0 : (Width - Px(48)) / Details.Count;

        public int MeasureHeight()
        {
            if (Details.Count == 0)
            {
                return GridTop;
            }

            int lines = LayoutDetails(CellWidth).Max(d => d.Lines.Count);
            int cell = Px(16) + TextLayout.LineHeight(UHostTheme.UiFontSmall) + Px(6) + lines * TextLayout.LineHeight(UHostTheme.MonoFont) + Px(16);
            return GridTop + cell + Px(24);
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            if (_more == null)
            {
                return;
            }

            int right = Width - Px(24);
            int y = Px(24) + (Px(56) - _more.Height) / 2;
            _more.Location = new Point(right - _more.Width, y);
            _restart.Width = _restart.PreferredWidth;
            _restart.Location = new Point(_more.Left - Px(12) - _restart.Width, y);
            _browse.Width = _browse.PreferredWidth;
            _browse.Location = new Point(_restart.Left - Px(12) - _browse.Width, y);
            int height = MeasureHeight();
            if (Height != height)
            {
                Height = height;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(UHostTheme.BgApp);
            UHostTheme.FillRounded(g, Card, Pf(UHostTheme.RadiusCard), UHostTheme.BgCard, UHostTheme.BorderSubtle);

            var chip = new RectangleF(Pf(24), Pf(24), Pf(56), Pf(56));
            UHostTheme.FillRounded(g, chip, Pf(14), UHostTheme.AccentSoft);
            SvgIcon.Draw(g, "actions/site", new RectangleF(chip.X + Pf(14), chip.Y + Pf(14), Pf(28), Pf(28)), UHostTheme.Accent);

            int x = Px(24 + 56 + 18);
            TextRenderer.DrawText(g, "SITE", UHostTheme.SectionLabelFont, new Point(x, Px(26)), UHostTheme.TextMuted, TextFormatFlags.NoPadding);
            int nameTop = Px(26) + TextLayout.LineHeight(UHostTheme.SectionLabelFont) + Px(2);
            int maxName = Math.Max(Px(60), _browse.Left - x - Px(140));
            TextRenderer.DrawText(g, SiteName, UHostTheme.SiteTitleFont, new Rectangle(x, nameTop - Px(4), maxName, TextLayout.LineHeight(UHostTheme.SiteTitleFont)), UHostTheme.Text,
                TextFormatFlags.NoPadding | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            int nameWidth = Math.Min(maxName, TextRenderer.MeasureText(g, SiteName, UHostTheme.SiteTitleFont, Size.Empty, TextFormatFlags.NoPadding).Width);

            if (Running.HasValue)
            {
                string state = Running.Value ? "Running" : "Stopped";
                int pillWidth = TextRenderer.MeasureText(g, state, UHostTheme.UiFontSemibold).Width + Px(26);
                var pill = new Rectangle(x + nameWidth + Px(14), nameTop + Px(6), pillWidth, Px(24));
                UHostTheme.FillRounded(g, pill, pill.Height / 2f, Running.Value ? UHostTheme.SuccessPillBg : UHostTheme.NeutralPillBg);
                UHostTheme.DrawDot(g, new PointF(pill.X + Pf(12), pill.Y + pill.Height / 2f), Pf(6), Running.Value ? UHostTheme.Success : UHostTheme.TextSubtle);
                TextRenderer.DrawText(g, state, UHostTheme.UiFontSemibold, new Rectangle(pill.X + Px(20), pill.Y, pill.Width - Px(22), pill.Height),
                    Running.Value ? UHostTheme.SuccessText : UHostTheme.NeutralPillText, TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
            }

            if (Details.Count == 0)
            {
                return;
            }

            int cellWidth = CellWidth;
            var cells = LayoutDetails(cellWidth);
            var grid = new Rectangle(Px(24), GridTop, cellWidth * cells.Count, Height - GridTop - Px(24));
            UHostTheme.FillRounded(g, grid, Pf(UHostTheme.RadiusTile), UHostTheme.BgSurfaceRaised, UHostTheme.BorderSubtle);
            using (var pen = new Pen(UHostTheme.BorderSubtle))
            {
                for (int i = 0; i < cells.Count; i++)
                {
                    int cx = grid.X + i * cellWidth;
                    if (i > 0)
                    {
                        g.DrawLine(pen, cx, grid.Y, cx, grid.Bottom - 1);
                    }

                    TextRenderer.DrawText(g, cells[i].Label, UHostTheme.UiFontSmall, new Point(cx + Px(16), grid.Y + Px(16)), UHostTheme.TextMuted, TextFormatFlags.NoPadding);
                    TextLayout.DrawLines(g, cells[i].Lines, UHostTheme.MonoFont, new Point(cx + Px(16), grid.Y + Px(16) + TextLayout.LineHeight(UHostTheme.UiFontSmall) + Px(6)), UHostTheme.TextSecondary);
                }
            }
        }
    }

    // ---- Actions -------------------------------------------------------------------------------------------------------

    /// <summary>One command of the Actions panel; wraps an existing command (enabled state included).</summary>
    internal sealed class ActionCommand
    {
        public ActionCommand(string text, string icon, bool enabled, Action invoke)
        {
            Text = text;
            Icon = icon;
            Enabled = enabled;
            Invoke = invoke;
        }

        public string Text { get; }

        public string Icon { get; }

        public bool Enabled { get; }

        public Action Invoke { get; }
    }

    /// <summary>Action row: 36 px, icon + text; hover tints the row and turns the icon green.</summary>
    internal sealed class ActionRow : UHostClickable
    {
        private readonly ActionCommand _command;

        public ActionRow(ActionCommand command)
        {
            _command = command;
            Text = command.Text;
            Enabled = command.Enabled;
            Height = Px(UHostTheme.ActionRowHeight);
            AccessibleName = command.Text;
            AccessibleRole = AccessibleRole.MenuItem;
            Click += (s, e) => _command.Invoke();
        }

        public string Detail { get; set; }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            var r = ClientRectangle;
            if (Hover)
            {
                UHostTheme.FillRounded(g, r, Pf(UHostTheme.RadiusControl), UHostTheme.BgControl);
            }

            var iconColor = !Enabled ? UHostTheme.TextDisabled : Hover ? UHostTheme.Accent : UHostTheme.TextSubtle;
            SvgIcon.Draw(g, _command.Icon ?? "actions/chevron-right", new RectangleF(Pf(10), (Height - Pf(16)) / 2f, Pf(16), Pf(16)), iconColor);
            int detailWidth = 0;
            if (!string.IsNullOrEmpty(Detail))
            {
                detailWidth = TextRenderer.MeasureText(g, Detail, UHostTheme.MonoFontSmall).Width;
                TextRenderer.DrawText(g, Detail, UHostTheme.MonoFontSmall, new Rectangle(Width - detailWidth - Px(10), 0, detailWidth, Height), UHostTheme.TextSubtle,
                    TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }

            TextRenderer.DrawText(g, Text, UHostTheme.UiFont, new Rectangle(Px(36), 0, Width - Px(46) - detailWidth, Height),
                !Enabled ? UHostTheme.TextDisabled : Hover ? UHostTheme.Text : UHostTheme.TextSecondary,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            if (ShowFocus)
            {
                UHostTheme.DrawFocusRing(g, r, Pf(UHostTheme.RadiusControl));
            }
        }
    }

    /// <summary>Restart / Start / Stop: 56 px tall, icon above label; disabled at 38% opacity.</summary>
    internal sealed class ManageButton : UHostClickable
    {
        private readonly ActionCommand _command;
        private readonly Color _iconColor;

        public ManageButton(ActionCommand command, Color iconColor)
        {
            _command = command;
            _iconColor = iconColor;
            Text = command.Text;
            Enabled = command.Enabled;
            Height = Px(56);
            AccessibleName = command.Text;
            AccessibleRole = AccessibleRole.PushButton;
            Click += (s, e) => _command.Invoke();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            var r = ClientRectangle;
            var parent = Parent?.BackColor ?? UHostTheme.BgSurface;
            g.Clear(parent);
            double opacity = Enabled ? 1 : 0.38;
            Color Fade(Color c) => UHostTheme.Blend(c, parent, opacity);
            UHostTheme.FillRounded(g, r, Pf(10), Fade(UHostTheme.BgControl), Hover ? UHostTheme.Accent : Fade(UHostTheme.BorderControl));
            SvgIcon.Draw(g, _command.Icon, new RectangleF((Width - Pf(16)) / 2f, Pf(10), Pf(16), Pf(16)), Fade(_iconColor));
            TextRenderer.DrawText(g, Text, UHostTheme.UiFontSmall, new Rectangle(0, Px(30), Width, Px(20)), Fade(UHostTheme.TextSecondary),
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            if (ShowFocus)
            {
                UHostTheme.DrawFocusRing(g, r, Pf(10));
            }
        }
    }

    /// <summary>Section title inside the Actions panel ("Edit site", "Configure", …).</summary>
    internal sealed class ActionHeading : UHostControl
    {
        public ActionHeading(string text, bool uppercase)
        {
            Text = text;
            Uppercase = uppercase;
            Height = Px(uppercase ? 44 : 40);
        }

        public bool Uppercase { get; }

        protected override void OnPaint(PaintEventArgs e)
        {
            var font = Uppercase ? UHostTheme.SectionLabelFont : UHostTheme.UiFontSemibold;
            TextRenderer.DrawText(e.Graphics, Uppercase ? Text.ToUpperInvariant() : Text, font, new Rectangle(Px(8), 0, Width - Px(8), Height - Px(4)),
                Uppercase ? UHostTheme.TextMuted : UHostTheme.Text, TextFormatFlags.Left | TextFormatFlags.Bottom | TextFormatFlags.NoPrefix);
        }
    }

    /// <summary>"Manage website" card: Restart/Start/Stop buttons, then Browse and Advanced Settings rows.</summary>
    internal sealed class ManageCard : UHostControl
    {
        private readonly List<ManageButton> _buttons = new List<ManageButton>();
        private readonly List<ActionRow> _rows = new List<ActionRow>();

        public ManageCard(IEnumerable<ManageButton> buttons, IEnumerable<ActionRow> rows)
        {
            BackColor = UHostTheme.BgSurface;
            _buttons.AddRange(buttons);
            _rows.AddRange(rows);
            foreach (var b in _buttons)
            {
                Controls.Add(b);
            }

            foreach (var r in _rows)
            {
                Controls.Add(r);
            }
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            int pad = Px(14);
            int y = pad + Px(30);
            if (_buttons.Count > 0)
            {
                int gap = Px(8);
                int w = (Width - 2 * pad - gap * (_buttons.Count - 1)) / _buttons.Count;
                for (int i = 0; i < _buttons.Count; i++)
                {
                    _buttons[i].SetBounds(pad + i * (w + gap), y, w, _buttons[i].Height);
                }

                y += _buttons[0].Height + Px(10);
            }

            foreach (var row in _rows)
            {
                row.SetBounds(pad - Px(4), y, Width - 2 * pad + Px(8), row.Height);
                y += row.Height;
            }

            int height = y + pad - Px(4);
            if (Height != height)
            {
                Height = height;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(UHostTheme.BgPanel);
            UHostTheme.FillRounded(g, ClientRectangle, Pf(UHostTheme.RadiusTile), UHostTheme.BgSurface, UHostTheme.BorderSubtle);
            TextRenderer.DrawText(g, "Manage website", UHostTheme.UiFontSemibold, new Point(Px(14), Px(16)), UHostTheme.Text, TextFormatFlags.NoPadding);
        }
    }

    /// <summary>Actions panel (280 px): scrollable stack of the card, headings and rows; Help pinned at the bottom.</summary>
    internal sealed class ActionsPanel : Panel
    {
        private readonly Panel _stack;
        private readonly Panel _footer;

        public ActionsPanel()
        {
            Tag = UHostTheme.NoThemeTag;
            BackColor = UHostTheme.BgPanel;
            Padding = new Padding(LogicalToDeviceUnits(14), 0, LogicalToDeviceUnits(14), LogicalToDeviceUnits(10));
            _footer = new Panel { Dock = DockStyle.Bottom, Height = 0, BackColor = UHostTheme.BgPanel, Tag = UHostTheme.NoThemeTag };
            _footer.Padding = new Padding(0, LogicalToDeviceUnits(6), 0, 0);
            _footer.Paint += (s, e) =>
            {
                using (var pen = new Pen(UHostTheme.BorderSubtle))
                {
                    e.Graphics.DrawLine(pen, 0, 0, _footer.Width, 0); // separates Help from the scrolling list
                }
            };
            _stack = new Panel { Dock = DockStyle.Fill, AutoScroll = true, BackColor = UHostTheme.BgPanel, Tag = UHostTheme.NoThemeTag };
            Controls.Add(_footer);
            Controls.Add(_stack);
            _stack.BringToFront(); // Fill docks after the bottom footer
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            using (var pen = new Pen(UHostTheme.Border))
            {
                e.Graphics.DrawLine(pen, 0, 0, 0, Height);
            }
        }

        public void SetContent(IList<Control> items, IList<Control> footer)
        {
            SuspendLayout();
            Clear(_stack);
            Clear(_footer);

            // Dock=Top stacks in reverse z-order: add from the last to the first.
            var all = new List<Control> { new ActionHeading("Actions", true) };
            all.AddRange(items);
            for (int i = all.Count - 1; i >= 0; i--)
            {
                all[i].Dock = DockStyle.Top;
                _stack.Controls.Add(all[i]);
            }

            int footerHeight = 0;
            for (int i = footer.Count - 1; i >= 0; i--)
            {
                footer[i].Dock = DockStyle.Top;
                _footer.Controls.Add(footer[i]);
                footerHeight += footer[i].Height;
            }

            _footer.Height = footerHeight + _footer.Padding.Vertical;
            for (int i = 0; i < all.Count; i++)
            {
                all[i].TabIndex = i;
            }

            ResumeLayout(true);
        }

        private static void Clear(Control host)
        {
            var old = host.Controls.Cast<Control>().ToList();
            host.Controls.Clear();
            foreach (var control in old)
            {
                control.Dispose();
            }
        }
    }

    /// <summary>Vertical spacer for the Actions stack.</summary>
    internal sealed class Spacer : Control
    {
        public Spacer(int height)
        {
            Height = height;
            Tag = UHostTheme.NoThemeTag;
            BackColor = UHostTheme.BgPanel;
        }
    }
}
