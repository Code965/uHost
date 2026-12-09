// Copyright (c) 2026 uHost contributors.
//
// uHost light theme (white/green, dark-green title bar): the single place for colors, fonts and sizes
// (docs/design/uhost-redesign-green/tokens/tokens.json).
// Nothing outside this class should hardcode a color. Apply() themes any form, page or dialog recursively without
// changing behavior; the redesigned shell and site page add their own controls on top.

namespace UrbiStat.uHost.Ui
{
    using System;
    using System.Drawing;
    using System.Drawing.Drawing2D;
    using System.Drawing.Text;
    using System.Runtime.InteropServices;
    using System.Windows.Forms;

    public static class UHostTheme
    {
        // ---- color tokens (light theme, white/green) -----------------------------------------------------------
        public static readonly Color Accent = Hex(0x15803D);
        public static readonly Color AccentHover = Hex(0x166534);
        public static readonly Color AccentText = Hex(0x166534);
        public static readonly Color AccentSoft = Hex(0xE7F4EC);       // icon chips
        public static readonly Color AccentSelected = Hex(0xE3F2E8);   // selected tree row / checked button
        public static readonly Color AccentBright = Hex(0x4ADE80);     // only on the deep green title bar
        public static readonly Color OnAccent = Hex(0xFFFFFF);
        public static readonly Color PortOnSelected = Hex(0x3F7A57);

        // Title bar: the only dark surface.
        public static readonly Color TitleBar = Hex(0x0B3B2C);
        public static readonly Color TitleBarText = Hex(0xFFFFFF);
        public static readonly Color TitleBarMuted = Hex(0xCFE3DA);
        public static readonly Color TitleBarSubtle = Hex(0xA7C4B8);
        public static readonly Color TitleBarField = Blend(Color.White, Hex(0x0B3B2C), 0.08);
        public static readonly Color TitleBarFieldBorder = Blend(Color.White, Hex(0x0B3B2C), 0.18);
        public static readonly Color TitleBarHover = Blend(Color.White, Hex(0x0B3B2C), 0.10);
        public static readonly Color TitleBarSeparator = Blend(Color.White, Hex(0x0B3B2C), 0.20);

        public static readonly Color BgChrome = Hex(0xFFFFFF);         // status bar, drop-downs
        public static readonly Color BgApp = Hex(0xF6F8F7);
        public static readonly Color BgPanel = Hex(0xFFFFFF);
        public static readonly Color BgCard = Hex(0xFFFFFF);
        public static readonly Color BgSurface = Hex(0xFFFFFF);
        public static readonly Color BgSurfaceRaised = Hex(0xFAFBFA);
        public static readonly Color BgControl = Hex(0xF4F6F5);
        public static readonly Color BgHover = Hex(0xEAF0EC);
        public static readonly Color BgTileHover = Hex(0xF1F8F3);
        public static readonly Color BgRowHover = Hex(0xF1F4F2);

        public static readonly Color Border = Hex(0xE3E8E5);
        public static readonly Color BorderSubtle = Hex(0xE3E8E5);
        public static readonly Color BorderControl = Hex(0xD6DDD9);
        public static readonly Color BorderStrong = Hex(0xC9D2CD);

        public static readonly Color Text = Hex(0x111814);
        public static readonly Color TextSecondary = Hex(0x2E3A34);
        public static readonly Color TextSegment = Hex(0x3F4A44);
        public static readonly Color TextMuted = Hex(0x56615B);
        public static readonly Color TextSubtle = Hex(0x66706B);
        public static readonly Color TextDisabled = Hex(0xA3ADA8);
        public static readonly Color Placeholder = Hex(0x7A847F);
        public static readonly Color MenuText = TitleBarMuted;

        public static readonly Color Success = Hex(0x16A34A);
        public static readonly Color SuccessText = Hex(0x166534);
        public static readonly Color SuccessPillBg = Hex(0xDCFCE7);
        public static readonly Color Danger = Hex(0xE5484D);
        public static readonly Color NeutralPillBg = Hex(0xEEF1EF);
        public static readonly Color NeutralPillText = Hex(0x3F4A44);
        public static readonly Color NeutralDot = Hex(0x66706B);

        // ---- sizes ----------------------------------------------------------------------------------------------
        public const int TitleBarHeight = 48;
        public const int BreadcrumbBarHeight = 52;
        public const int StatusBarHeight = 30;
        public const int ConnectionsPanelWidth = 272;
        public const int ActionsPanelWidth = 280;
        public const int TreeRowHeight = 32;
        public const int ActionRowHeight = 36;
        public const int FeatureTileMinWidth = 220;
        public const int FeatureTileMinHeight = 76;
        public const int RadiusControl = 8;
        public const int RadiusTile = 12;
        public const int RadiusCard = 16;

        // ---- fonts (Inter / Space Grotesk / JetBrains Mono when installed, otherwise the documented fallbacks) ------
        public static readonly Font UiFont = CreateFont(new[] { "Inter", "Segoe UI" }, 9.75f, FontStyle.Regular);           // 13 px
        public static readonly Font UiFontSmall = CreateFont(new[] { "Inter", "Segoe UI" }, 9f, FontStyle.Regular);         // 12 px
        public static readonly Font UiFontSemibold = CreateFont(new[] { "Inter SemiBold", "Segoe UI Semibold" }, 9.75f, FontStyle.Regular);
        public static readonly Font TileTitleFont = CreateFont(new[] { "Inter SemiBold", "Segoe UI Semibold" }, 10.5f, FontStyle.Regular); // 14 px
        public static readonly Font SectionLabelFont = CreateFont(new[] { "Inter SemiBold", "Segoe UI Semibold" }, 9f, FontStyle.Regular);
        public static readonly Font WordmarkFont = CreateFont(new[] { "Space Grotesk", "Segoe UI" }, 12.75f, FontStyle.Bold); // 17 px
        public static readonly Font DisplayFont = CreateFont(new[] { "Space Grotesk", "Segoe UI Semibold" }, 15f, FontStyle.Regular); // 20 px
        public static readonly Font SiteTitleFont = CreateFont(new[] { "Space Grotesk", "Segoe UI Semibold" }, 24f, FontStyle.Regular); // 32 px
        public static readonly Font MonoFont = CreateFont(new[] { "JetBrains Mono", "Cascadia Mono", "Consolas" }, 9.75f, FontStyle.Regular);
        public static readonly Font MonoFontSmall = CreateFont(new[] { "JetBrains Mono", "Cascadia Mono", "Consolas" }, 8.25f, FontStyle.Regular);

        private static ToolStripRenderer _renderer;
        private static Icon _appIcon;

        /// <summary>The uHost application icon (brand/uhost.ico, 16-256 px).</summary>
        public static Icon AppIcon
        {
            get
            {
                if (_appIcon == null)
                {
                    using (var stream = typeof(UHostTheme).Assembly.GetManifestResourceStream("UrbiStat.uHost.Ui.Assets.brand.uhost.ico"))
                    {
                        _appIcon = stream == null ? null : new Icon(stream);
                    }
                }

                return _appIcon;
            }
        }

        public static ToolStripRenderer Renderer => _renderer ?? (_renderer = new UHostToolStripRenderer());

        /// <summary>Process-wide setup: light (classic) system colors for native controls and the uHost tool strip renderer.</summary>
        public static void Initialize()
        {
#pragma warning disable WFO5001 // color mode API is marked experimental in WinForms
            Application.SetColorMode(SystemColorMode.Classic);
#pragma warning restore WFO5001
            ToolStripManager.Renderer = Renderer;
        }

        /// <summary>Themes a control tree in place. Only colors, fonts of chrome and renderers change.</summary>
        public static void Apply(Control root)
        {
            if (root == null || Equals(root.Tag, NoThemeTag))
            {
                return;
            }

            if (root is Form form)
            {
                form.BackColor = BgApp;
                form.ForeColor = Text;
                UseDarkTitleBar(form);
            }

            ApplyControl(root);
            foreach (Control child in root.Controls)
            {
                Apply(child);
            }
        }

        /// <summary>Marks a control (and its subtree) as already custom drawn: Apply leaves it alone.</summary>
        public static readonly object NoThemeTag = new object();

        private static void ApplyControl(Control control)
        {
            switch (control)
            {
                case ToolStrip strip:
                    strip.Renderer = Renderer;
                    strip.BackColor = strip is StatusStrip ? BgChrome : BgPanel;
                    strip.ForeColor = TextSecondary;
                    foreach (ToolStripItem item in strip.Items)
                    {
                        ApplyItem(item);
                    }

                    break;
                case TreeView tree:
                    tree.BackColor = BgPanel;
                    tree.ForeColor = TextSecondary;
                    tree.LineColor = TextSubtle;
                    tree.BorderStyle = BorderStyle.None;
                    break;
                case ListView list:
                    list.BackColor = BgApp;
                    list.ForeColor = TextSecondary;
                    break;
                case TextBoxBase text:
                    text.BackColor = BgSurface;
                    text.ForeColor = Text;
                    break;
                case ComboBox combo:
                    combo.BackColor = BgSurface;
                    combo.ForeColor = Text;
                    combo.FlatStyle = FlatStyle.Flat;
                    break;
                case ListBox listBox:
                    listBox.BackColor = BgSurface;
                    listBox.ForeColor = Text;
                    break;
                case DataGridView grid:
                    grid.BackgroundColor = BgApp;
                    grid.GridColor = Border;
                    grid.DefaultCellStyle.BackColor = BgSurface;
                    grid.DefaultCellStyle.ForeColor = Text;
                    grid.DefaultCellStyle.SelectionBackColor = AccentSelectedOpaque(BgSurface);
                    grid.DefaultCellStyle.SelectionForeColor = AccentText;
                    grid.ColumnHeadersDefaultCellStyle.BackColor = BgPanel;
                    grid.ColumnHeadersDefaultCellStyle.ForeColor = TextMuted;
                    grid.EnableHeadersVisualStyles = false;
                    break;
                case PropertyGrid property:
                    property.BackColor = BgPanel;
                    property.ViewBackColor = BgSurface;
                    property.ViewForeColor = Text;
                    property.LineColor = Border;
                    property.CategoryForeColor = TextMuted;
                    property.HelpBackColor = BgPanel;
                    property.HelpForeColor = TextSecondary;
                    property.CommandsBackColor = BgPanel;
                    property.CommandsForeColor = TextSecondary;
                    break;
                case ButtonBase button:
                    if (button is Button)
                    {
                        button.FlatStyle = FlatStyle.Flat;
                        button.FlatAppearance.BorderColor = BorderStrong;
                        button.FlatAppearance.MouseOverBackColor = BgHover;
                        button.FlatAppearance.MouseDownBackColor = BgControl;
                        button.BackColor = BgControl;
                    }
                    else
                    {
                        button.BackColor = Color.Transparent;
                    }

                    button.ForeColor = TextSecondary;
                    break;
                case LinkLabel link:
                    link.LinkColor = AccentText;
                    link.ActiveLinkColor = AccentHover;
                    link.VisitedLinkColor = AccentText;
                    break;
                case SplitContainer split:
                    split.BackColor = Border;
                    split.Panel1.BackColor = BgApp;
                    split.Panel2.BackColor = BgApp;
                    break;
                case TabPage tab:
                    tab.BackColor = BgApp;
                    tab.ForeColor = Text;
                    break;
                case Label label:
                    label.ForeColor = label.Enabled ? TextSecondary : TextDisabled;
                    if (label.BackColor != Color.Transparent)
                    {
                        label.BackColor = Color.Transparent;
                    }

                    break;
                case Panel _:
                case GroupBox _:
                case ContainerControl _: // pages, user controls and forms
                    control.BackColor = BgApp;
                    control.ForeColor = TextSecondary;
                    break;
            }

            if (control.ContextMenuStrip != null)
            {
                control.ContextMenuStrip.Renderer = Renderer;
            }
        }

        private static void ApplyItem(ToolStripItem item)
        {
            item.ForeColor = item.Enabled ? TextSecondary : TextDisabled;
            if (item is ToolStripDropDownItem dropDown)
            {
                dropDown.DropDown.Renderer = Renderer;
                foreach (ToolStripItem child in dropDown.DropDownItems)
                {
                    ApplyItem(child);
                }
            }
        }

        /// <summary>Selection background for controls without alpha (the light theme's selection color is already opaque).</summary>
        public static Color AccentSelectedOpaque(Color background)
        {
            return AccentSelected;
        }

        public static Color Blend(Color top, Color bottom, double amount)
        {
            return Color.FromArgb(
                (int)Math.Round(top.R * amount + bottom.R * (1 - amount)),
                (int)Math.Round(top.G * amount + bottom.G * (1 - amount)),
                (int)Math.Round(top.B * amount + bottom.B * (1 - amount)));
        }

        public static GraphicsPath RoundedRect(RectangleF bounds, float radius)
        {
            var path = new GraphicsPath();
            float d = Math.Min(radius * 2, Math.Min(bounds.Width, bounds.Height));
            if (d <= 0)
            {
                path.AddRectangle(bounds);
                return path;
            }

            path.AddArc(bounds.X, bounds.Y, d, d, 180, 90);
            path.AddArc(bounds.Right - d, bounds.Y, d, d, 270, 90);
            path.AddArc(bounds.Right - d, bounds.Bottom - d, d, d, 0, 90);
            path.AddArc(bounds.X, bounds.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        /// <summary>Fills and optionally strokes a rounded rectangle with antialiasing.</summary>
        public static void FillRounded(Graphics g, RectangleF bounds, float radius, Color fill, Color? border = null, float borderWidth = 1f)
        {
            var mode = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var inner = border.HasValue ? new RectangleF(bounds.X + 0.5f, bounds.Y + 0.5f, bounds.Width - 1, bounds.Height - 1) : bounds;
            using (var path = RoundedRect(inner, radius))
            {
                if (fill.A > 0)
                {
                    using (var brush = new SolidBrush(fill))
                    {
                        g.FillPath(brush, path);
                    }
                }

                if (border.HasValue)
                {
                    using (var pen = new Pen(border.Value, borderWidth))
                    {
                        g.DrawPath(pen, path);
                    }
                }
            }

            g.SmoothingMode = mode;
        }

        /// <summary>Two-pixel green focus ring with a 2 px offset (keyboard focus).</summary>
        public static void DrawFocusRing(Graphics g, Rectangle bounds, float radius)
        {
            var ring = new RectangleF(bounds.X + 1, bounds.Y + 1, bounds.Width - 2, bounds.Height - 2);
            FillRounded(g, ring, radius, Color.Transparent, Accent, 2f);
        }

        public static void DrawDot(Graphics g, PointF center, float diameter, Color color)
        {
            var mode = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            using (var brush = new SolidBrush(color))
            {
                g.FillEllipse(brush, center.X - diameter / 2, center.Y - diameter / 2, diameter, diameter);
            }

            g.SmoothingMode = mode;
        }

        public static void DrawText(Graphics g, string text, Font font, Rectangle bounds, Color color, TextFormatFlags flags = TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix)
        {
            TextRenderer.DrawText(g, text, font, bounds, color, flags);
        }

        // ---- native title bar: deep green caption (Windows 11), dark mode for light caption buttons on older builds -----------------------------------------------------------------------------------
        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

        private const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;
        private const int DWMWA_CAPTION_COLOR = 35;
        private const int DWMWA_TEXT_COLOR = 36;

        public static void UseDarkTitleBar(Form form)
        {
            if (form.IsHandleCreated)
            {
                SetDarkTitleBar(form.Handle);
            }
            else
            {
                form.HandleCreated += (s, e) => SetDarkTitleBar(((Form)s).Handle);
            }
        }

        private static void SetDarkTitleBar(IntPtr handle)
        {
            try
            {
                int on = 1;
                DwmSetWindowAttribute(handle, DWMWA_USE_IMMERSIVE_DARK_MODE, ref on, sizeof(int));
                int caption = ColorTranslator.ToWin32(TitleBar);
                DwmSetWindowAttribute(handle, DWMWA_CAPTION_COLOR, ref caption, sizeof(int)); // Windows 11 only; ignored elsewhere
                int text = ColorTranslator.ToWin32(TitleBarText);
                DwmSetWindowAttribute(handle, DWMWA_TEXT_COLOR, ref text, sizeof(int));
            }
            catch (DllNotFoundException)
            {
                // Cosmetic only.
            }
        }

        private static Color Hex(int rgb)
        {
            return Color.FromArgb(255, (rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
        }

        private static Font CreateFont(string[] families, float size, FontStyle style)
        {
            using (var installed = new InstalledFontCollection())
            {
                foreach (var name in families)
                {
                    foreach (var family in installed.Families)
                    {
                        if (string.Equals(family.Name, name, StringComparison.OrdinalIgnoreCase))
                        {
                            return new Font(family.Name, size, style, GraphicsUnit.Point);
                        }
                    }
                }
            }

            return new Font(FontFamily.GenericSansSerif, size, style, GraphicsUnit.Point);
        }
    }
}
