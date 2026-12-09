// Copyright (c) 2026 uHost contributors.
//
// Small custom-drawn controls of the uHost redesign (docs/design/uhost-redesign-green/IMPLEMENTATION.md §4-5).
// They only present and forward clicks: every command they trigger is an existing uHost command.

// Code-only controls (never serialized by the designer).
#pragma warning disable WFO1000

namespace UrbiStat.uHost.Ui
{
    using System;
    using System.Drawing;
    using System.Windows.Forms;

    /// <summary>Base class: double buffered, themed, focus-aware custom control.</summary>
    public abstract class UHostControl : Control
    {
        private bool _hover;
        private bool _pressed;

        protected UHostControl()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint |
                     ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            BackColor = Color.Transparent;
            ForeColor = UHostTheme.TextSecondary;
            Font = UHostTheme.UiFont;
            Tag = UHostTheme.NoThemeTag;
        }

        /// <summary>Logical (96 dpi) pixels to device pixels.</summary>
        protected int Px(float value) => (int)Math.Round(value * DeviceDpi / 96f);

        protected float Pf(float value) => value * DeviceDpi / 96f;

        protected bool Hover => _hover && Enabled;

        protected bool Pressed => _pressed && Enabled;

        protected bool ShowFocus => Focused && ShowFocusCues;

        protected override void OnMouseEnter(EventArgs e)
        {
            _hover = true;
            Invalidate();
            base.OnMouseEnter(e);
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            _hover = false;
            _pressed = false;
            Invalidate();
            base.OnMouseLeave(e);
        }

        protected override void OnMouseDown(MouseEventArgs e)
        {
            _pressed = e.Button == MouseButtons.Left;
            Invalidate();
            base.OnMouseDown(e);
        }

        protected override void OnMouseUp(MouseEventArgs e)
        {
            _pressed = false;
            Invalidate();
            base.OnMouseUp(e);
        }

        protected override void OnGotFocus(EventArgs e)
        {
            Invalidate();
            base.OnGotFocus(e);
        }

        protected override void OnLostFocus(EventArgs e)
        {
            Invalidate();
            base.OnLostFocus(e);
        }

        protected override void OnEnabledChanged(EventArgs e)
        {
            Invalidate();
            base.OnEnabledChanged(e);
        }

        protected override void OnTextChanged(EventArgs e)
        {
            Invalidate();
            base.OnTextChanged(e);
        }
    }

    /// <summary>Clickable control reachable with Tab, activated with Enter or Space.</summary>
    public abstract class UHostClickable : UHostControl
    {
        private readonly ToolTip _toolTip = new ToolTip();
        private string _toolTipText;

        protected UHostClickable()
        {
            SetStyle(ControlStyles.Selectable | ControlStyles.StandardClick, true);
            TabStop = true;
            Cursor = Cursors.Hand;
        }

        /// <summary>Tooltip and accessible name (icon-only buttons must have one).</summary>
        public string ToolTipText
        {
            get => _toolTipText;
            set
            {
                _toolTipText = value;
                AccessibleName = value;
                _toolTip.SetToolTip(this, value);
            }
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Enter || e.KeyCode == Keys.Space)
            {
                e.Handled = true;
                if (Enabled)
                {
                    OnClick(EventArgs.Empty);
                }
            }

            base.OnKeyDown(e);
        }

        protected override bool IsInputKey(Keys keyData)
        {
            return keyData == Keys.Enter || keyData == Keys.Space || base.IsInputKey(keyData);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _toolTip.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    /// <summary>Square icon button (36 or 32 px): Back, Forward, Refresh, Add connection, Save, Disconnect, More.</summary>
    public sealed class IconButton : UHostClickable
    {
        private string _icon;

        public IconButton(string icon, string toolTip, int size = 36)
        {
            _icon = icon;
            ToolTipText = toolTip;
            Size = new Size(Px(size), Px(size));
            AccessibleRole = AccessibleRole.PushButton;
        }

        public string IconName
        {
            get => _icon;
            set
            {
                _icon = value;
                Invalidate();
            }
        }

        public Color? IconColor { get; set; }

        protected override void OnPaint(PaintEventArgs e)
        {
            var bounds = ClientRectangle;
            if (Hover || Pressed)
            {
                UHostTheme.FillRounded(e.Graphics, bounds, Pf(UHostTheme.RadiusControl), Pressed ? UHostTheme.BgControl : UHostTheme.BgHover);
            }

            var color = !Enabled ? UHostTheme.TextDisabled : Hover ? UHostTheme.Text : IconColor ?? UHostTheme.TextMuted;
            int icon = Width >= Px(36) ? Px(18) : Px(16);
            SvgIcon.Draw(e.Graphics, _icon, new RectangleF((Width - icon) / 2f, (Height - icon) / 2f, icon, icon), color);
            if (ShowFocus)
            {
                UHostTheme.DrawFocusRing(e.Graphics, bounds, Pf(UHostTheme.RadiusControl));
            }
        }
    }

    public enum UHostButtonStyle
    {
        Primary,
        Secondary,
    }

    /// <summary>Text button with optional icon: primary (green, white text) or secondary (bordered).</summary>
    public sealed class UHostButton : UHostClickable
    {
        public UHostButton(string text, string icon, UHostButtonStyle style)
        {
            Text = text;
            IconName = icon;
            Style = style;
            Height = Px(40);
            AccessibleRole = AccessibleRole.PushButton;
            Font = UHostTheme.UiFontSemibold;
        }

        public string IconName { get; set; }

        public UHostButtonStyle Style { get; }

        public int PreferredWidth
        {
            get
            {
                int text = TextRenderer.MeasureText(Text ?? string.Empty, Font).Width;
                return text + Px(32) + (IconName != null ? Px(26) : 0);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var bounds = ClientRectangle;
            Color fore;
            if (Style == UHostButtonStyle.Primary)
            {
                var back = !Enabled ? UHostTheme.BgControl : Hover ? UHostTheme.AccentHover : UHostTheme.Accent;
                UHostTheme.FillRounded(e.Graphics, bounds, Pf(10), back);
                fore = Enabled ? UHostTheme.OnAccent : UHostTheme.TextDisabled;
            }
            else
            {
                UHostTheme.FillRounded(e.Graphics, bounds, Pf(10), Pressed ? UHostTheme.BgHover : UHostTheme.BgControl, Hover ? UHostTheme.Accent : UHostTheme.BorderStrong);
                fore = Enabled ? UHostTheme.TextSecondary : UHostTheme.TextDisabled;
            }

            int textWidth = TextRenderer.MeasureText(Text ?? string.Empty, Font).Width;
            int iconSpace = IconName != null ? Px(24) : 0;
            int x = (Width - textWidth - iconSpace) / 2;
            if (IconName != null)
            {
                SvgIcon.Draw(e.Graphics, IconName, new RectangleF(x, (Height - Pf(18)) / 2f, Pf(18), Pf(18)), fore);
            }

            TextRenderer.DrawText(e.Graphics, Text, Font, new Rectangle(x + iconSpace, 0, textWidth + 4, Height), fore,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
            if (ShowFocus)
            {
                UHostTheme.DrawFocusRing(e.Graphics, bounds, Pf(10));
            }
        }
    }

    /// <summary>Text box with leading icon, placeholder, 8 px radius and green border on focus.</summary>
    public sealed class FilterBox : UHostControl
    {
        private readonly TextBox _text;
        private readonly string _icon;
        private readonly string _placeholder;

        public FilterBox(string icon, string placeholder, int height = 38)
        {
            _icon = icon;
            _placeholder = placeholder;
            Height = Px(height);
            BackColor = UHostTheme.BgSurface;
            _text = new TextBox
            {
                BorderStyle = BorderStyle.None,
                BackColor = UHostTheme.BgSurface,
                ForeColor = UHostTheme.Text,
                Font = UHostTheme.UiFont,
                Tag = UHostTheme.NoThemeTag,
                PlaceholderText = placeholder,
                AccessibleName = placeholder,
            };
            _text.TextChanged += (s, e) => OnTextChanged(e);
            _text.GotFocus += (s, e) => Invalidate();
            _text.LostFocus += (s, e) => Invalidate();
            _text.KeyDown += (s, e) => OnKeyDown(e);
            Controls.Add(_text);
            Cursor = Cursors.IBeam;
        }

        public override string Text
        {
            get => _text?.Text ?? string.Empty;
            set
            {
                if (_text != null)
                {
                    _text.Text = value;
                }
            }
        }

        public TextBox Inner => _text;

        public string Placeholder => _placeholder;

        protected override void OnClick(EventArgs e)
        {
            _text.Focus();
            base.OnClick(e);
        }

        protected override void OnLayout(LayoutEventArgs levent)
        {
            base.OnLayout(levent);
            if (_text != null)
            {
                _text.SetBounds(Px(36), (Height - _text.PreferredHeight) / 2 + 1, Math.Max(10, Width - Px(46)), _text.PreferredHeight);
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            var parentBack = Parent?.BackColor ?? UHostTheme.BgApp;
            using (var brush = new SolidBrush(parentBack))
            {
                e.Graphics.FillRectangle(brush, ClientRectangle);
            }

            bool focused = _text.Focused;
            UHostTheme.FillRounded(e.Graphics, ClientRectangle, Pf(UHostTheme.RadiusControl), UHostTheme.BgSurface, focused ? UHostTheme.Accent : UHostTheme.BorderControl);
            SvgIcon.Draw(e.Graphics, _icon, new RectangleF(Pf(13), (Height - Pf(16)) / 2f, Pf(16), Pf(16)), focused ? UHostTheme.Accent : UHostTheme.Placeholder);
        }
    }

    /// <summary>Two-option segmented control (By category | A–Z); the active option is green with white text.</summary>
    public sealed class SegmentedControl : UHostClickable
    {
        private readonly string[] _options;
        private int _selected;

        public SegmentedControl(params string[] options)
        {
            _options = options;
            Height = Px(38);
            Font = UHostTheme.UiFontSemibold;
            AccessibleRole = AccessibleRole.PageTabList;
            AccessibleName = string.Join(" / ", options);
            Width = Measure();
        }

        public event EventHandler SelectedIndexChanged;

        public int SelectedIndex
        {
            get => _selected;
            set
            {
                if (value == _selected || value < 0 || value >= _options.Length)
                {
                    return;
                }

                _selected = value;
                Invalidate();
                SelectedIndexChanged?.Invoke(this, EventArgs.Empty);
            }
        }

        private int Measure()
        {
            int total = Px(8);
            foreach (var option in _options)
            {
                total += TextRenderer.MeasureText(option, Font).Width + Px(28);
            }

            return total;
        }

        private Rectangle Segment(int index)
        {
            int x = Px(4);
            for (int i = 0; i < _options.Length; i++)
            {
                int w = TextRenderer.MeasureText(_options[i], Font).Width + Px(28);
                if (i == index)
                {
                    return new Rectangle(x, Px(4), w, Height - Px(8));
                }

                x += w;
            }

            return Rectangle.Empty;
        }

        protected override void OnMouseClick(MouseEventArgs e)
        {
            for (int i = 0; i < _options.Length; i++)
            {
                if (Segment(i).Contains(e.Location))
                {
                    SelectedIndex = i;
                }
            }

            base.OnMouseClick(e);
        }

        protected override void OnClick(EventArgs e)
        {
            // Keyboard (Enter/Space) toggles; mouse is handled in OnMouseClick.
            if (!(e is MouseEventArgs))
            {
                SelectedIndex = (_selected + 1) % _options.Length;
            }

            base.OnClick(e);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Left)
            {
                SelectedIndex = Math.Max(0, _selected - 1);
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.Right)
            {
                SelectedIndex = Math.Min(_options.Length - 1, _selected + 1);
                e.Handled = true;
            }

            base.OnKeyDown(e);
        }

        protected override bool IsInputKey(Keys keyData)
        {
            return keyData == Keys.Left || keyData == Keys.Right || base.IsInputKey(keyData);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            UHostTheme.FillRounded(e.Graphics, ClientRectangle, Pf(10), UHostTheme.BgSurface, UHostTheme.BorderControl);
            for (int i = 0; i < _options.Length; i++)
            {
                var r = Segment(i);
                if (i == _selected)
                {
                    UHostTheme.FillRounded(e.Graphics, r, Pf(7), UHostTheme.Accent);
                }

                TextRenderer.DrawText(e.Graphics, _options[i], Font, r, i == _selected ? UHostTheme.OnAccent : UHostTheme.TextSegment,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
            }

            if (ShowFocus)
            {
                UHostTheme.DrawFocusRing(e.Graphics, ClientRectangle, Pf(10));
            }
        }
    }

    /// <summary>Rounded pill with a status dot ("● Connected · localhost", "● Running").</summary>
    public sealed class StatusPill : UHostControl
    {
        public StatusPill()
        {
            Height = Px(26);
            Font = UHostTheme.UiFontSmall;
        }

        public Color DotColor { get; set; } = UHostTheme.Success;

        public Color PillBackColor { get; set; } = Color.Transparent;

        public Color PillBorderColor { get; set; } = UHostTheme.BorderSubtle;

        public Color TextColor { get; set; } = UHostTheme.TextSecondary;

        public int PreferredWidth => TextRenderer.MeasureText(Text ?? string.Empty, Font).Width + Px(34);

        protected override void OnPaint(PaintEventArgs e)
        {
            var r = new Rectangle(0, 0, Width, Height);
            UHostTheme.FillRounded(e.Graphics, r, Height / 2f, PillBackColor, PillBorderColor == Color.Transparent ? (Color?)null : PillBorderColor);
            UHostTheme.DrawDot(e.Graphics, new PointF(Pf(14), Height / 2f), Pf(7), DotColor);
            TextRenderer.DrawText(e.Graphics, Text, Font, new Rectangle(Px(24), 0, Width - Px(28), Height), TextColor,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
        }
    }

    /// <summary>
    /// Title bar row (48 px, deep green): mark, "uHost" wordmark, separator and "Host Manager"; hosts the menu and the
    /// search field. The native window frame is kept (deep green caption via DWM), as the brief allows.
    /// </summary>
    public sealed class TitleBar : UHostControl
    {
        public const int BrandWidth = 250;

        public TitleBar()
        {
            Height = Px(UHostTheme.TitleBarHeight);
            Dock = DockStyle.Top;
            BackColor = UHostTheme.TitleBar;
        }

        /// <summary>Subtitle next to the wordmark.</summary>
        public const string Subtitle = "Host Manager";

        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            using (var brush = new SolidBrush(UHostTheme.TitleBar))
            {
                g.FillRectangle(brush, ClientRectangle);
            }

            SvgIcon.Draw(g, "brand/uhost-mark-titlebar", new RectangleF(Pf(16), (Height - Pf(26)) / 2f, Pf(26), Pf(26)), UHostTheme.Success);
            int x = Px(52);
            int u = TextRenderer.MeasureText(g, "u", UHostTheme.WordmarkFont, Size.Empty, TextFormatFlags.NoPadding).Width;
            TextRenderer.DrawText(g, "u", UHostTheme.WordmarkFont, new Point(x, (Height - UHostTheme.WordmarkFont.Height) / 2), UHostTheme.AccentBright, TextFormatFlags.NoPadding);
            int host = TextRenderer.MeasureText(g, "Host", UHostTheme.WordmarkFont, Size.Empty, TextFormatFlags.NoPadding).Width;
            TextRenderer.DrawText(g, "Host", UHostTheme.WordmarkFont, new Point(x + u, (Height - UHostTheme.WordmarkFont.Height) / 2), UHostTheme.TitleBarText, TextFormatFlags.NoPadding);
            x += u + host + Px(12);
            using (var pen = new Pen(UHostTheme.TitleBarSeparator))
            {
                g.DrawLine(pen, x, Px(16), x, Height - Px(16));
            }

            TextRenderer.DrawText(g, Subtitle, UHostTheme.UiFontSmall, new Rectangle(x + Px(12), 0, Px(BrandWidth), Height), UHostTheme.TitleBarSubtle,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        }

        /// <summary>Width taken by mark, wordmark and subtitle (where the menu starts).</summary>
        public int BrandRight
        {
            get
            {
                using (var g = CreateGraphics())
                {
                    int u = TextRenderer.MeasureText(g, "uHost", UHostTheme.WordmarkFont, Size.Empty, TextFormatFlags.NoPadding).Width;
                    int sub = TextRenderer.MeasureText(g, Subtitle, UHostTheme.UiFontSmall).Width;
                    return Px(52) + u + Px(12) + Px(12) + sub + Px(24);
                }
            }
        }
    }

    /// <summary>
    /// Global search field of the title bar. TODO: uHost has no global search yet (brief §0.5): the field is shown
    /// disabled, with no behavior, until a search over sites, features and commands exists.
    /// </summary>
    public sealed class SearchBoxStub : UHostControl
    {
        private readonly ToolTip _toolTip = new ToolTip();

        public SearchBoxStub()
        {
            Height = Px(32);
            Enabled = false;
            AccessibleName = "Search (not available yet)";
            _toolTip.SetToolTip(this, "Global search is not available yet");
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            using (var back = new SolidBrush(UHostTheme.TitleBar))
            {
                e.Graphics.FillRectangle(back, ClientRectangle);
            }

            UHostTheme.FillRounded(e.Graphics, ClientRectangle, Pf(UHostTheme.RadiusControl), UHostTheme.TitleBarField, UHostTheme.TitleBarFieldBorder);
            SvgIcon.Draw(e.Graphics, "actions/search", new RectangleF(Pf(12), (Height - Pf(16)) / 2f, Pf(16), Pf(16)), UHostTheme.TitleBarSubtle);
            TextRenderer.DrawText(e.Graphics, "Search sites, features, commands…", UHostTheme.UiFont, new Rectangle(Px(36), 0, Width - Px(100), Height), UHostTheme.TitleBarSubtle,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            var kbd = new Rectangle(Width - Px(58), Px(7), Px(48), Height - Px(14));
            UHostTheme.FillRounded(e.Graphics, kbd, Pf(5), UHostTheme.TitleBarField, UHostTheme.TitleBarFieldBorder);
            TextRenderer.DrawText(e.Graphics, "Ctrl K", UHostTheme.MonoFontSmall, kbd, UHostTheme.TitleBarMuted,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _toolTip.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    /// <summary>Card at the bottom of Connections: "● IIS Express · localhost" and the configuration file name.</summary>
    public sealed class ConnectionCard : UHostControl
    {
        public ConnectionCard()
        {
            Height = Px(76);
            Dock = DockStyle.Bottom;
        }

        public string Title { get; set; } = "IIS Express · localhost";

        public string Detail { get; set; } = "applicationhost.config";

        public bool Connected { get; set; } = true;

        protected override void OnPaint(PaintEventArgs e)
        {
            using (var brush = new SolidBrush(UHostTheme.BgPanel))
            {
                e.Graphics.FillRectangle(brush, ClientRectangle);
            }

            var card = new Rectangle(Px(12), Px(8), Width - Px(24), Height - Px(20));
            UHostTheme.FillRounded(e.Graphics, card, Pf(10), UHostTheme.BgSurface, UHostTheme.BorderSubtle);
            UHostTheme.DrawDot(e.Graphics, new PointF(card.X + Pf(18), card.Y + Pf(19)), Pf(7), Connected ? UHostTheme.Success : UHostTheme.TextSubtle);
            TextRenderer.DrawText(e.Graphics, Title, UHostTheme.UiFontSemibold, new Rectangle(card.X + Px(28), card.Y + Px(8), card.Width - Px(36), Px(22)), UHostTheme.Text,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
            TextRenderer.DrawText(e.Graphics, Detail, UHostTheme.MonoFontSmall, new Rectangle(card.X + Px(12), card.Y + Px(30), card.Width - Px(20), Px(18)), UHostTheme.TextMuted,
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.PathEllipsis | TextFormatFlags.NoPrefix);
        }
    }
}
