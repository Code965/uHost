// Copyright (c) 2026 uHost contributors.

namespace UrbiStat.uHost.Ui
{
    using System.Drawing;
    using System.Windows.Forms;

    /// <summary>Light renderer (deep green menu bar) for menus, tool bars, the Actions panel and the status bar (uHost tokens).</summary>
    public sealed class UHostToolStripRenderer : ToolStripProfessionalRenderer
    {
        public UHostToolStripRenderer()
            : base(new UHostColorTable())
        {
            RoundedEdges = false;
        }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
        {
            Color back = e.ToolStrip is ToolStripDropDown ? UHostTheme.BgSurface : e.ToolStrip.BackColor;
            using (var brush = new SolidBrush(back))
            {
                e.Graphics.FillRectangle(brush, e.AffectedBounds);
            }
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            if (e.ToolStrip is ToolStripDropDown)
            {
                using (var pen = new Pen(UHostTheme.BorderControl))
                {
                    var r = e.AffectedBounds;
                    e.Graphics.DrawRectangle(pen, r.X, r.Y, r.Width - 1, r.Height - 1);
                }
            }
            else if (e.ToolStrip is StatusStrip)
            {
                using (var pen = new Pen(UHostTheme.Border))
                {
                    e.Graphics.DrawLine(pen, 0, 0, e.ToolStrip.Width, 0);
                }
            }
        }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            if (!e.Item.Enabled)
            {
                e.TextColor = UHostTheme.TextDisabled;
            }
            else if (e.Item.Owner is MenuStrip)
            {
                // Top-level menu on the deep green title bar.
                e.TextColor = e.Item.Selected || e.Item.Pressed ? UHostTheme.TitleBarText : UHostTheme.TitleBarMuted;
            }
            else if (e.Item.Selected || e.Item.Pressed)
            {
                e.TextColor = UHostTheme.Text;
            }
            else if (e.Item is ToolStripLabel label && label.Font.Bold)
            {
                e.TextColor = UHostTheme.Text; // Actions panel section headings
            }
            else if (e.Item.ForeColor == SystemColors.ControlText || e.Item.ForeColor == Color.Black || e.Item.ForeColor == Control.DefaultForeColor)
            {
                e.TextColor = UHostTheme.TextSecondary;
            }

            base.OnRenderItemText(e);
        }

        protected override void OnRenderButtonBackground(ToolStripItemRenderEventArgs e)
        {
            RenderHover(e);
        }

        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            RenderHover(e);
        }

        protected override void OnRenderDropDownButtonBackground(ToolStripItemRenderEventArgs e)
        {
            RenderHover(e);
        }

        protected override void OnRenderSplitButtonBackground(ToolStripItemRenderEventArgs e)
        {
            RenderHover(e);
            if (e.Item is ToolStripSplitButton split)
            {
                DrawArrow(new ToolStripArrowRenderEventArgs(e.Graphics, split, split.DropDownButtonBounds, UHostTheme.TextMuted, ArrowDirection.Down));
            }
        }

        protected override void OnRenderArrow(ToolStripArrowRenderEventArgs e)
        {
            e.ArrowColor = e.Item != null && !e.Item.Enabled ? UHostTheme.TextDisabled : UHostTheme.TextMuted;
            base.OnRenderArrow(e);
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            using (var pen = new Pen(UHostTheme.Border))
            {
                var r = e.Item.ContentRectangle;
                if (e.Vertical)
                {
                    int x = r.Width / 2;
                    e.Graphics.DrawLine(pen, x, r.Top + 4, x, r.Bottom - 4);
                }
                else
                {
                    int y = r.Height / 2;
                    e.Graphics.DrawLine(pen, r.Left + 4, y, r.Right - 4, y);
                }
            }
        }

        protected override void OnRenderImageMargin(ToolStripRenderEventArgs e)
        {
            using (var brush = new SolidBrush(UHostTheme.BgSurface))
            {
                e.Graphics.FillRectangle(brush, e.AffectedBounds);
            }
        }

        protected override void OnRenderItemCheck(ToolStripItemImageRenderEventArgs e)
        {
            var r = e.ImageRectangle;
            UHostTheme.FillRounded(e.Graphics, new RectangleF(r.X - 2, r.Y - 2, r.Width + 4, r.Height + 4), 4, UHostTheme.AccentSoft, UHostTheme.Accent);
            base.OnRenderItemCheck(e);
        }

        protected override void OnRenderItemImage(ToolStripItemImageRenderEventArgs e)
        {
            if (e.Item.Enabled || e.Image == null)
            {
                base.OnRenderItemImage(e);
                return;
            }

            // Disabled icons: same image at 40% opacity (the default grayscale makes thin stroke icons vanish).
            using (var attributes = new System.Drawing.Imaging.ImageAttributes())
            {
                var matrix = new System.Drawing.Imaging.ColorMatrix { Matrix33 = 0.4f };
                attributes.SetColorMatrix(matrix);
                var r = e.ImageRectangle;
                e.Graphics.DrawImage(e.Image, r, 0, 0, e.Image.Width, e.Image.Height, GraphicsUnit.Pixel, attributes);
            }
        }

        private static void RenderHover(ToolStripItemRenderEventArgs e)
        {
            var item = e.Item;
            if (!item.Enabled || (!item.Selected && !item.Pressed && !(item is ToolStripButton b && b.Checked)))
            {
                return;
            }

            var bounds = new Rectangle(Point.Empty, item.Size);
            bool inDropDown = item.Owner is ToolStripDropDown;
            if (inDropDown)
            {
                bounds = new Rectangle(2, 0, bounds.Width - 4, bounds.Height);
            }

            var color = item.Owner is MenuStrip ? UHostTheme.TitleBarHover : UHostTheme.BgHover;
            if (item is ToolStripButton button && button.Checked && !item.Selected)
            {
                color = UHostTheme.AccentSelected;
            }

            UHostTheme.FillRounded(e.Graphics, bounds, 6, color);
        }

        private sealed class UHostColorTable : ProfessionalColorTable
        {
            public UHostColorTable()
            {
                UseSystemColors = false;
            }

            public override Color ToolStripDropDownBackground => UHostTheme.BgSurface;
            public override Color MenuBorder => UHostTheme.BorderControl;
            public override Color MenuItemBorder => UHostTheme.BgHover;
            public override Color MenuItemSelected => UHostTheme.BgHover;
            public override Color MenuItemSelectedGradientBegin => UHostTheme.BgHover;
            public override Color MenuItemSelectedGradientEnd => UHostTheme.BgHover;
            public override Color MenuItemPressedGradientBegin => UHostTheme.BgControl;
            public override Color MenuItemPressedGradientEnd => UHostTheme.BgControl;
            public override Color MenuStripGradientBegin => UHostTheme.TitleBar;
            public override Color MenuStripGradientEnd => UHostTheme.TitleBar;
            public override Color ImageMarginGradientBegin => UHostTheme.BgSurface;
            public override Color ImageMarginGradientMiddle => UHostTheme.BgSurface;
            public override Color ImageMarginGradientEnd => UHostTheme.BgSurface;
            public override Color ToolStripBorder => UHostTheme.Border;
            public override Color ToolStripGradientBegin => UHostTheme.BgPanel;
            public override Color ToolStripGradientMiddle => UHostTheme.BgPanel;
            public override Color ToolStripGradientEnd => UHostTheme.BgPanel;
            public override Color ButtonSelectedHighlight => UHostTheme.BgHover;
            public override Color ButtonSelectedBorder => UHostTheme.BgHover;
            public override Color ButtonSelectedGradientBegin => UHostTheme.BgHover;
            public override Color ButtonSelectedGradientMiddle => UHostTheme.BgHover;
            public override Color ButtonSelectedGradientEnd => UHostTheme.BgHover;
            public override Color ButtonPressedGradientBegin => UHostTheme.BgControl;
            public override Color ButtonPressedGradientMiddle => UHostTheme.BgControl;
            public override Color ButtonPressedGradientEnd => UHostTheme.BgControl;
            public override Color ButtonCheckedGradientBegin => UHostTheme.AccentSelectedOpaque(UHostTheme.BgPanel);
            public override Color ButtonCheckedGradientMiddle => UHostTheme.AccentSelectedOpaque(UHostTheme.BgPanel);
            public override Color ButtonCheckedGradientEnd => UHostTheme.AccentSelectedOpaque(UHostTheme.BgPanel);
            public override Color SeparatorDark => UHostTheme.Border;
            public override Color SeparatorLight => UHostTheme.Border;
            public override Color StatusStripGradientBegin => UHostTheme.BgChrome;
            public override Color StatusStripGradientEnd => UHostTheme.BgChrome;
            public override Color GripDark => UHostTheme.Border;
            public override Color GripLight => UHostTheme.BgPanel;
            public override Color CheckBackground => UHostTheme.AccentSelectedOpaque(UHostTheme.BgSurface);
            public override Color CheckSelectedBackground => UHostTheme.AccentSelectedOpaque(UHostTheme.BgSurface);
            public override Color CheckPressedBackground => UHostTheme.AccentSelectedOpaque(UHostTheme.BgSurface);
        }
    }
}
