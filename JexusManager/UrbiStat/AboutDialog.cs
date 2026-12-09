// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System;
    using System.Drawing;
    using System.IO;
    using System.Windows.Forms;

    /// <summary>
    /// About uHost, including the attribution required by the MIT license of Jexus Manager.
    /// No external links are opened from here (offline by default).
    /// </summary>
    internal sealed class AboutDialog : Form
    {
        public AboutDialog()
        {
            Text = $"About {UHostBrand.ProductName}";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MinimizeBox = false;
            MaximizeBox = false;
            ShowInTaskbar = false;
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(620, 460);

            var title = new Label
            {
                Text = UHostBrand.WindowTitle,
                Font = new Font(Font.FontFamily, 14, FontStyle.Bold),
                AutoSize = true,
                Location = new Point(16, 16),
            };
            var subtitle = new Label
            {
                Text = $"{UHostBrand.Subtitle}\nVersion {UHostBrand.Version}\n{UHostBrand.Attribution}",
                AutoSize = true,
                MaximumSize = new Size(590, 0),
                Location = new Point(16, 52),
            };

            var notices = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                Location = new Point(16, 170),
                Size = new Size(588, 240),
                Font = new Font(FontFamily.GenericMonospace, 8.5f),
                Text = LoadNotices(),
            };

            var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Location = new Point(529, 420), Size = new Size(75, 26) };
            Controls.AddRange(new Control[] { title, subtitle, notices, ok });
            AcceptButton = ok;
            CancelButton = ok;
        }

        private static string LoadNotices()
        {
            var text = "uHost is derived from Jexus Manager.\r\n" + UHostBrand.UpstreamUrl + "\r\n\r\n";
            foreach (var name in new[] { "LICENSE.md", "THIRD_PARTY_NOTICES.md", "ThirdPartyNotices.txt" })
            {
                var file = Path.Combine(AppContext.BaseDirectory, name);
                if (File.Exists(file))
                {
                    text += $"===== {name} =====\r\n{File.ReadAllText(file).Replace("\n", "\r\n").Replace("\r\r\n", "\r\n")}\r\n\r\n";
                }
            }

            return text;
        }
    }
}
