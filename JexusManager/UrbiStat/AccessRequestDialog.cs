// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System;
    using System.Drawing;
    using System.Windows.Forms;
    using UrbiStat.uHost.Security;

    /// <summary>
    /// Shown when uHost needs a path that no rule authorizes. The user sees the path, the real destination,
    /// the access type, the project and the operation, and can choose the narrowest grant or refuse.
    /// Deny rules and enterprise restrictions are evaluated before this dialog is ever shown.
    /// </summary>
    internal sealed class AccessRequestDialog : Form
    {
        public AccessRequestDialog(AccessRequest request)
        {
            Text = $"{UHostBrand.ProductName} - Access request";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MinimizeBox = false;
            MaximizeBox = false;
            ShowInTaskbar = false;
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoSize = true;
            AutoSizeMode = AutoSizeMode.GrowAndShrink;
            Padding = new Padding(12);

            var layout = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Dock = DockStyle.Fill };
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 520));

            var header = new Label
            {
                Text = "uHost needs access to a location that is not authorized yet (Default Deny).",
                AutoSize = true,
                Font = new Font(Font, FontStyle.Bold),
                Margin = new Padding(0, 0, 0, 10),
            };
            layout.Controls.Add(header, 0, 0);
            layout.SetColumnSpan(header, 2);

            var row = 1;
            void AddRow(string label, string value)
            {
                layout.Controls.Add(new Label { Text = label, AutoSize = true, Margin = new Padding(0, 4, 8, 4) }, 0, row);
                layout.Controls.Add(new TextBox { Text = value, ReadOnly = true, BorderStyle = BorderStyle.None, Width = 510, BackColor = SystemColors.Control, TabStop = false }, 1, row);
                row++;
            }

            AddRow("Path:", request.Path);
            if (request.RealPath != null)
            {
                AddRow("Real destination:", request.RealPath);
            }

            AddRow("Access:", FilePermissionParser.Describe(request.Permission));
            AddRow("Operation:", request.Operation);
            AddRow("Reason:", request.Reason);
            AddRow("Project:", string.IsNullOrEmpty(request.Project) ? "(not specified)" : request.Project);

            var note = new Label
            {
                Text = "Granting is recorded in the audit log and can be revoked in Help > Security Center.\nReading a project never implies permission to modify it.",
                AutoSize = true,
                ForeColor = SystemColors.GrayText,
                Margin = new Padding(0, 10, 0, 10),
            };
            layout.Controls.Add(note, 0, row);
            layout.SetColumnSpan(note, 2);
            row++;

            var buttons = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill };
            var deny = new Button { Text = "&Deny", DialogResult = DialogResult.Cancel, AutoSize = true };
            var once = new Button { Text = "Allow for 10 &minutes", AutoSize = true };
            var file = new Button { Text = "Allow this &file", AutoSize = true };
            var directory = new Button { Text = "Allow this f&older (not subfolders)", AutoSize = true, Enabled = request.CanGrantDirectory };
            once.Click += (_, _) => Close(AccessRequestAnswer.AllowOnce);
            file.Click += (_, _) => Close(AccessRequestAnswer.AllowFile);
            directory.Click += (_, _) => Close(AccessRequestAnswer.AllowDirectory);
            buttons.Controls.AddRange(new Control[] { deny, directory, file, once });
            layout.Controls.Add(buttons, 0, row);
            layout.SetColumnSpan(buttons, 2);

            Controls.Add(layout);
            AcceptButton = deny;
            CancelButton = deny;
        }

        /// <summary>Deny unless the user explicitly chose a grant.</summary>
        public AccessRequestAnswer Answer { get; private set; } = AccessRequestAnswer.Deny;

        private void Close(AccessRequestAnswer answer)
        {
            Answer = answer;
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
