// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System.Windows.Forms;

    /// <summary>Adds the uHost entries (Security Center, Backups, About) to the Help menu.</summary>
    internal static class UHostMenu
    {
        public static void Attach(Form owner, ToolStripMenuItem help)
        {
            var securityCenter = new ToolStripMenuItem("&Security Center...", null, (_, _) => SecurityCenterForm.Show(owner, SecurityCenterForm.Page.Status))
            {
                ShortcutKeys = Keys.Control | Keys.Shift | Keys.S,
            };
            var backups = new ToolStripMenuItem("Configuration &Backups...", null, (_, _) => SecurityCenterForm.Show(owner, SecurityCenterForm.Page.Backups));
            var audit = new ToolStripMenuItem("Security &Log...", null, (_, _) => SecurityCenterForm.Show(owner, SecurityCenterForm.Page.Audit));
            help.DropDownItems.Insert(0, securityCenter);
            help.DropDownItems.Insert(1, backups);
            help.DropDownItems.Insert(2, audit);
            help.DropDownItems.Insert(3, new ToolStripSeparator());
        }
    }
}
