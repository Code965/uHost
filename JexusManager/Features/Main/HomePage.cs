// Copyright (c) Lex Li. All rights reserved.
// 
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace JexusManager.Features.Main
{
    using System;
    using System.Diagnostics;
    using System.Drawing;
    using System.Threading.Tasks;
    using System.Windows.Forms;

    using Microsoft.Web.Management.Client.Win32;

    public partial class HomePage : ModulePage
    {
        public HomePage()
        {
            InitializeComponent();
            ShowEnterpriseUpdateInfo();
            ConfigureManualUpdateLink();
        }

        /// <summary>
        /// uHost: no automatic or manual connection to GitHub. Updates are enterprise releases verified by IT.
        /// </summary>
        private void ShowEnterpriseUpdateInfo()
        {
            lblCurrentVersion.Text = $"{UHostBrand.ProductName} {UHostBrand.Version} - {UHostBrand.Subtitle}";
            lblUpdateStatus.Text = "Updates are distributed as signed, verified releases. uHost never checks for updates on the Internet.";
            lblUpdateStatus.ForeColor = SystemColors.ControlText;
            btnDownloadUpdate.Visible = false;
            btnRetry.Visible = false;
            lblManualUpdate.Visible = false;
        }

        private void txtHome_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            using var about = new AboutDialog();
            about.ShowDialog(this);
        }

        protected override bool ShowTaskList => false;

        private void txtStudio_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            using var about = new AboutDialog();
            about.ShowDialog(this);
        }

        private void btnSponsor_Click(object sender, System.EventArgs e)
        {
            // uHost: sponsor link removed.
        }

        private void btnDownloadUpdate_Click(object sender, EventArgs e)
        {
        }

        private void btnRetry_Click(object sender, EventArgs e)
        {
        }

        private void lblManualUpdate_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e)
        {
            // uHost: no external release page.
        }

        private void ConfigureManualUpdateLink()
        {
            // Enable text wrapping for the manual update link
            lblManualUpdate.MaximumSize = new System.Drawing.Size(
                groupBox2.Width - lblManualUpdate.Left - 30, 0);
            lblManualUpdate.AutoSize = true;

            // Ensure the link resizes when the container resizes
            groupBox2.SizeChanged += (sender, e) =>
            {
                lblManualUpdate.MaximumSize = new System.Drawing.Size(
                    groupBox2.Width - lblManualUpdate.Left - 30, 0);
            };
        }
    }
}
