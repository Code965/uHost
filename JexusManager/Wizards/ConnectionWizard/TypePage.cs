// Copyright (c) Lex Li. All rights reserved.
// 
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

namespace JexusManager.Wizards.ConnectionWizard
{
    using System;

    using Microsoft.Web.Administration;
    using Microsoft.Web.Management.Client.Win32;

    public partial class TypePage : WizardPage
    {
        private readonly BrowsePage _iisExpressPage;

        public TypePage(BrowsePage iisExpressPage)
        {
            _iisExpressPage = iisExpressPage;
            InitializeComponent();
            Caption = "Choose Server Type";
            if (Helper.IsRunningOnMono())
            {
                rbIisExpress.Enabled = false;
                rbVisualStudio.Enabled = false;
                toolTip1.SetToolTip(rbIisExpress, "IIS Express is not supported when running on Mono.");
                toolTip1.SetToolTip(rbVisualStudio, "IIS Express is not supported when running on Mono.");
            }

            if (!IisExpressServerManager.ServerInstalled)
            {
                rbIisExpress.Enabled = false;
                rbVisualStudio.Enabled = false;
                toolTip1.SetToolTip(rbIisExpress, "IIS Express is not installed to the default location.");
                toolTip1.SetToolTip(rbVisualStudio, "IIS Express is not installed to the default location.");
            }

        }

        private void RbServerTypeCheckedChanged(object sender, EventArgs e)
        {
            var wizardData = (ConnectionWizardData)WizardData;
            // uHost manages local IIS Express only (remote IIS and Jexus support are removed).
            wizardData.Mode = WorkingMode.IisExpress;

            wizardData.UseVisualStudio = rbVisualStudio.Checked;
            if (wizardData.Mode == WorkingMode.IisExpress)
            {
                SetNextPage(_iisExpressPage);
            }

            UpdateWizard();
        }
    }
}
