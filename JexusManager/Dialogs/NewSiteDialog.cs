// Copyright (c) Lex Li. All rights reserved.
// 
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System;
using System.ComponentModel;
using System.Net;
using System.Windows.Forms;

using JexusManager.Services;

using Microsoft.Web.Administration;
using Microsoft.Web.Management.Client.Win32;

using Application = Microsoft.Web.Administration.Application;
using Binding = Microsoft.Web.Administration.Binding;
using System.Reactive.Disposables;
using System.Reactive.Linq;
using JexusManager.Features.HttpApi;
using Microsoft.Web.Management.Client;
using System.Linq;

namespace JexusManager.Dialogs
{
    public partial class NewSiteDialog : DialogForm
    {
        public NewSiteDialog(IServiceProvider serviceProvider, SiteCollection collection)
            : base(serviceProvider)
        {
            InitializeComponent();
            cbType.SelectedIndex = 0;
            if (collection == null)
            {
                throw new InvalidOperationException("null collection");
            }

            if (collection.Parent == null)
            {
                throw new InvalidOperationException("null server for site collection");
            }

            btnBrowse.Visible = collection.Parent.IsLocalhost;
            txtPool.Text = collection.Parent.ApplicationDefaults.ApplicationPoolName;
            btnChoose.Enabled = collection.Parent.Mode != WorkingMode.Jexus;
            txtHost.Text = collection.Parent.Mode == WorkingMode.IisExpress ? "localhost" : string.Empty;
            DialogHelper.LoadAddresses(cbAddress);
            if (!collection.Parent.SupportsSni)
            {
                cbSniRequired.Enabled = false;
            }

            var item = new ConnectAsItem(NewSite?.Applications[0].VirtualDirectories[0]);

            var container = new CompositeDisposable();
            FormClosed += (sender, args) => container.Dispose();

            container.Add(
                Observable.FromEventPattern<EventArgs>(cbType, "SelectedIndexChanged")
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    txtPort.Text = cbType.Text == "http" ? "80" : "443";
                    txtCertificates.Visible = cbType.SelectedIndex == 1;
                    cbSniRequired.Visible = cbType.SelectedIndex == 1;
                    cbCertificates.Visible = cbType.SelectedIndex == 1;
                    btnSelect.Visible = cbType.SelectedIndex == 1;
                    btnView.Visible = cbType.SelectedIndex == 1;
                }));

            container.Add(
                Observable.FromEventPattern<EventArgs>(btnConnect, "Click")
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    using (var dialog = new ConnectAsDialog(ServiceProvider, item))
                    {
                        if (dialog.ShowDialog() != DialogResult.OK)
                        {
                            return;
                        }
                    }

                    item.Apply();
                    txtConnectAs.Text = string.IsNullOrEmpty(item.UserName)
                        ? "Pass-through authentication"
                        : $"connect as '{item.UserName}'";
                }));

            container.Add(
                Observable.FromEventPattern<EventArgs>(btnBrowse, "Click")
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    DialogHelper.ShowBrowseDialog(txtPath, null);
                }));

            container.Add(
                Observable.FromEventPattern<EventArgs>(btnOK, "Click")
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    // uHost: a previous attempt may have left its half-built <site> element in the configuration
                    // (new Site(collection) attaches it on the first write); it must never be saved.
                    DiscardUnsavedSite();

                    foreach (var ch in SiteCollection.InvalidSiteNameCharacters())
                    {
                        if (txtName.Text.Contains(ch))
                        {
                            ShowMessage("The site name cannot contain the following characters: '\\, /, ?, ;, :, @, &, =, +, $, ,, |, \", <, >'.", MessageBoxButtons.OK, MessageBoxIcon.Exclamation, MessageBoxDefaultButton.Button1);
                            return;
                        }
                    }

                    foreach (var ch in SiteCollection.InvalidSiteNameCharactersJexus())
                    {
                        if (txtName.Text.Contains(ch) || txtName.Text.StartsWith("~"))
                        {
                            ShowMessage("The site name cannot contain the following characters: '~,  '.", MessageBoxButtons.OK, MessageBoxIcon.Exclamation, MessageBoxDefaultButton.Button1);
                            return;
                        }
                    }

                    if (!collection.Parent.Verify(txtPath.Text, null))
                    {
                        ShowMessage("The specified directory does not exist on the server.", MessageBoxButtons.OK, MessageBoxIcon.Exclamation, MessageBoxDefaultButton.Button1);
                        return;
                    }

                    if (!IPEndPointIsValid(out IPAddress address, out int port))
                    {
                        return;
                    }

                    var invalid = "\"/\\[]:|<>+=;,?*$%#@{}^`".ToCharArray();
                    foreach (var ch in invalid)
                    {
                        if (txtHost.Text.Contains(ch))
                        {
                            ShowMessage("The specified host name is incorrect. The host name must use a valid host name format and cannot contain the following characters: \"/\\[]:|<>+=;,?*$%#@{}^`. Example: www.contoso.com.", MessageBoxButtons.OK, MessageBoxIcon.Exclamation, MessageBoxDefaultButton.Button1);
                            return;
                        }
                    }

                    if (collection.Parent.Mode == WorkingMode.IisExpress)
                    {
                        if (txtHost.Text != "localhost")
                        {
                            ShowMessage(
                                "The specific host name is not recommended for IIS Express. The host name should be localhost.",
                                MessageBoxButtons.OK,
                                MessageBoxIcon.Warning,
                                MessageBoxDefaultButton.Button1);
                        }
                    }

                    // uHost: site names are unique (IIS rejects duplicates when the file is loaded again).
                    if (collection.Cast<Site>().Any(existing => string.Equals(existing.Name, txtName.Text, StringComparison.OrdinalIgnoreCase)))
                    {
                        ShowMessage($"A site named '{txtName.Text}' already exists. Choose another name or edit the existing site.", MessageBoxButtons.OK, MessageBoxIcon.Exclamation, MessageBoxDefaultButton.Button1);
                        return;
                    }

                    long largestId = 0;
                    foreach (Site site in collection)
                    {
                        if (site.Id > largestId)
                        {
                            largestId = site.Id;
                        }
                    }

                    largestId++;

                    NewSite = new Site(collection) { Name = txtName.Text, Id = largestId };
                    var host = txtHost.Text.DisplayToHost();
                    var info = cbType.Text == "https" ? (CertificateInfo)cbCertificates.SelectedItem : null;
                    var binding = new Binding(
                        cbType.Text,
                        string.Format("{0}:{1}:{2}", address.AddressToDisplay(), port, host.HostToDisplay()),
                        info?.Certificate.GetCertHash() ?? new byte[0],
                        info?.Store,
                        cbSniRequired.Checked ? SslFlags.Sni : SslFlags.None,
                        NewSite.Bindings);
                    var exposure = UrbiStat.uHost.Security.SecurityContext.Current.Network.CheckBinding(binding.BindingInformation, txtName.Text);
                    if (exposure != null)
                    {
                        // uHost: local-only bindings by default (for example *:8080:localhost).
                        collection.Remove(NewSite);
                        ShowMessage(exposure, MessageBoxButtons.OK, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button1);
                        return;
                    }

                    if (collection.FindDuplicate(binding, null, null) != false)
                    {
                        var result = ShowMessage(string.Format("The binding '{0}' is assigned to another site. If you assign the same binding to this site, you will only be able to start one of the sites. Are you sure that you want to add this duplicate binding?", binding), MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button1);
                        if (result != DialogResult.Yes)
                        {
                            collection.Remove(NewSite);
                            return;
                        }
                    }

                    if (collection.Parent.Mode == WorkingMode.IisExpress || collection.Parent.Mode == WorkingMode.Iis)
                    {
                        var (state, message) = binding.FixCertificateMapping(info?.Certificate);
                        if (state != CertificateMappingState.RegistrationSucceeded)
                        {
                            if (state == CertificateMappingState.HostNameNotMatched)
                            {
                                var result = ShowMessage($"{message}. Do you still want to use this certificate?", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2);
                                if (result == DialogResult.Yes)
                                {
                                    // IMPORTANT: force using the certificate.
                                    (state, message) = binding.FixCertificateMapping(info?.Certificate, true);
                                }
                            }

                            if (state != CertificateMappingState.RegistrationSucceeded)
                            {
                                collection.Remove(NewSite);
                                ShowMessage(string.Format("The binding '{0}' is invalid: {1}", binding, message), MessageBoxButtons.OK, MessageBoxIcon.Error, MessageBoxDefaultButton.Button1);
                                return;
                            }
                        }
                    }

                    var app = NewSite.Applications.Add(Application.RootPath, txtPath.Text);
                    app.Name = string.Empty;
                    app.ApplicationPoolName = txtPool.Text;
                    NewSite.Bindings.Add(binding);

                    item.Element = NewSite.Applications[0].VirtualDirectories[0];
                    item.Apply();

                    if (collection.Parent.Mode == WorkingMode.IisExpress)
                    {
                        if (binding.Host != "localhost")
                        {
                            ShowMessage(
                                "The specific host name is not recommended for IIS Express. The host name should be localhost.",
                                MessageBoxButtons.OK,
                                MessageBoxIcon.Warning,
                                MessageBoxDefaultButton.Button1);

                        }

                        // uHost: upstream loaded the HTTP API feature with the wrong module here (InvalidCastException) and,
                        // in the new-site dialog, returned without removing the half-created site. The binding is now
                        // checked against the existing HTTP.sys reservations; a missing one is reported, not fatal.
                        WarnAboutUrlReservation(binding);
                    }

                    DialogResult = DialogResult.OK;
                }));

            var certificatesSelected = Observable.FromEventPattern<EventArgs>(cbCertificates, "SelectedIndexChanged");
            container.Add(
                certificatesSelected
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    btnView.Enabled = cbCertificates.SelectedIndex > 0;
                }));

            container.Add(
                Observable.FromEventPattern<EventArgs>(txtName, "TextChanged")
                .Merge(Observable.FromEventPattern<EventArgs>(txtPath, "TextChanged"))
                .Merge(Observable.FromEventPattern<EventArgs>(txtPort, "TextChanged"))
                .Merge(Observable.FromEventPattern<EventArgs>(cbAddress, "TextChanged"))
                .Merge(certificatesSelected)
                .Sample(TimeSpan.FromSeconds(0.5))
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    if (Helper.IsRunningOnMono())
                    {
                        return;
                    }

                    var toElevate = IPEndPointIsValid(out IPAddress address, out int port, false) ? BindingUtility.Verify(cbType.Text, cbAddress.Text, txtPort.Text, cbCertificates.SelectedItem as CertificateInfo) : false;
                    btnOK.Enabled = toElevate != null && !string.IsNullOrWhiteSpace(txtName.Text)
                                    && !string.IsNullOrWhiteSpace(txtPath.Text);
                    if (!toElevate.HasValue || !toElevate.Value)
                    {
                        NativeMethods.RemoveShieldFromButton(btnOK);
                    }
                    else
                    {
                        NativeMethods.TryAddShieldToButton(btnOK);
                    }
                }));

            container.Add(
                Observable.FromEventPattern<EventArgs>(btnView, "Click")
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    var info = (CertificateInfo)cbCertificates.SelectedItem;
                    DialogHelper.DisplayCertificate(info.Certificate, this.Handle);
                }));

            container.Add(
                Observable.FromEventPattern<EventArgs>(btnChoose, "Click")
                .ObserveOn(System.Threading.SynchronizationContext.Current)
                .Subscribe(evt =>
                {
                    using var dialog = new SelectPoolDialog(txtPool.Text, collection.Parent);
                    if (dialog.ShowDialog() != DialogResult.OK)
                    {
                        return;
                    }

                    txtPool.Text = dialog.Selected.Name;
                }));
        }

        private bool IPEndPointIsValid(out IPAddress address, out int port, bool showDialog = true)
        {
            try
            {
                address = cbAddress.Text.ComboToAddress();
            }
            catch (Exception)
            {
                if (showDialog)
                {
                    ShowMessage("The specified IP address is invalid. Specify a valid IP address.", MessageBoxButtons.OK, MessageBoxIcon.Exclamation, MessageBoxDefaultButton.Button1);
                }

                address = null;
                port = 0;
                return false;
            }

            return Binding.PortIsValid(txtPort.Text, out port, Text, showDialog);
        }

        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public Site NewSite { get; set; }

        /// <summary>
        /// Removes the site element built by an attempt that did not complete (validation failure, exception, Cancel).
        /// Only that element is deleted: never another site with the same name or id.
        /// </summary>
        public void DiscardUnsavedSite()
        {
            if (NewSite == null)
            {
                return;
            }

            try
            {
                NewSite.Delete();
            }
            catch (Exception ex) when (ex is InvalidOperationException || ex is System.IO.FileLoadException || ex is NullReferenceException)
            {
            }

            NewSite = null;
        }

        private void NewSiteDialogHelpButtonClicked(object sender, CancelEventArgs e)
        {
            DialogHelper.ProcessStart("http://go.microsoft.com/fwlink/?LinkId=210531#Add_Site");
        }

        private void NewSiteDialogLoad(object sender, EventArgs e)
        {
            var service = (IConfigurationService)GetService(typeof(IConfigurationService));
            DialogHelper.LoadCertificates(cbCertificates, null, null, service);
        }

        private void WarnAboutUrlReservation(Binding binding)
        {
            if (!UrlReservation.IsRequired(binding))
            {
                return;
            }

            var prefix = UrlReservation.Prefix(binding);
            if (UrlReservation.IsGrantedToCurrentUser(prefix))
            {
                return;
            }

            var message = UrbiStat.uHost.Security.SecurityContext.Current.Settings.AllowElevation
                ? BindingUtility.AddReservedUrl(prefix)
                : "Elevation is disabled by policy.";
            if (string.IsNullOrEmpty(message))
            {
                return;
            }

            ShowMessage(
                $"The binding is saved, but Windows lets a standard user listen only on localhost with a port above 1024: the site will not start until the URL reservation {prefix} exists ({message}). " +
                "Use for example *:8080:localhost, or ask an administrator to run tools/windows-hardening/Set-UHostLocalHostName.ps1 once.",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button1);
        }
    }
}
