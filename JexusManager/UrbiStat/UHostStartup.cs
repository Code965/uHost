// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System;
    using System.Threading;
    using System.Windows.Forms;
    using IisExpressServerManager = Microsoft.Web.Administration.IisExpressServerManager;
    using UrbiStat.uHost.Security;

    /// <summary>
    /// Creates the security context of the desktop application and connects its UI hooks
    /// (access requests, elevation confirmation, foreign process confirmation, error handling).
    /// </summary>
    internal static class UHostStartup
    {
        public static void Initialize()
        {
            var security = new SecurityContext(new SecurityPaths(), UHostBrand.Version);
            SecurityContext.Current = security;
            security.Audit.ApplyRetention();
            security.Audit.Write("App.Start", AuditSeverity.Information, "Application start", AuditOutcome.Success, Environment.ProcessPath,
                security.Settings.LockdownApplied
                    ? "enterprise policy present but not usable - lockdown applied: " + security.Settings.LockdownReason
                    : security.Settings.EnterprisePolicyRejected
                    ? "enterprise policy rejected (untrusted ACL or invalid) - secure defaults in force"
                    : security.Settings.EnterprisePolicySource == null ? "no enterprise policy - secure defaults in force" : "enterprise policy " + security.Settings.EnterprisePolicySource);

            security.Files.AccessRequestHandler = request => Invoke(() =>
            {
                using var dialog = new AccessRequestDialog(request);
                dialog.ShowDialog(Form.ActiveForm);
                return dialog.Answer;
            });

            security.Elevation.ConfirmationHandler = request => Invoke(() =>
            {
                var text = $"The operation \"{request.Operation}\" requires administrative rights.\n\nWhy: {request.Reason}\n\nResources: {string.Join(", ", request.Resources)}\n\n" +
                    "Windows will show a UAC prompt for this single operation only. uHost itself stays a standard-user process.\n\nContinue?";
                return MessageBox.Show(Form.ActiveForm, text, UHostBrand.ProductName, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
            });

            IisExpressServerManager.ForeignProcessConfirmation = pid => Invoke(() =>
                MessageBox.Show(
                    Form.ActiveForm,
                    $"IIS Express process {pid} serves this site but was not started by this uHost session (for example it was started by Visual Studio).\n\nStop it anyway?",
                    UHostBrand.ProductName,
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2) == DialogResult.Yes);

            Application.ThreadException += (_, e) => ReportUnhandled(e.Exception);
            AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            {
                if (e.ExceptionObject is Exception ex)
                {
                    CrashReporter.Write(ex, "Unhandled exception");
                }
            };
        }

        public static void Shutdown()
        {
            // IIS Express processes started by this session run in Job Objects with KILL_ON_JOB_CLOSE: closing them
            // terminates every site (and child process) uHost started, instead of leaving orphaned web servers.
            SecurityContext.Current.Processes.Dispose();
            SecurityContext.Current.Audit.Write("App.Stop", AuditSeverity.Information, "Application exit", AuditOutcome.Success);
        }

        private static void ReportUnhandled(Exception exception)
        {
            if (exception is SecureFileAccessDeniedException denied)
            {
                MessageBox.Show(Form.ActiveForm, $"{denied.Message}\n\nSee Help > Security Center for the authorized paths.", UHostBrand.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var file = CrashReporter.Write(exception, "Unhandled UI exception");
            MessageBox.Show(
                Form.ActiveForm,
                $"An unexpected error occurred:\n\n{SecretMasker.Redact(exception.Message)}\n\nA local, masked error report was saved{(string.IsNullOrEmpty(file) ? string.Empty : " to:\n" + file)}.\nNothing was sent over the network.",
                UHostBrand.ProductName,
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }

        private static T Invoke<T>(Func<T> func)
        {
            var form = Application.OpenForms.Count > 0 ? Application.OpenForms[0] : null;
            if (form != null && form.InvokeRequired)
            {
                return (T)form.Invoke(func);
            }

            if (Thread.CurrentThread.GetApartmentState() != ApartmentState.STA)
            {
                return default;
            }

            return func();
        }
    }
}
