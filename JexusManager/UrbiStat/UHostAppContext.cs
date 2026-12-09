// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System;
    using System.Linq;
    using System.Threading;
    using System.Windows.Forms;
    using UrbiStat.uHost.Ui;

    /// <summary>
    /// Application lifetime with "Start sites at sign-in". When it is off, closing the main window exits uHost exactly
    /// as before (the Job Object stops the sites uHost started). When it is on, uHost lives in the notification area:
    /// closing the window hides it and the sites keep running; "Exit" in the tray menu (or File > Exit) quits.
    /// Started with --background (at sign-in) the window is not shown and the flagged sites are started.
    /// </summary>
    internal sealed class UHostAppContext : ApplicationContext
    {
        private const string InstanceMutexName = @"Local\uHost.Instance";
        private const string ActivateEventName = @"Local\uHost.Activate";

        private readonly MainForm _form;
        private readonly NotifyIcon _tray;
        private readonly EventWaitHandle _activate;
        private readonly RegisteredWaitHandle _activateWait;

        public UHostAppContext(MainForm form, bool background, EventWaitHandle activate)
        {
            _form = form;
            _activate = activate;
            _form.HideOnClose = () => UHostAutoStart.IsEnabled;
            _form.FormClosed += (_, _) => ExitThread();
            _form.AutoStartChanged += (_, _) => UpdateTray();

            var menu = new ContextMenuStrip();
            menu.Items.Add("Open uHost", null, (_, _) => ShowWindow());
            menu.Items.Add("Start sites now", null, (_, _) => StartSites(showSummary: true));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit (stop sites)", null, (_, _) => _form.ExitApplication());
            UHostTheme.Apply(menu);
            menu.Renderer = UHostTheme.Renderer;
            _tray = new NotifyIcon
            {
                Icon = UHostTheme.AppIcon ?? _form.Icon,
                Text = "uHost",
                ContextMenuStrip = menu,
            };
            _tray.DoubleClick += (_, _) => ShowWindow();
            UpdateTray();

            // The hidden window needs a handle to receive BeginInvoke from the activation wait.
            _ = _form.Handle;

            // A second "uHost.exe" without arguments brings this window to the front instead of opening a new one.
            _activateWait = ThreadPool.RegisterWaitForSingleObject(_activate, (_, _) => _form.BeginInvoke(new Action(ShowWindow)), null, Timeout.Infinite, executeOnlyOnce: false);

            if (background)
            {
                _tray.Visible = true;
                var timer = new System.Windows.Forms.Timer { Interval = 1500 };
                timer.Tick += (_, _) =>
                {
                    timer.Stop();
                    timer.Dispose();
                    StartSites(showSummary: true);
                };
                timer.Start();
            }
            else
            {
                MainForm = form;
                form.Show();
            }
        }

        /// <summary>
        /// Single instance for the interactive case: returns false (after activating the running uHost) when another
        /// uHost is already running and no configuration file was passed on the command line.
        /// </summary>
        public static bool TryAcquire(bool hasFiles, out Mutex mutex, out EventWaitHandle activate)
        {
            mutex = new Mutex(initiallyOwned: true, InstanceMutexName, out var createdNew);
            activate = new EventWaitHandle(false, EventResetMode.AutoReset, ActivateEventName);
            if (createdNew || hasFiles)
            {
                return true;
            }

            activate.Set();
            return false;
        }

        private void UpdateTray()
        {
            _tray.Visible = UHostAutoStart.IsEnabled || !_form.Visible;
        }

        private void ShowWindow()
        {
            if (!_form.Visible)
            {
                _form.Show();
                _form.RefreshSiteStates();
            }

            if (_form.WindowState == FormWindowState.Minimized)
            {
                _form.WindowState = FormWindowState.Normal;
            }

            _form.Activate();
        }

        private void StartSites(bool showSummary)
        {
            UHostAutoStart.Result result;
            Cursor.Current = Cursors.WaitCursor;
            try
            {
                result = UHostAutoStart.StartSites();
            }
            finally
            {
                Cursor.Current = Cursors.Default;
            }

            if (_form.Visible)
            {
                _form.RefreshSiteStates();
            }

            if (!showSummary)
            {
                return;
            }

            var running = result.Started.Concat(result.AlreadyRunning).ToList();
            var text = running.Count == 0 ? "No site is running." : "Running: " + string.Join(", ", running);
            if (result.Failed.Count > 0)
            {
                text += "\nNot started: " + string.Join("; ", result.Failed);
            }

            _tray.Visible = true;
            _tray.ShowBalloonTip(8000, "uHost", text.Length > 250 ? text.Substring(0, 250) + "…" : text, result.Failed.Count > 0 ? ToolTipIcon.Warning : ToolTipIcon.Info);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _activateWait.Unregister(null);
                _tray.Visible = false;
                _tray.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
