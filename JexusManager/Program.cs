// Copyright (c) Lex Li. All rights reserved.
// 
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System.Reflection;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace JexusManager
{
    using JexusManager.Dialogs;
    using Microsoft.Extensions.DependencyInjection;
    using Microsoft.Extensions.Logging;
    using Mono.Options;
    using System;
    using System.Collections.Generic;
    using System.Drawing;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Windows.Forms;

    internal static class Program
    {
        public static IServiceProvider ServiceProvider { get; private set; }

        /// <summary>
        /// The main entry point for the application.
        /// </summary>
        [STAThread]
        private static void Main(string[] args)
        {
            var help = false;
            var background = false;
            OptionSet p =
                new OptionSet()
                    .Add("h|help|?", "Display help", delegate (string v) { if (v != null) help = true; })
                    .Add("background", "Start in the notification area and start the sites marked \"Start automatically\" (used at Windows sign-in)", delegate (string v) { if (v != null) background = true; });

            List<string> extra;
            try
            {
                extra = p.Parse(args);
            }
            catch (OptionException)
            {
                ShowHelp(p);
                return;
            }

            if (help)
            {
                ShowHelp(p);
                return;
            }

            // UI initialization
            // uHost: unhandled UI exceptions are reported locally (masked crash report), see UHostStartup.
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            ApplicationConfiguration.Initialize();
            UrbiStat.uHost.Ui.UHostTheme.Initialize(); // uHost redesign: white/green theme for every window
            var textBox = new RichTextBox
            {
                Multiline = true,
                ReadOnly = true,
                Dock = DockStyle.Fill,
                ScrollBars = RichTextBoxScrollBars.Vertical,
                Font = new Font("Consolas", 9),
                BackColor = Color.Black,
                ForeColor = Color.LightGray
            };

            var provider = new TextBoxLoggerProvider(textBox);
            var services = new ServiceCollection();
            services.AddLogging(builder =>
            {
                builder.AddProvider(provider);
                builder.SetMinimumLevel(LogLevel.Trace); // Set minimum logging level to Trace
            });

            ServiceProvider = services.BuildServiceProvider();

            var loggerFactory = ServiceProvider.GetRequiredService<ILoggerFactory>();
            LogHelper.Initialize(loggerFactory);
            UHostStartup.Initialize();

            // uHost: one interactive instance per user session; a second launch brings the running one to the front
            // (also the instance started in the background at sign-in). Opening configuration files still opens a new window.
            if (!UHostAppContext.TryAcquire(extra.Count > 0, out var instance, out var activate))
            {
                UHostStartup.Shutdown();
                return;
            }

            try
            {
                using var form = new MainForm(extra, textBox);
                using var context = new UHostAppContext(form, background, activate);
                Application.Run(context);
            }
            finally
            {
                GC.KeepAlive(instance);
                activate.Dispose();
                instance.Dispose();
                UHostStartup.Shutdown();
            }
        }

        private static void ShowHelp(OptionSet optionSet)
        {
            var textWriter = new StringWriter();
            textWriter.WriteLine(UHostBrand.WindowTitle);
            textWriter.WriteLine("uHost.exe [Options] [applicationhost.config] [applicationhost.config]");
            textWriter.WriteLine("Options:");
            optionSet.WriteOptionDescriptions(textWriter);

            MessageBox.Show(textWriter.ToString(), UHostBrand.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }
}
