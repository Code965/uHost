// Copyright (c) 2026 uHost contributors.

namespace UrbiStat.uHost.Ui
{
    using System;

    /// <summary>
    /// What the redesigned status bar shows on the right (visible features, config scope, site and its state).
    /// Pages publish it; the main window listens. Display only: nothing here drives behavior.
    /// </summary>
    public static class ShellStatus
    {
        public static event EventHandler Changed;

        public static int? FeatureCount { get; private set; }

        public static string Scope { get; private set; }

        public static string SiteName { get; private set; }

        public static bool? SiteRunning { get; private set; }

        public static void Publish(int? featureCount, string scope, string siteName, bool? siteRunning)
        {
            FeatureCount = featureCount;
            Scope = scope;
            SiteName = siteName;
            SiteRunning = siteRunning;
            Changed?.Invoke(null, EventArgs.Empty);
        }

        public static void Clear()
        {
            Publish(null, null, null, null);
        }
    }
}
