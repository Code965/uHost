// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

namespace JexusManager
{
    using System.Reflection;

    /// <summary>
    /// Product identity of uHost. The internal namespaces keep the upstream names (JexusManager,
    /// Microsoft.Web.*) on purpose, see docs/decisions/ADR-0004-namespaces.md.
    /// </summary>
    public static class UHostBrand
    {
        public const string ProductName = "uHost";

        public const string FullName = "Host Manager";

        public const string Company = "uHost";

        public const string Subtitle = "Secure Web Server Management";

        public const string Attribution = "Based on the open-source Jexus Manager project (MIT License, Copyright (c) Lex Li).";

        public const string UpstreamUrl = "https://github.com/jexuswebserver/JexusManager";

        public static string WindowTitle => $"{ProductName} — {FullName}";

        public static string Version =>
            typeof(UHostBrand).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion?.Split('+')[0]
            ?? typeof(UHostBrand).Assembly.GetName().Version?.ToString(3)
            ?? "1.0.0";
    }
}
