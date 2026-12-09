// Copyright (c) 2026 uHost contributors.
//
// Feature catalog of the redesign (docs/design/uhost-redesign-green/data/features.json): category, short description and
// icon for each IIS feature page. Pages are matched by title; a page that is not in the catalog is never hidden: it
// goes to "Other" with its own description, so every feature uHost has stays reachable.

namespace UrbiStat.uHost.Ui
{
    using System;
    using System.Collections.Generic;

    public sealed class FeatureCatalogEntry
    {
        public FeatureCatalogEntry(string name, string description, string category, string icon)
        {
            Name = name;
            Description = description;
            Category = category;
            Icon = icon;
        }

        public string Name { get; }

        public string Description { get; }

        public string Category { get; }

        /// <summary>Embedded icon name for <see cref="SvgIcon"/>, for example "features/logging".</summary>
        public string Icon { get; }
    }

    public static class FeatureCatalog
    {
        public const string Other = "Other";

        /// <summary>Fixed category order (brief §4.5), then "Other" for pages outside the catalog.</summary>
        public static readonly IReadOnlyList<string> Categories = new[]
        {
            "HTTP Features", "Security", "Performance", "Health & Diagnostics", "Application Development", Other,
        };

        private static readonly Dictionary<string, FeatureCatalogEntry> Entries = Build();

        public static FeatureCatalogEntry Find(string pageTitle, string pageDescription)
        {
            if (pageTitle != null && Entries.TryGetValue(pageTitle.Trim(), out var entry))
            {
                return entry;
            }

            return new FeatureCatalogEntry(pageTitle ?? string.Empty, pageDescription ?? string.Empty, Other, "actions/config");
        }

        private static Dictionary<string, FeatureCatalogEntry> Build()
        {
            var list = new[]
            {
                new FeatureCatalogEntry("Default Document", "Files served at the site root", "HTTP Features", "features/default-document"),
                new FeatureCatalogEntry("Directory Browsing", "List folder contents", "HTTP Features", "features/directory-browsing"),
                new FeatureCatalogEntry("Error Pages", "Custom responses for HTTP errors", "HTTP Features", "features/error-pages"),
                new FeatureCatalogEntry("HTTP Redirect", "Send requests to another URL", "HTTP Features", "features/http-redirect"),
                new FeatureCatalogEntry("HTTP Response Headers", "Custom headers on every response", "HTTP Features", "features/http-response-headers"),
                new FeatureCatalogEntry("MIME Types", "File extensions and content types", "HTTP Features", "features/mime-types"),
                new FeatureCatalogEntry("Authentication", "Anonymous, Windows and Basic auth", "Security", "features/authentication"),
                new FeatureCatalogEntry("Authorization Rules", "Allow or deny users and roles", "Security", "features/authorization-rules"),
                new FeatureCatalogEntry("IP Address and Domain Restrictions", "Allow or block by IP or domain", "Security", "features/ip-address-and-domain-restrictions"),
                new FeatureCatalogEntry("ISAPI and CGI Restrictions", "Enable ISAPI and CGI extensions", "Security", "features/isapi-and-cgi-restrictions"),
                new FeatureCatalogEntry("Request Filtering", "Block by verb, extension or size", "Security", "features/request-filtering"),
                new FeatureCatalogEntry("SSL Settings", "Require SSL and client certificates", "Security", "features/ssl-settings"),
                new FeatureCatalogEntry("Compression", "Compress static and dynamic content", "Performance", "features/compression"),
                new FeatureCatalogEntry("Output Caching", "Cache rules for responses", "Performance", "features/output-caching"),
                new FeatureCatalogEntry("Failed Request Tracing", "Trace rules for failed requests", "Health & Diagnostics", "features/failed-request-tracing"),
                new FeatureCatalogEntry("Logging", "Log format and location", "Health & Diagnostics", "features/logging"),
                new FeatureCatalogEntry("ASP", "Classic ASP behavior and debugging", "Application Development", "features/asp"),
                new FeatureCatalogEntry("CGI", "CGI process settings", "Application Development", "features/cgi"),
                new FeatureCatalogEntry("Handler Mappings", "Map paths to request handlers", "Application Development", "features/handler-mappings"),
                new FeatureCatalogEntry("ISAPI Filters", "Filters on the request pipeline", "Application Development", "features/isapi-filters"),
                new FeatureCatalogEntry("Modules", "Native and managed modules", "Application Development", "features/modules"),
                new FeatureCatalogEntry("URL Rewrite", "Inbound and outbound rewrite rules", "Application Development", "features/url-rewrite"),

                // uHost pages that are not in the mockup: same style, closest category.
                new FeatureCatalogEntry("FastCGI Settings", "FastCGI applications and process settings", "Application Development", "features/cgi"),
                new FeatureCatalogEntry("HTTP API", "HTTP.sys URL reservations and bindings", "HTTP Features", "actions/bindings"),
            };

            var result = new Dictionary<string, FeatureCatalogEntry>(StringComparer.OrdinalIgnoreCase);
            foreach (var entry in list)
            {
                result[entry.Name] = entry;
            }

            // Page titles that differ from the catalog names.
            result["Failed Request Tracing Rules"] = Rename(result["Failed Request Tracing"], "Failed Request Tracing Rules");
            result["HTTP Redirection"] = Rename(result["HTTP Redirect"], "HTTP Redirection");
            return result;
        }

        private static FeatureCatalogEntry Rename(FeatureCatalogEntry entry, string name)
        {
            return new FeatureCatalogEntry(name, entry.Description, entry.Category, entry.Icon);
        }
    }
}
