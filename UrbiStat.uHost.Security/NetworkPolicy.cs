// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Globalization;
using System.Net;

namespace UrbiStat.uHost.Security
{
    public enum BindingExposure
    {
        LocalOnly,
        Network,
        Invalid,
    }

    /// <summary>
    /// Application-level network policy for the uHost process. This is NOT a firewall: it governs what uHost
    /// itself initiates (connections, links opened in the browser) and how bindings are classified. It does not
    /// and must not restrict the traffic of IIS Express or of the hosted web application.
    /// </summary>
    public sealed class NetworkPolicy
    {
        private readonly Func<SecuritySettings> _settings;
        private readonly IAuditLogger _audit;

        public NetworkPolicy(Func<SecuritySettings> settings, IAuditLogger audit)
        {
            _settings = settings;
            _audit = audit;
        }

        public static bool IsLoopbackHost(string? host)
        {
            if (string.IsNullOrWhiteSpace(host))
            {
                return false;
            }

            var h = host.Trim().TrimStart('[').TrimEnd(']');
            if (string.Equals(h, "localhost", StringComparison.OrdinalIgnoreCase) || h.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (IPAddress.TryParse(h, out var address))
            {
                return IPAddress.IsLoopback(address);
            }

            // Development names such as "ugeo" that the hosts file maps only to 127.0.0.1/::1 never leave the machine.
            return HostsFile.IsLoopbackOnly(h);
        }

        /// <summary>Outbound connections from the uHost process (default: loopback only).</summary>
        public bool CanConnect(Uri uri, string purpose)
        {
            var allowed = uri.IsAbsoluteUri
                && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
                && (IsLoopbackHost(uri.Host) || _settings().AllowExternalConnections);
            if (!allowed)
            {
                _audit.Write("Network.ConnectionDenied", AuditSeverity.Warning, purpose, AuditOutcome.Denied, uri.GetLeftPart(UriPartial.Authority), "External connections are disabled by policy.");
            }

            return allowed;
        }

        /// <summary>
        /// Opening a URL in the user's browser. Only http/https. Loopback URLs (the sites being developed) are always
        /// allowed; external documentation links only when AllowExternalLinks is enabled.
        /// </summary>
        public bool CanOpenInBrowser(string url, out string reason)
        {
            reason = string.Empty;
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                reason = "Only http and https links can be opened.";
                _audit.Write("Network.LinkDenied", AuditSeverity.Warning, "Open link", AuditOutcome.Denied, url, reason);
                return false;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                reason = "Links with embedded credentials are not opened.";
                _audit.Write("Network.LinkDenied", AuditSeverity.Warning, "Open link", AuditOutcome.Denied, uri.GetLeftPart(UriPartial.Authority), reason);
                return false;
            }

            if (IsLoopbackHost(uri.Host) || _settings().AllowExternalLinks)
            {
                return true;
            }

            reason = "Opening external links is disabled by policy. The address can be copied and opened manually.";
            _audit.Write("Network.LinkDenied", AuditSeverity.Information, "Open link", AuditOutcome.Denied, uri.GetLeftPart(UriPartial.Path), reason);
            return false;
        }

        /// <summary>
        /// Classifies an IIS binding information string "ip:port:host".
        /// Local only: IP is loopback, or IP is "*" with host "localhost"/loopback (IIS Express then only answers
        /// requests addressed to localhost). Everything else (wildcard host, LAN IPs, public host names) is Network.
        /// NOTE (independent verification 1.1, gap 4): "LocalOnly" is a Host-header filter, not network isolation:
        /// HTTP.sys listens on all interfaces and answers a remote request that sends "Host: localhost". Only an
        /// inbound firewall rule makes it truly local (WINDOWS_ISOLATION §4.7, RISK_REGISTER R-25).
        /// </summary>
        public static BindingExposure Classify(string bindingInformation)
        {
            if (string.IsNullOrWhiteSpace(bindingInformation))
            {
                return BindingExposure.Invalid;
            }

            // IPv6 addresses are bracketed: [::1]:8080:host
            string ip;
            string rest;
            if (bindingInformation.StartsWith('['))
            {
                var close = bindingInformation.IndexOf(']', StringComparison.Ordinal);
                if (close < 0)
                {
                    return BindingExposure.Invalid;
                }

                ip = bindingInformation.Substring(1, close - 1);
                rest = bindingInformation.Substring(close + 1).TrimStart(':');
            }
            else
            {
                var first = bindingInformation.IndexOf(':', StringComparison.Ordinal);
                if (first < 0)
                {
                    return BindingExposure.Invalid;
                }

                ip = bindingInformation.Substring(0, first);
                rest = bindingInformation.Substring(first + 1);
            }

            var parts = rest.Split(':');
            if (parts.Length != 2 || !int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port < 1 || port > 65535)
            {
                return BindingExposure.Invalid;
            }

            var host = parts[1];
            if (ip != "*" && ip.Length > 0)
            {
                if (!IPAddress.TryParse(ip, out var address))
                {
                    return BindingExposure.Invalid;
                }

                return IPAddress.IsLoopback(address) && (host.Length == 0 || IsLoopbackHost(host)) ? BindingExposure.LocalOnly : BindingExposure.Network;
            }

            return IsLoopbackHost(host) ? BindingExposure.LocalOnly : BindingExposure.Network;
        }

        /// <summary>Returns null when the binding is acceptable, otherwise the reason it is refused by policy.</summary>
        public string? CheckBinding(string bindingInformation, string site)
        {
            var exposure = Classify(bindingInformation);
            if (exposure == BindingExposure.Invalid)
            {
                return "The binding is not valid (expected ip:port:host with a port between 1 and 65535).";
            }

            if (exposure == BindingExposure.Network && !_settings().AllowNonLocalBindings)
            {
                _audit.Write("Network.BindingDenied", AuditSeverity.Warning, "Configure binding", AuditOutcome.Denied, $"{site} {bindingInformation}", "Bindings reachable from the network are disabled by policy.");
                return "This binding would expose the site to the network. The enterprise policy only allows local bindings (for example *:8080:localhost).";
            }

            return null;
        }
    }
}
