// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;

namespace Microsoft.Web.Administration
{
    /// <summary>
    /// HTTP.sys URL reservations (urlacl) as seen by a standard user. Without a reservation IIS Express, running as a
    /// standard user, can only listen on http(s)://localhost:&lt;port&gt;/ with a port above 1024 (measured: localhost:80
    /// is refused with E_ACCESSDENIED). With a reservation that grants the user "listen" (created once by an
    /// administrator, for example with tools/windows-hardening/Set-UHostLocalHostName.ps1) the same binding works
    /// without elevating IIS Express. uHost only reads the reservations.
    /// </summary>
    internal static class UrlReservation
    {
        private const int GenericAll = 0x10000000;
        private const int GenericExecute = 0x20000000;

        /// <summary>True when HTTP.sys needs a reservation for a standard user to listen on this binding.</summary>
        public static bool IsRequired(Binding binding)
        {
            var port = binding.EndPoint?.Port ?? 0;
            return port <= 1024 || !string.Equals(binding.Host, "localhost", StringComparison.OrdinalIgnoreCase);
        }

        public static string Prefix(Binding binding)
        {
            var host = string.IsNullOrEmpty(binding.Host) || binding.Host == "*" ? "*" : binding.Host;
            return $"{binding.Protocol}://{host}:{binding.EndPoint?.Port}/";
        }

        /// <summary>True when an existing reservation (exact or wildcard) grants the current user "listen".</summary>
        public static bool IsGrantedToCurrentUser(string prefix)
        {
            NativeMethods.HttpNamespaceAcl[] acls;
            try
            {
                acls = NativeMethods.QueryHttpNamespaceAcls();
            }
            catch (Exception ex) when (ex is System.Runtime.InteropServices.ExternalException || ex is InvalidOperationException)
            {
                return false;
            }

            if (!Uri.TryCreate(prefix.Replace("://*:", "://wildcard:", StringComparison.Ordinal), UriKind.Absolute, out var wanted))
            {
                return false;
            }

            var identity = WindowsIdentity.GetCurrent();
            var principals = (identity.Groups?.OfType<SecurityIdentifier>() ?? Enumerable.Empty<SecurityIdentifier>())
                .Append(identity.User!)
                .ToHashSet();
            foreach (var acl in acls)
            {
                if (!Covers(acl.UrlPrefix, prefix, wanted))
                {
                    continue;
                }

                RawSecurityDescriptor descriptor;
                try
                {
                    descriptor = new RawSecurityDescriptor(acl.SecurityDescriptor);
                }
                catch (ArgumentException)
                {
                    continue;
                }

                if (descriptor.DiscretionaryAcl == null)
                {
                    continue;
                }

                foreach (var ace in descriptor.DiscretionaryAcl.OfType<CommonAce>())
                {
                    if (ace.AceQualifier == AceQualifier.AccessAllowed && (ace.AccessMask & (GenericAll | GenericExecute)) != 0 && principals.Contains(ace.SecurityIdentifier))
                    {
                        return true;
                    }
                }
            }

            return false;
        }

        private static bool Covers(string reserved, string prefix, Uri wanted)
        {
            if (string.Equals(reserved, prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            // Strong (+) and weak (*) wildcard reservations for the same scheme and port.
            if (!Uri.TryCreate(reserved.Replace("://+:", "://plus:", StringComparison.Ordinal).Replace("://*:", "://wildcard:", StringComparison.Ordinal), UriKind.Absolute, out var r))
            {
                return false;
            }

            return string.Equals(r.Scheme, wanted.Scheme, StringComparison.OrdinalIgnoreCase)
                && r.Port == wanted.Port
                && r.AbsolutePath == "/"
                && (r.Host == "plus" || r.Host == "wildcard");
        }
    }
}
