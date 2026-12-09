// Copyright (c) Lex Li. All rights reserved.
// 
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using Exception = System.Exception;

namespace Microsoft.Web.Administration
{
    using System.Diagnostics;
    using System.IO;
    using System.Linq;
    using System.Net;
    using System.Security.Cryptography.X509Certificates;
    using System.Windows.Forms;
    using Microsoft.Extensions.Logging;
    using JexusManager;
    using static System.Windows.Forms.VisualStyles.VisualStyleElement.Window;

    public enum CertificateMappingState
    {
        HostNameNotMatched,
        RegistrationFailed,
        RegistrationSucceeded,
        UacCancelled,
        Win32ErrorOccurred,
        GenericErrorOccurred,
        CertificateHashNotMatched,
        CertificateStoreNotMatched,
        IpEndPointInvalid,
    }

    public static class BindingUtility
    {
        private static readonly ILogger _logger = LogHelper.GetLogger("BindingUtility");

        private const string AppIdIisExpress = "214124cd-d05b-4309-9af9-9caa44b2b74a";

        private const string AppIdIis = "4dc3e181-e14b-4a21-b022-59fc669b0914";
        private const string SubjectAlternativeNameOid = "2.5.29.17";
        private const string DnsNamePrefix = "DNS Name=";

        internal static void Reinitialize(this Binding original, Binding binding)
        {
            if (original.Parent.Parent.Server.SupportsSni)
            {
                if (original.GetIsSni() && (!binding.GetIsSni() || original.Host != binding.Host))
                {
                    original.CleanUpMapping();
                }

                original.SslFlags = binding.SslFlags;
            }

            original.BindingInformation = binding.BindingInformation;
            original.Protocol = binding.Protocol;
            original.CertificateHash = binding.CertificateHash;
            original.CertificateStoreName = binding.CertificateStoreName;
            binding.Delete();
        }

        internal static (CertificateMappingState state, string message) FixCertificateMapping(this Binding binding, X509Certificate2 certificate2, bool suppressHostNameMatching = false)
        {
            if (binding.Protocol == "http")
            {
                return (CertificateMappingState.RegistrationSucceeded, null);
            }

            if (binding.Parent.Parent.Server.SupportsSni)
            {
                if (binding.GetIsSni())
                {
                    if (!suppressHostNameMatching && !certificate2.MatchHostName(binding.Host))
                    {
                        return (CertificateMappingState.HostNameNotMatched, "SNI mode requires host name matches common name of the certificate");
                    }

                    // handle SNI
                    var sni = NativeMethods.QuerySslSniInfo(new Tuple<string, int>(binding.Host,
                        binding.EndPoint.Port));
                    return AddMapping(binding, sni, true);
                }
            }

            // handle IP based
            if (binding.EndPoint == null)
            {
                return (CertificateMappingState.IpEndPointInvalid, "This binding does not have valid IP endpoint");
            }

            var certificate = NativeMethods.QuerySslCertificateInfo(binding.EndPoint);
            return AddMapping(binding, certificate, false);
        }

        private static (CertificateMappingState state, string message) AddMapping(this Binding binding, NativeMethods.ISslCertificateInfo certificate, bool sni)
        {
            var arguments = binding.ToAddMappingArguments(sni);
            if (certificate == null)
            {
                return ManipulateCertificateMapping(arguments);
            }

            if (!certificate.Hash.SequenceEqual(binding.CertificateHash))
            {
                var result =
                    MessageBox.Show(
                        "At least one other site is using the same HTTPS binding and the binding is configured with a different certificate. Are you sure that you want to reuse this HTTPS binding and reassign the other site or sites to use the new certificate?",
                        "TODO",
                        MessageBoxButtons.YesNo,
                        MessageBoxIcon.Question,
                        MessageBoxDefaultButton.Button1);
                if (result != DialogResult.Yes)
                {
                    return (CertificateMappingState.CertificateHashNotMatched, "Certificate hash does not match. Please use the certificate that matches HTTPS binding");
                }

                return ManipulateCertificateMapping(arguments);
            }

            if (string.Equals(certificate.StoreName, binding.CertificateStoreName, StringComparison.OrdinalIgnoreCase))
            {
                return (CertificateMappingState.RegistrationSucceeded, null);
            }

            // TODO: can this happen?
            return (CertificateMappingState.CertificateStoreNotMatched, "Certificate store name does not match. Please use the certificate that matches HTTPS binding");
        }

        private static (CertificateMappingState state, string message) ManipulateCertificateMapping(IReadOnlyList<KeyValuePair<string, string>> arguments)
        {
            // uHost: no cmd.exe, validated structured arguments, ElevationGate (disabled by default).
            var (success, message) = PrivilegedHelper.Run(
                "Register HTTPS certificate mapping (HTTP.sys)",
                "HTTP.sys SSL bindings are machine-wide and can only be changed by an administrator.",
                arguments,
                arguments.Where(a => a.Key == "a" || a.Key == "o" || a.Key == "x" || a.Key == "h").Select(a => $"/{a.Key}:{a.Value}"));
            return success
                ? (CertificateMappingState.RegistrationSucceeded, null)
                : (CertificateMappingState.RegistrationFailed, $"Register new certificate failed: {message}");
        }

        internal static bool? Verify(string protocol, string address, string port, CertificateInfo certificate)
        {
            IPAddress ip = IPAddress.Any;
            if (address != StringExtensions.AllUnassigned && !IPAddress.TryParse(address, out ip))
            {
                return null;
            }

            if (!int.TryParse(port, out int portNumber))
            {
                return null;
            }

            if (portNumber < 1 || portNumber > 65535)
            {
                return null;
            }

            if (protocol != "https")
            {
                return false;
            }

            if (certificate == null)
            {
                // no certificate
                return null;
            }

            var found = NativeMethods.QuerySslCertificateInfo(new IPEndPoint(ip, portNumber));
            if (found == null)
            {
                // need to create mapping
                return true;
            }

            if (found.Hash.SequenceEqual(certificate.Certificate.GetCertHash()))
            {
                // hash match, no need to change mapping
                return false;
            }

            // replace mapping
            return true;
        }

        public static string GetAppName(string appId)
        {
            if (appId == AppIdIis)
            {
                return "IIS";
            }

            if (appId == AppIdIisExpress)
            {
                return "IIS Express";
            }

            return string.Empty;
        }

        public static string CleanUpMapping(this Binding binding)
        {
            if (binding.Protocol == "http")
            {
                return string.Empty;
            }

            var sni = true;
#if !IIS
            sni = binding.GetIsSni();
#endif            
            return binding.RemoveMapping(sni);
        }

        private static string RemoveMapping(this Binding binding, bool sni)
        {
            if (binding.EndPoint == null)
            {
                return "Remove SNI certificate failed: the binding has no end point.";
            }

            var arguments = binding.ToRemoveMappingArguments(sni);
            var (success, message) = PrivilegedHelper.Run(
                "Remove HTTPS certificate mapping (HTTP.sys)",
                "HTTP.sys SSL bindings are machine-wide and can only be changed by an administrator.",
                arguments,
                new[] { binding.ToString() });
            return success ? string.Empty : $"Remove SNI certificate failed: {message}";
        }

        private static IReadOnlyList<KeyValuePair<string, string>> ToRemoveMappingArguments(this Binding binding, bool sni)
        {
            var hash = binding.CertificateHash == null ? string.Empty : Convert.ToHexStringLower(binding.CertificateHash);
            var list = new List<KeyValuePair<string, string>>
            {
                PrivilegedHelper.Arg("h", hash),
                PrivilegedHelper.Arg("s", binding.CertificateStoreName),
                PrivilegedHelper.Arg("i", AppIdIisExpress),
                PrivilegedHelper.Arg("o", binding.EndPoint.Port),
            };
            if (sni)
            {
                list.Add(PrivilegedHelper.Arg("x", binding.Host));
            }

            return list;
        }

        public static string AddReservedUrl(string url)
        {
            // uHost: a reservation is the machine-wide permission to listen on that address, so the same network
            // policy as for bindings applies (ugeo mapped only to loopback in the hosts file: allowed; LAN names,
            // IP addresses and wildcards: only when the enterprise policy allows non-local bindings).
            if (!Uri.TryCreate(url.Replace("://+:", "://wildcard:", StringComparison.Ordinal).Replace("://*:", "://wildcard:", StringComparison.Ordinal), UriKind.Absolute, out var uri))
            {
                return $"failed to add reserved URL: '{url}' is not a valid URL prefix.";
            }

            var host = uri.Host == "wildcard" ? string.Empty : uri.Host;
            var bindingInformation = uri.HostNameType == UriHostNameType.IPv4 || uri.HostNameType == UriHostNameType.IPv6
                ? $"{uri.Host}:{uri.Port}:"
                : $"*:{uri.Port}:{host}";
            var refusal = UrbiStat.uHost.Security.SecurityContext.Current.Network.CheckBinding(bindingInformation, url);
            if (refusal != null)
            {
                return $"failed to add reserved URL: {refusal}";
            }

            var (success, message) = PrivilegedHelper.Run(
                "Add HTTP.sys URL reservation",
                "URL reservations allow IIS Express to listen on non-localhost addresses and are machine-wide.",
                new[] { PrivilegedHelper.Arg("u", url) },
                new[] { url });
            return success ? string.Empty : $"failed to add reserved URL: {message}";
        }

        public static string ToUrlPrefix(this Binding binding)
        {
            var name = binding.Host == "*" || binding.Host == string.Empty ? "*" : binding.Host;
            return $"{binding.Protocol}://{name}:{binding.EndPoint.Port}/";
        }

        public static bool MatchHostName(this X509Certificate2 certificate, string host)
        {
            var extension = certificate.Extensions[SubjectAlternativeNameOid];
            if (extension != null)
            {
                var names = extension.Format(true);
                var lines = new StringReader(names);
                string line;
                while ((line = lines.ReadLine()) != null)
                {
                    if (line.StartsWith(DnsNamePrefix) && line.Substring(DnsNamePrefix.Length).MatchHostName(host))
                    {
                        return true;
                    }
                }
            }

            return certificate.GetNameInfo(X509NameType.SimpleName, false).MatchHostName(host);
        }

        private static IReadOnlyList<KeyValuePair<string, string>> ToAddMappingArguments(this Binding binding, bool sni)
        {
            var list = new List<KeyValuePair<string, string>>
            {
                PrivilegedHelper.Arg("h", Convert.ToHexStringLower(binding.CertificateHash)),
                PrivilegedHelper.Arg("s", binding.CertificateStoreName),
                PrivilegedHelper.Arg("i", AppIdIisExpress),
                PrivilegedHelper.Arg("a", binding.EndPoint.Address),
                PrivilegedHelper.Arg("o", binding.EndPoint.Port),
            };
            if (sni)
            {
                list.Add(PrivilegedHelper.Arg("x", binding.Host));
            }

            return list;
        }
    }
}
