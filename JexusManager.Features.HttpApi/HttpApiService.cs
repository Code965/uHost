// Copyright (c) Lex Li. All rights reserved.
//
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Web.Administration;
using Microsoft.Web.Management.Server;

namespace JexusManager.Features.HttpApi
{
    internal sealed class HttpApiService : ModuleService
    {
        [ModuleServiceMethod]
        public ReservedUrlsItem[] GetReservedUrls()
        {
            var result = new List<ReservedUrlsItem>();
            var httpNamespaceAcls = Microsoft.Web.Administration.NativeMethods.QueryHttpNamespaceAcls();
            foreach (var mapping in httpNamespaceAcls)
            {
                result.Add(new ReservedUrlsItem { UrlPrefix = mapping.UrlPrefix, SecurityDescriptor = mapping.SecurityDescriptor });
            }

            return result.ToArray();
        }

        [ModuleServiceMethod]
        public string AddReservedUrl(string urlPrefix)
        {
            return BindingUtility.AddReservedUrl(urlPrefix);
        }

        [ModuleServiceMethod]
        public bool DeleteReservedUrl(string urlPrefix, string securityDescriptor)
        {
            return RunElevated("Delete HTTP.sys URL reservation", new[] { PrivilegedHelper.Arg("u", urlPrefix), PrivilegedHelper.Arg("d", securityDescriptor) }, urlPrefix);
        }

        [ModuleServiceMethod]
        public IpMappingItem[] GetIpMappings()
        {
            var result = new List<IpMappingItem>();
            var ipMappings = Microsoft.Web.Administration.NativeMethods.QuerySslCertificateInfo();
            foreach (var mapping in ipMappings)
            {
                result.Add(new IpMappingItem
                {
                    Address = mapping.IpPort.Address.ToString(),
                    Port = mapping.IpPort.Port.ToString(),
                    AppId = mapping.AppId.ToString(),
                    Hash = Convert.ToHexStringLower(mapping.Hash),
                    Store = mapping.StoreName
                });
            }

            return result.ToArray();
        }

        [ModuleServiceMethod]
        public bool DeleteIpMapping(string address, string port)
        {
            return RunElevated("Delete HTTP.sys IP SSL mapping", new[] { PrivilegedHelper.Arg("a", address), PrivilegedHelper.Arg("o", port) }, $"{address}:{port}");
        }

        [ModuleServiceMethod]
        public SniMappingItem[] GetSniMappings()
        {
            var result = new List<SniMappingItem>();
            var sniMappings = Microsoft.Web.Administration.NativeMethods.QuerySslSniInfo();
            foreach (var mapping in sniMappings)
            {
                result.Add(new SniMappingItem
                {
                    Host = mapping.Host,
                    Port = mapping.Port.ToString(),
                    AppId = mapping.AppId.ToString(),
                    Hash = Convert.ToHexStringLower(mapping.Hash),
                    Store = mapping.StoreName
                });
            }

            return result.ToArray();
        }

        [ModuleServiceMethod]
        public bool DeleteSniMapping(string host, string port)
        {
            return RunElevated("Delete HTTP.sys SNI SSL mapping", new[] { PrivilegedHelper.Arg("x", host), PrivilegedHelper.Arg("o", port) }, $"{host}:{port}");
        }

        [ModuleServiceMethod]
        public X509Certificate2 GetCertificate(string thumbprint, string store)
        {
            using X509Store personal = new X509Store(store, StoreLocation.LocalMachine);
            try
            {
                personal.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                var found = personal.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false);
                return found.Count > 0 ? found[0] : null;
            }
            catch (CryptographicException)
            {
                return null;
            }
        }

        private static bool RunElevated(string operation, KeyValuePair<string, string>[] arguments, string resource)
        {
            // uHost: HTTP.sys changes are disabled by default (ElevationGate); no cmd.exe; validated arguments.
            return PrivilegedHelper.Run(operation, "HTTP.sys configuration is machine-wide and requires administrative rights.", arguments, new[] { resource }).Success;
        }
    }
}
