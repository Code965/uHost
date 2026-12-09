// Copyright (c) Lex Li. All rights reserved.
// Modifications Copyright (c) 2026 uHost contributors.
//
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

// uHost privileged helper. It is started elevated only through PrivilegedHelper (ElevationGate, disabled by
// default) and performs only machine-wide HTTP.sys operations needed by IIS Express:
//   - add an HTTPS certificate mapping (IP or SNI):        /h /s /i /a /o [/x]
//   - remove HTTPS certificate mappings of a certificate:  /h /s /i /o [/x]   (no /a)
//   - remove an HTTPS mapping by endpoint:                 /a /o  or  /x /o
//   - add / remove an HTTP.sys URL reservation:            /u [/d]
// The upstream helper also ran arbitrary executables ("appcmd" verb), started/killed IIS Express sites and
// imported/removed LocalMachine certificates (PFX password on the command line): those paths are removed.
// Every value is validated HERE, on the elevated side, because the signed helper can be started with "runas" by any
// process, not only by uHost. The helper writes no log file (an elevated process writing into a folder the user
// controls is a redirection primitive); the result is the exit code, audited by uHost.
// Deletions act only on entries that uHost itself could have created: SSL mappings whose AppId is the IIS Express
// AppId, and URL reservations of a single http(s)://<host>:<port>/ granted only to the current user. Anything else
// (mappings of other products, wildcard or shared reservations) is refused with exit code -14 (-15: entry not found),
// so that the signed helper's UAC prompt cannot be used by another process to damage machine-wide HTTP.sys state.

using Microsoft.Web.Administration;
using Mono.Options;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Security.AccessControl;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using UrbiStat.uHost.Security;

const string IisExpressAppId = "214124cd-d05b-4309-9af9-9caa44b2b74a";
var allowedStores = new[] { "MY", "WebHosting" };

string store = null;
string hash = null;
string address = null;
string port = null;
string id = null;
string host = null;
string url = null;
string descriptor = null;

OptionSet p =
    new OptionSet()
        .Add("s:", "Store name (MY or WebHosting)", delegate (string v) { if (v != null) store = v; })
        .Add("h:", "Certificate hash", delegate (string v) { if (v != null) hash = v; })
        .Add("a:", "IP address", delegate (string v) { if (v != null) address = v; })
        .Add("o:", "Port number", delegate (string v) { if (v != null) port = v; })
        .Add("i:", "Application ID (IIS Express)", delegate (string v) { if (v != null) id = v; })
        .Add("x:", "SNI host name (not required when managing IP based bindings)", delegate (string v) { if (v != null) host = v; })
        .Add("u:", "Reserved URL", delegate (string v) { if (v != null) url = v; })
        .Add("d:", "Security descriptor of the reservation to delete", delegate (string v) { if (v != null) descriptor = v; });

if (args.Length == 0)
{
    ShowHelp(p);
    return -1;
}

List<string> extra;
try
{
    extra = p.Parse(args);
}
catch (OptionException ex)
{
    Report("Option exception: " + ex.Message);
    return -2;
}

if (extra.Count > 0)
{
    ShowHelp(p);
    return -3;
}

try
{
    if (url != null)
    {
        return HandleReservedUrl(url, descriptor);
    }

    if (store == null)
    {
        return DeleteMapping(address, port, host);
    }

    if (!allowedStores.Contains(store, StringComparer.OrdinalIgnoreCase))
    {
        Report("Only the MY and WebHosting certificate stores are supported.");
        return -10;
    }

    if (string.IsNullOrEmpty(hash))
    {
        if (address == null && host != null)
        {
            return DeleteMapping(null, port, host);
        }

        Report("A certificate hash is required.");
        return -6;
    }

    if (hash.Length != 40 || !hash.All(Uri.IsHexDigit))
    {
        Report("The certificate hash must be a SHA-1 thumbprint (40 hexadecimal characters).");
        return -11;
    }

    if (port == null)
    {
        // uHost: removing certificates from the LocalMachine store is not supported.
        Report("A port is required.");
        return -4;
    }

    using var personal = new X509Store(store, StoreLocation.LocalMachine);
    try
    {
        personal.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
    }
    catch (Exception ex)
    {
        Report("Certificate store open exception: " + ex.Message);
        return -5;
    }

    var selectedItem = personal.Certificates.Find(X509FindType.FindByThumbprint, hash, false);
    if (selectedItem.Count > 0)
    {
        X509Certificate2 cert = selectedItem[0];
        if (address == null)
        {
            return RemoveMappings(host, cert);
        }
        else
        {
            return CreateMapping(store, address, port, id, host, cert);
        }
    }

    Report("Certificate not found.");
    return -9;
}
catch (ArgumentException ex)
{
    Report("Invalid argument: " + ex.Message);
    return -12;
}
catch (Exception ex)
{
    Report("Unknown exception: " + ex.Message);
    return -7;
}

static void Report(string message)
{
    Console.Error.WriteLine(SecretMasker.Redact(message));
}

static int ParsePort(string value)
{
    if (!int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number) || number < 1 || number > 65535)
    {
        throw new ArgumentException("Invalid port.");
    }

    return number;
}

static string ValidHost(string value)
{
    if (Uri.CheckHostName(value) != UriHostNameType.Dns)
    {
        throw new ArgumentException("Invalid host name.");
    }

    return value;
}

static IPAddress ValidAddress(string value)
{
    if (!IPAddress.TryParse(value, out var parsed))
    {
        throw new ArgumentException("Invalid IP address.");
    }

    return parsed;
}

static bool IsIisExpressAppId(Guid appId) => appId == Guid.Parse(IisExpressAppId);

int DeleteMapping(string address, string port, string host)
{
    // Only a mapping that exists and belongs to IIS Express (same AppId as the add path) can be deleted.
    if (host == null)
    {
        var endpoint = new IPEndPoint(ValidAddress(address), ParsePort(port));
        var existing = NativeMethods.QuerySslCertificateInfo(endpoint);
        if (existing == null)
        {
            Report("No HTTPS certificate mapping exists for this IP endpoint.");
            return -15;
        }

        if (!IsIisExpressAppId(existing.AppId))
        {
            Report("The HTTPS certificate mapping does not belong to IIS Express; it is not deleted.");
            return -14;
        }

        NativeMethods.DeleteCertificateBinding(endpoint);
    }
    else
    {
        var binding = new Tuple<string, int>(ValidHost(host), ParsePort(port));
        var existing = NativeMethods.QuerySslSniInfo(binding);
        if (existing == null)
        {
            Report("No SNI certificate mapping exists for this host and port.");
            return -15;
        }

        if (!IsIisExpressAppId(existing.AppId))
        {
            Report("The SNI certificate mapping does not belong to IIS Express; it is not deleted.");
            return -14;
        }

        NativeMethods.DeleteSniBinding(binding);
    }

    return 0;
}

// Only http(s)://<dns name or literal IP>:<port>/ for one host: never wildcard (+ or *) reservations, never a path.
static bool IsSingleHostReservation(string value) =>
    System.Text.RegularExpressions.Regex.IsMatch(value, @"^https?://([A-Za-z0-9.\-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}/$")
    && Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.Port >= 1
    && (uri.HostNameType == UriHostNameType.Dns || uri.HostNameType == UriHostNameType.IPv4 || uri.HostNameType == UriHostNameType.IPv6);

// True when the DACL contains only plain access-allowed ACEs for the given user: the shape uHost adds (D:(A;;GX;;;<sid>)).
static bool GrantsOnlyTo(string sddl, SecurityIdentifier user)
{
    if (string.IsNullOrWhiteSpace(sddl))
    {
        return false;
    }

    RawSecurityDescriptor parsed;
    try
    {
        parsed = new RawSecurityDescriptor(sddl);
    }
    catch (ArgumentException)
    {
        return false;
    }

    if (parsed.DiscretionaryAcl == null || parsed.DiscretionaryAcl.Count == 0)
    {
        return false;
    }

    foreach (GenericAce ace in parsed.DiscretionaryAcl)
    {
        if (ace is not CommonAce common || common.AceQualifier != AceQualifier.AccessAllowed || common.IsCallback
            || !common.SecurityIdentifier.Equals(user))
        {
            return false;
        }
    }

    return true;
}

int HandleReservedUrl(string url, string descriptor)
{
    var user = WindowsIdentity.GetCurrent().User
        ?? throw new InvalidOperationException("The current user SID is not available.");

    if (descriptor != null)
    {
        // Deleting an existing reservation (HTTP API page): only a single-host reservation that exists and is granted
        // only to the current user (what uHost adds) can be deleted; wildcard, shared or system reservations cannot.
        if (!IsSingleHostReservation(url))
        {
            Report("Only http(s)://<host>:<port>/ reservations for a single host can be deleted.");
            return -13;
        }

        var existing = NativeMethods.QueryHttpNamespaceAcls()
            .FirstOrDefault(acl => string.Equals(acl.UrlPrefix, url, StringComparison.OrdinalIgnoreCase));
        if (existing == null)
        {
            Report("The URL reservation does not exist.");
            return -15;
        }

        if (!GrantsOnlyTo(existing.SecurityDescriptor, user))
        {
            Report("The URL reservation is not granted only to the current user; it is not deleted.");
            return -14;
        }

        NativeMethods.DeleteHttpNamespaceAcl(existing.UrlPrefix, existing.SecurityDescriptor);
        return 0;
    }

    // Adding: granted to the user who approved the elevation (same account under UAC), not to Everyone
    // (upstream used D:(A;;GX;;;WD)).
    if (!IsSingleHostReservation(url))
    {
        Report("Only http(s)://<host>:<port>/ reservations for a single host can be added.");
        return -13;
    }

    NativeMethods.BindHttpNamespaceAcl(url, $"D:(A;;GX;;;{user.Value})");
    return 0;
}

int CreateMapping(string store, string address, string port, string id, string host, X509Certificate2 selectedItem)
{
    if (!Guid.TryParse(id, out var appId) || appId != Guid.Parse(IisExpressAppId))
    {
        throw new ArgumentException("Only IIS Express certificate mappings can be created.");
    }

    if (host == null)
    {
        // register mapping
        var endpoint = new IPEndPoint(ValidAddress(address), ParsePort(port));
        NativeMethods.BindCertificate(endpoint, selectedItem.GetCertHash(), store, appId);
    }
    else
    {
        NativeMethods.BindSni(new Tuple<string, int>(ValidHost(host), ParsePort(port)), selectedItem.GetCertHash(), store, appId);
    }

    return 0;
}

int RemoveMappings(string host, X509Certificate2 cert)
{
    // Only the mappings of the certificate that belong to IIS Express (same AppId as the add path) are removed;
    // mappings of the same certificate made by other products are left untouched.
    var skipped = 0;
    if (host == null)
    {
        // remove IP based mappings of the certificate
        foreach (var mapping in NativeMethods.QuerySslCertificateInfo())
        {
            if (mapping.Hash.SequenceEqual(cert.GetCertHash()))
            {
                if (IsIisExpressAppId(mapping.AppId))
                {
                    NativeMethods.DeleteCertificateBinding(mapping.IpPort);
                }
                else
                {
                    skipped++;
                }
            }
        }
    }
    else
    {
        // remove SNI mappings of the certificate
        foreach (var mapping in NativeMethods.QuerySslSniInfo())
        {
            if (mapping.Hash.SequenceEqual(cert.GetCertHash()))
            {
                if (IsIisExpressAppId(mapping.AppId))
                {
                    NativeMethods.DeleteSniBinding(new Tuple<string, int>(mapping.Host, mapping.Port));
                }
                else
                {
                    skipped++;
                }
            }
        }
    }

    if (skipped > 0)
    {
        Report($"{skipped} mapping(s) of the certificate do not belong to IIS Express and were left untouched.");
    }

    return 0;
}

void ShowHelp(OptionSet optionSet)
{
    Console.WriteLine("uHost privileged helper (HTTP.sys SSL bindings and URL reservations).");
    Console.WriteLine("CertificateInstaller.exe [Options]");
    Console.WriteLine("Options:");
    optionSet.WriteOptionDescriptions(Console.Out);
}
