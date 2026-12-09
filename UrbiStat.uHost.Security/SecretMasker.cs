// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Text.RegularExpressions;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Redacts secrets before text reaches a log, an exported report or an exception message shown to the user.
    /// Masking is best effort and pattern based: it is a safety net, not a reason to log sensitive content.
    /// </summary>
    public static class SecretMasker
    {
        public const string Mask = "***";

        private static readonly TimeSpan Timeout = TimeSpan.FromMilliseconds(250);

        private static readonly Regex[] Patterns =
        {
            // PEM private keys (any type).
            new Regex(@"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)", RegexOptions.Compiled, Timeout),

            // connectionString="..." / connectionString='...': the whole value is masked.
            new Regex(@"(?<k>connectionString\s*=\s*)(?<q>[""'])(?<v>.*?)\k<q>", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Storage / Service Bus / Event Hubs connection strings: the whole value of AccountKey, SharedAccessKey and
            // SharedAccessSignature is masked up to the next ';' (a SAS token contains '&' and '=', which the generic
            // pattern below treats as separators). AccountName, SharedAccessKeyName, User ID and Uid are not secrets.
            new Regex(@"(?<k>\b(AccountKey|SharedAccessKey|SharedAccessSignature)\s*=\s*)(?<v>[^;""'<>\s]+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // key=value pairs used in connection strings, INI files, command lines and query strings.
            new Regex(@"(?<k>\b(password|pwd|passwd|secret|client_secret|clientsecret|accountkey|sharedaccesskey|sharedaccesssignature|sig|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|token|auth)\b\s*[=:]\s*)(?<v>""[^""]*""|'[^']*'|[^;&\s,""'<>]+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Prefixed names (environment variables, appsettings keys): DB_PASSWORD=..., AZURE_CLIENT_SECRET=...,
            // Smtp.Password: ... ("\b" does not fire after "_", so the generic pattern above misses them).
            new Regex(@"(?<k>\b[A-Za-z0-9]+(?:[_.\-][A-Za-z0-9]+)*[_.\-](password|passwd|pwd|secret|token|api[_-]?key|apikey|accountkey|connectionstring)\b\s*[=:]\s*)(?<v>""[^""]*""|'[^']*'|[^;&\s,""'<>]+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // "Pass Word=..." (connection string spelling with a space).
            new Regex(@"(?<k>\bpass\s+word\s*=\s*)(?<v>""[^""]*""|'[^']*'|[^;&""'<>\r\n]+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // JSON members whose name contains a secret word: "password": "...", "ClientSecret": "...", "ApiKey": "...".
            new Regex(@"(?<k>""[^""\r\n]*(password|passwd|pwd|secret|token|api[_-]?key|apikey|accountkey|connectionstring|credential)[^""\r\n]*""\s*:\s*)(?<q>"")(?<v>(?:[^""\\]|\\.)*)""", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // appSettings: <add key="SmtpPassword" value="..." /> (the secret word is in the key, the secret in value).
            new Regex(@"(?<k><add\s+key\s*=\s*(?<kq>[""'])[^""']*(password|passwd|pwd|secret|token|api[_-]?key|apikey|accountkey|connectionstring|credential)[^""']*\k<kq>\s+value\s*=\s*)(?<q>[""'])(?<v>.*?)\k<q>", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Same, with other attributes between key and value: <add key="DbPassword" xdt:Transform="..." value="..." />.
            new Regex(@"(?<k><[\w:.\-]+(?:\s+[\w:.\-]+\s*=\s*(?:""[^""<>]*""|'[^'<>]*'))*?\s+key\s*=\s*(?<kq>[""'])[^""'<>]*(password|passwd|pwd|secret|token|api[_-]?key|apikey|accountkey|connectionstring|credential)[^""'<>]*\k<kq>(?:\s+[\w:.\-]+\s*=\s*(?:""[^""<>]*""|'[^'<>]*'))*?\s+value\s*=\s*)(?<q>[""'])(?<v>.*?)\k<q>", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Value before key: <add value="..." key="DbPassword" /> (attribute order is not significant in XML).
            new Regex(@"(?<k><[\w:.\-]+(?:\s+[\w:.\-]+\s*=\s*(?:""[^""<>]*""|'[^'<>]*'))*?\s+value\s*=\s*)(?<q>[""'])(?<v>(?:(?!\k<q>)[^<>\r\n])*)\k<q>(?=(?:\s+[\w:.\-]+\s*=\s*(?:""[^""<>]*""|'[^'<>]*'))*?\s+key\s*=\s*(?<kq>[""'])[^""'<>]*(password|passwd|pwd|secret|token|api[_-]?key|apikey|accountkey|connectionstring|credential)[^""'<>]*\k<kq>)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // <machineKey validationKey="..." decryptionKey="..."> (forms authentication / view state keys).
            new Regex(@"(?<k>\b(validationKey|decryptionKey)\s*=\s*)(?<q>[""'])(?<v>.*?)\k<q>", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // XML attributes such as password="..." (IIS virtual directory credentials, processModel, etc.).
            new Regex(@"(?<k>\b(password|pwd|secret|apiKey|token)\s*=\s*)(?<q>[""'])(?<v>.*?)\k<q>", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Authorization / Cookie headers.
            new Regex(@"(?<k>\b(Authorization|Proxy-Authorization)\s*:\s*)(?<v>[^\r\n]+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),
            new Regex(@"(?<k>\b(Cookie|Set-Cookie)\s*:\s*)(?<v>[^\r\n]+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),
            new Regex(@"(?<k>\bBearer\s+)(?<v>[A-Za-z0-9\-._~+/]+=*)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Credentials embedded in URLs: scheme://user:password@host.
            new Regex(@"(?<k>[a-z][a-z0-9+.\-]*://[^/\s:@]+:)(?<v>[^@\s/]+)(?=@)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Command line password switches: /p:secret, -p:secret, /password:secret, --password secret, --password=secret.
            new Regex(@"(?<k>(^|[\s""'])(/p:|-p:|/pass:|/password:|--password[ =]|-password[ =]|--passphrase[ =]|-passphrase[ =]))(?<v>""[^""]*""|\S+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // OpenSSL passphrase arguments: -passin pass:secret, -passout pass:secret (PFX export/import).
            new Regex(@"(?<k>\bpass:)(?<v>""[^""]*""|[^\s""']+)", RegexOptions.Compiled | RegexOptions.IgnoreCase, Timeout),

            // Well known token formats.
            new Regex(@"(?<v>\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)", RegexOptions.Compiled, Timeout),
            new Regex(@"(?<v>\bAKIA[0-9A-Z]{16}\b)", RegexOptions.Compiled, Timeout),
            new Regex(@"(?<v>\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b)", RegexOptions.Compiled, Timeout),
            new Regex(@"(?<v>\bxox[abprs]-[A-Za-z0-9\-]{10,}\b)", RegexOptions.Compiled, Timeout),
        };

        public static string Redact(string? value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return value ?? string.Empty;
            }

            var result = value;
            foreach (var pattern in Patterns)
            {
                try
                {
                    result = pattern.Replace(result, match =>
                    {
                        if (!match.Groups["v"].Success && !match.Groups["k"].Success)
                        {
                            return Mask;
                        }

                        var key = match.Groups["k"].Success ? match.Groups["k"].Value : string.Empty;
                        var quote = match.Groups["q"].Success ? match.Groups["q"].Value : string.Empty;
                        return key + quote + Mask + quote;
                    });
                }
                catch (RegexMatchTimeoutException)
                {
                    // Fail secure: if the input is pathological, drop it entirely.
                    return "[redacted: content could not be safely masked]";
                }
            }

            return result;
        }

        /// <summary>Redacts an exception into a single safe line (type and masked message only, no stack data).</summary>
        public static string Redact(Exception? exception)
        {
            if (exception == null)
            {
                return string.Empty;
            }

            return $"{exception.GetType().Name}: {Redact(exception.Message)}";
        }
    }
}
