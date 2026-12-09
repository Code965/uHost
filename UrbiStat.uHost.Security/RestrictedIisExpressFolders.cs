// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Prepares the folders a restricted-token IIS Express needs. The application authorization (SFAL) becomes an
    /// operating-system permission: the RESTRICTED SID is granted
    /// <list type="bullet">
    /// <item>Read &amp; execute on the configuration file and on the IIS Express configuration files next to it
    /// (aspnet.config, redirection.config when present), plus traverse/list on the configuration folder itself
    /// (not inherited: the other files of that folder are not granted), only when the SFAL authorizes reading the
    /// configuration file;</item>
    /// <item>Read &amp; execute on every site/application/virtual directory folder, only when the SFAL already
    /// authorizes reading it and the folder is not too broad, not sensitive and has no deny rule at or below it
    /// (otherwise the start is refused). The grant is inherited by the whole tree only when a recursive allow rule
    /// covers the folder; otherwise it reaches only the folder and its direct children, like the SFAL rule;</item>
    /// <item>Modify on IIS Express's own Logs and TraceLogFiles folders under Documents\IISExpress;</item>
    /// <item>Modify on a private TEMP (ASP.NET "Temporary ASP.NET Files", compilers) under the uHost data folder.</item>
    /// </list>
    /// Nothing else of the user's profile is granted, so Documents, .ssh, browser data and every other file granted
    /// only to the user stay out of reach of IIS Express and of the hosted application. The ACEs are additive,
    /// idempotent and audited; they only benefit restricted tokens. To remove them: icacls &lt;folder&gt; /remove *S-1-5-12 /t.
    /// </summary>
    public static class RestrictedIisExpressFolders
    {
        private const FileSystemRights ReadRights = FileSystemRights.ReadAndExecute;
        private const FileSystemRights WriteRights = FileSystemRights.Modify;

        // Enough to open files by name, list the folder and receive change notifications (applicationhost.config
        // reload); no access to the content of files that are not granted explicitly.
        private const FileSystemRights TraverseRights = FileSystemRights.Traverse | FileSystemRights.ListDirectory | FileSystemRights.ReadAttributes | FileSystemRights.Synchronize;

        // IIS Express configuration files that may sit next to applicationhost.config.
        private static readonly string[] ConfigurationCompanions = { "applicationhost.config", "aspnet.config", "redirection.config" };

        public sealed class Prepared
        {
            public string TempDirectory { get; init; } = string.Empty;

            public IReadOnlyList<string> GrantedFolders { get; init; } = Array.Empty<string>();
        }

        /// <summary>
        /// The IIS Express user home (Documents\IISExpress), resolved through the known-folder API: the IIS_USER_HOME
        /// environment variable is not trusted (it would redirect the Modify grants anywhere).
        /// </summary>
        public static string IisUserHome()
        {
            var documents = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (string.IsNullOrEmpty(documents) || !Path.IsPathFullyQualified(documents))
            {
                throw new InvalidOperationException("The Documents folder cannot be determined; the restricted IIS Express folders are not prepared.");
            }

            return Path.Combine(documents, "IISExpress");
        }

        public static Prepared Prepare(SecurityContext context, string configFile, IEnumerable<string> siteFolders, string site) =>
            Prepare(context, configFile, siteFolders, site, IisUserHome());

        /// <summary>Same as the public overload with an explicit IIS Express user home (tests use a %TEMP% folder).</summary>
        internal static Prepared Prepare(SecurityContext context, string configFile, IEnumerable<string> siteFolders, string site, string iisUserHome)
        {
            var granted = new List<string>();
            var configPath = Path.GetFullPath(configFile);
            if (!context.Files.IsAllowed(configPath, FilePermission.Read))
            {
                throw new SecureFileAccessDeniedException(configFile, FilePermission.Read, "The configuration file is not authorized.");
            }

            // Configuration: the files IIS Express reads, not the whole folder (which may contain anything).
            var configFolder = Path.GetDirectoryName(configPath)!;
            Grant(context, configFolder, TraverseRights, InheritanceFlags.None, PropagationFlags.None, site, granted);
            foreach (var name in new[] { Path.GetFileName(configPath) }.Concat(ConfigurationCompanions).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var file = Path.Combine(configFolder, name);
                if (File.Exists(file))
                {
                    Grant(context, file, ReadRights, InheritanceFlags.None, PropagationFlags.None, site, granted);
                }
            }

            foreach (var folder in siteFolders.Select(f => Path.GetFullPath(f)).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (!Directory.Exists(folder))
                {
                    continue;
                }

                var refusal = CheckSiteFolder(context, folder);
                if (refusal != null)
                {
                    throw new InvalidOperationException(
                        $"The folder {folder} cannot be made readable to the restricted IIS Express: {refusal}");
                }

                if (!context.Files.IsAllowed(folder, FilePermission.Read))
                {
                    throw new InvalidOperationException(
                        $"The folder {folder} is not authorized in uHost: with the restricted IIS Express only authorized folders are made readable to IIS Express. Authorize it first (Security Center).");
                }

                if (IsCoveredByRecursiveAllow(context, folder))
                {
                    Grant(context, folder, ReadRights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, site, granted);
                }
                else
                {
                    // Non-recursive SFAL rule: the folder and its direct children only (NoPropagateInherit).
                    Grant(context, folder, ReadRights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.NoPropagateInherit, site, granted);
                }
            }

            foreach (var name in new[] { "Logs", "TraceLogFiles" })
            {
                var folder = Directory.CreateDirectory(Path.Combine(iisUserHome, name)).FullName;
                Grant(context, folder, WriteRights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, site, granted);
            }

            var temp = Path.Combine(context.Paths.DataDirectory, "iisexpress", "temp");
            Directory.CreateDirectory(temp);
            Grant(context, temp, WriteRights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, site, granted);
            return new Prepared { TempDirectory = temp, GrantedFolders = granted };
        }

        /// <summary>
        /// Null when a site folder may be granted to RESTRICTED; otherwise the reason. On top of
        /// <see cref="SecureProcessLauncher.CheckSitePhysicalPath"/> (network, too broad, sensitive, denied), no deny
        /// rule may exist below the folder: the grant would otherwise expose it to IIS Express.
        /// </summary>
        public static string? CheckSiteFolder(SecurityContext context, string folder)
        {
            var refusal = SecureProcessLauncher.CheckSitePhysicalPath(folder, context.Settings);
            if (refusal != null)
            {
                return refusal;
            }

            var validation = context.Validator.Validate(folder);
            if (!validation.IsValid)
            {
                return validation.Message;
            }

            foreach (var candidate in new[] { validation.ApparentPath, validation.RealPath }.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                var below = context.Settings.DeniedPaths.FirstOrDefault(rule => !rule.IsExpired && PathValidator.IsSameOrDescendant(rule.CanonicalPath, candidate));
                if (below != null)
                {
                    return $"a {below.Source} deny rule exists inside it ('{below.CanonicalPath}').";
                }
            }

            return null;
        }

        /// <summary>True when RESTRICTED has an inheritable (whole tree) allow ACE with at least <paramref name="rights"/>.</summary>
        public static bool HasGrant(string folder, FileSystemRights rights) =>
            HasGrant(folder, rights, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None);

        /// <summary>
        /// True when RESTRICTED has an allow ACE with at least <paramref name="rights"/> on <paramref name="path"/>
        /// (file or folder) with the given inheritance, or with full inheritance (which covers any narrower one).
        /// </summary>
        public static bool HasGrant(string path, FileSystemRights rights, InheritanceFlags inheritance, PropagationFlags propagation)
        {
            var full = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var rules = GetSecurity(path).GetAccessRules(true, true, typeof(SecurityIdentifier));
            return rules.OfType<FileSystemAccessRule>().Any(r =>
                r.IdentityReference.Equals(RestrictedToken.RestrictedSid)
                && r.AccessControlType == AccessControlType.Allow
                && (r.FileSystemRights & rights) == rights
                && !r.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)
                && ((r.InheritanceFlags == full && r.PropagationFlags == PropagationFlags.None)
                    || (r.InheritanceFlags == inheritance && r.PropagationFlags == propagation)
                    || inheritance == InheritanceFlags.None));
        }

        private static bool IsCoveredByRecursiveAllow(SecurityContext context, string folder)
        {
            var validation = context.Validator.Validate(folder);
            if (!validation.IsValid)
            {
                return false;
            }

            var rules = context.AllAllowRules();
            bool Covered(string path) => rules.Any(rule =>
                !rule.IsExpired && !rule.IsFile && rule.Recursive
                && (rule.Permission & FilePermission.Read) == FilePermission.Read
                && PathValidator.IsSameOrDescendant(path, rule.CanonicalPath));
            return Covered(validation.ApparentPath) && Covered(validation.RealPath);
        }

        private static FileSystemSecurity GetSecurity(string path) =>
            Directory.Exists(path)
                ? new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access)
                : new FileInfo(path).GetAccessControl(AccessControlSections.Access);

        private static void Grant(SecurityContext context, string path, FileSystemRights rights, InheritanceFlags inheritance, PropagationFlags propagation, string site, List<string> granted)
        {
            if (HasGrant(path, rights, inheritance, propagation))
            {
                granted.Add(path);
                return;
            }

            var rule = new FileSystemAccessRule(RestrictedToken.RestrictedSid, rights, inheritance, propagation, AccessControlType.Allow);
            if (Directory.Exists(path))
            {
                var info = new DirectoryInfo(path);
                var security = info.GetAccessControl(AccessControlSections.Access);
                security.AddAccessRule(rule);
                info.SetAccessControl(security);
            }
            else
            {
                var info = new FileInfo(path);
                var security = info.GetAccessControl(AccessControlSections.Access);
                security.AddAccessRule(rule);
                info.SetAccessControl(security);
            }

            granted.Add(path);
            var scope = inheritance == InheritanceFlags.None ? "this object only" : propagation == PropagationFlags.NoPropagateInherit ? "folder and direct children" : "whole tree";
            context.Audit.Write("IisExpress.RestrictedGrant", AuditSeverity.Information, "Prepare restricted IIS Express", AuditOutcome.Success, path, $"RESTRICTED: {rights} ({scope})", site);
        }
    }
}
