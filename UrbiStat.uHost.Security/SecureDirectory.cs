// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Creates uHost private folders (logs, backups, settings) with an explicit DACL:
    /// current user, SYSTEM and Administrators only, inheritance from the parent disabled.
    /// This uses the caller's own rights on folders it owns; it never requires elevation.
    /// </summary>
    public static class SecureDirectory
    {
        /// <summary>
        /// Creates <paramref name="path"/> with the private DACL, or verifies an existing folder: it must not be a link,
        /// must be owned by the current user, SYSTEM or Administrators, and its DACL must be protected and grant access
        /// only to those principals; otherwise the private DACL is reapplied. Fails closed: any problem throws
        /// (<see cref="UnauthorizedAccessException"/> or <see cref="IOException"/>), the folder is never left with
        /// inherited or foreign permissions.
        /// </summary>
        public static void EnsurePrivate(string path)
        {
            var info = new DirectoryInfo(Path.GetFullPath(path));
            if (!info.Exists)
            {
                info.Create(CreatePrivateSecurity());
                info.Refresh();
            }

            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException($"{info.FullName} is a link (reparse point) and cannot be used as a uHost private folder.");
            }

            var current = WindowsIdentity.GetCurrent().User!;
            var security = info.GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
            var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner == null || !(owner.Equals(current) || TrustedPrincipals.Contains(owner)))
            {
                throw new UnauthorizedAccessException(
                    $"{info.FullName} is owned by {owner?.Value ?? "an unknown principal"}, not by the current user, SYSTEM or Administrators; it cannot be used as a uHost private folder.");
            }

            if (IsPrivate(security, current))
            {
                return;
            }

            // Reapply the owner-only DACL (the caller owns the folder, so it holds WRITE_DAC). Failures propagate.
            info.SetAccessControl(CreatePrivateSecurity());
            if (!IsPrivate(info.GetAccessControl(AccessControlSections.Access), current))
            {
                throw new UnauthorizedAccessException($"The private permissions of {info.FullName} could not be applied.");
            }
        }

        /// <summary>
        /// True when the DACL does not inherit from the parent and every allow entry is for the current user, SYSTEM,
        /// Administrators or TrustedInstaller.
        /// </summary>
        private static bool IsPrivate(DirectorySecurity security, SecurityIdentifier current)
        {
            if (!security.AreAccessRulesProtected)
            {
                return false;
            }

            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow)
                {
                    continue;
                }

                if (rule.IdentityReference is not SecurityIdentifier sid || !(sid.Equals(current) || TrustedPrincipals.Contains(sid)))
                {
                    return false;
                }
            }

            return true;
        }

        public static DirectorySecurity CreatePrivateSecurity()
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inheritance = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var user = WindowsIdentity.GetCurrent().User!;
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inheritance, PropagationFlags.None, AccessControlType.Allow));
            return security;
        }

        /// <summary>
        /// True when a principal other than SYSTEM, Administrators or TrustedInstaller (for example Users,
        /// Authenticated Users, Everyone or the current standard user) can modify the file or folder.
        /// Used to decide whether an enterprise policy file can be trusted.
        /// </summary>
        public static bool IsWritableByNonAdministrators(string path) => IsWritableByNonAdministratorsExcept(path, null);

        /// <summary>
        /// True only when <paramref name="file"/>, its folder and every ancestor folder below
        /// <c>%ProgramData%</c> (or below the volume root) are owned by SYSTEM, Administrators or TrustedInstaller and
        /// cannot be modified by anyone else. The owner matters: an owner can always grant itself write access
        /// (implicit WRITE_DAC), so a standard user who creates the policy folder and then removes its own ACEs would
        /// otherwise pass the ACL check; a writable ancestor would let the folder be renamed and replaced.
        /// </summary>
        public static bool IsAdministrativelyProtected(string file, out string? reason)
        {
            var stop = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData).TrimEnd(Path.DirectorySeparatorChar);
            var current = Path.GetFullPath(file);
            while (!string.IsNullOrEmpty(current))
            {
                var parent = Path.GetDirectoryName(current);
                if (parent == null || string.Equals(current, stop, StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                FileSystemSecurity security = Directory.Exists(current)
                    ? new DirectoryInfo(current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access)
                    : new FileInfo(current).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
                var owner = security.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                if (owner == null || !TrustedPrincipals.Contains(owner))
                {
                    reason = $"{current} is owned by {owner?.Value ?? "an unknown principal"}, not by SYSTEM/Administrators/TrustedInstaller.";
                    return false;
                }

                if (IsWritableByNonAdministrators(current))
                {
                    reason = $"{current} can be modified by non-administrators.";
                    return false;
                }

                current = parent;
            }

            reason = null;
            return true;
        }

        private static readonly SecurityIdentifier[] TrustedPrincipals =
        {
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"), // TrustedInstaller
        };

        /// <summary>Same as <see cref="IsWritableByNonAdministrators"/>, additionally trusting <paramref name="owner"/>.</summary>
        public static bool IsWritableByNonAdministratorsExcept(string path, SecurityIdentifier? owner)
        {
            FileSystemSecurity security = Directory.Exists(path)
                ? new DirectoryInfo(path).GetAccessControl()
                : new FileInfo(path).GetAccessControl();
            var trusted = new[]
            {
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                new SecurityIdentifier("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"), // TrustedInstaller
            };
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                // Inherit-only entries (for example CREATOR OWNER on Program Files) do not apply to this object.
                if (rule.AccessControlType != AccessControlType.Allow || !GrantsWrite(rule.FileSystemRights)
                    || rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly))
                {
                    continue;
                }

                if (!trusted.Contains(rule.IdentityReference) && !rule.IdentityReference.Equals(owner))
                {
                    return true;
                }
            }

            return false;
        }

        private const FileSystemRights WriteRights = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes
            | FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles
            | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

        // Generic access bits as stored raw in an ACE (not mapped by .NET): GENERIC_ALL and GENERIC_WRITE imply write access.
        private const int GenericAll = 0x10000000;
        private const int GenericWrite = 0x40000000;

        /// <summary>True when <paramref name="rights"/> include any right that allows modifying, deleting or re-permissioning.</summary>
        public static bool GrantsWrite(FileSystemRights rights) =>
            (rights & WriteRights) != 0 || ((int)rights & (GenericAll | GenericWrite)) != 0;
    }
}
