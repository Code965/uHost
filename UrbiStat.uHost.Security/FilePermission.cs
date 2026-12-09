// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Linq;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Granular file system permissions handled by the Secure File Access Layer.
    /// Reading a file never implies being able to enumerate, create, modify, rename or delete.
    /// </summary>
    [Flags]
    public enum FilePermission
    {
        None = 0,
        Read = 1,
        Enumerate = 2,
        Create = 4,
        Write = 8,
        Rename = 16,
        Delete = 32,

        ReadOnly = Read | Enumerate,
        ReadWrite = Read | Enumerate | Create | Write | Rename,
        Full = ReadWrite | Delete,
    }

    public static class FilePermissionParser
    {
        /// <summary>
        /// Parses "Read", "ReadWrite", "Read,Write", "Read|Enumerate" (case insensitive).
        /// Unknown tokens make the whole value invalid (fail secure: the rule is ignored).
        /// </summary>
        public static bool TryParse(string? value, out FilePermission permission)
        {
            permission = FilePermission.None;
            if (string.IsNullOrWhiteSpace(value))
            {
                return false;
            }

            foreach (var token in value.Split(new[] { ',', '|', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (!Enum.TryParse(token.Trim(), ignoreCase: true, out FilePermission part) || !Enum.IsDefined(typeof(FilePermission), part))
                {
                    permission = FilePermission.None;
                    return false;
                }

                permission |= part;
            }

            return permission != FilePermission.None;
        }

        public static string Describe(FilePermission permission)
        {
            if (permission == FilePermission.None)
            {
                return "None";
            }

            var names = new List<string>();
            foreach (var flag in new[] { FilePermission.Read, FilePermission.Enumerate, FilePermission.Create, FilePermission.Write, FilePermission.Rename, FilePermission.Delete })
            {
                if (permission.HasFlag(flag))
                {
                    names.Add(flag.ToString());
                }
            }

            return string.Join(", ", names.Distinct());
        }
    }
}
