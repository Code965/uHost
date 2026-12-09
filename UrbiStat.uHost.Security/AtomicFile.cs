// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Crash-safe file replacement: content is written to a uniquely named temporary file in the same
    /// directory, flushed to disk, verified and then swapped in with a single rename (File.Replace / File.Move).
    /// If anything fails before the swap the original file is untouched.
    /// </summary>
    public static class AtomicFile
    {
        private const int SharingViolation = unchecked((int)0x80070020);
        private const int LockViolation = unchecked((int)0x80070021);

        public static void WriteAllText(string path, string content, Encoding? encoding = null) =>
            WriteAllBytes(path, (encoding ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)).GetBytes(content));

        public static void WriteAllBytes(string path, byte[] content, int retries = 5)
        {
            var directory = Path.GetDirectoryName(path) ?? throw new ArgumentException("The path has no directory.", nameof(path));
            var temp = Path.Combine(directory, $".{Path.GetFileName(path)}.uhost-{Guid.NewGuid():N}.tmp");
            try
            {
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(content, 0, content.Length);
                    stream.Flush(flushToDisk: true);
                }

                var expected = SHA256.HashData(content);
                if (!CryptographicOperations.FixedTimeEquals(expected, SHA256.HashData(File.ReadAllBytes(temp))))
                {
                    throw new IOException("Verification of the temporary file failed; the original file was not modified.");
                }

                for (var attempt = 0; ; attempt++)
                {
                    try
                    {
                        if (File.Exists(path))
                        {
                            File.Replace(temp, path, destinationBackupFileName: null, ignoreMetadataErrors: true);
                        }
                        else
                        {
                            File.Move(temp, path);
                        }

                        break;
                    }
                    catch (IOException ex) when ((ex.HResult == SharingViolation || ex.HResult == LockViolation) && attempt < retries)
                    {
                        // The file can be briefly locked by Visual Studio, IIS Express or an antivirus scanner.
                        Thread.Sleep(100 * (attempt + 1));
                    }
                }
            }
            finally
            {
                if (File.Exists(temp))
                {
                    try
                    {
                        File.Delete(temp);
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
            }
        }

        public static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data));

        public static string Sha256Hex(string file)
        {
            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
    }
}
