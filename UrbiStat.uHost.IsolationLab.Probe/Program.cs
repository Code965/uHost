// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

// Isolation lab probe (test-only, never shipped). It tries ONE operation the way untrusted code would: directly,
// without the Secure File Access Layer, either through System.IO or through the native Win32 API. The result is the
// process exit code, so the probe needs no writable location even when it runs with a restricted identity:
//   0 = allowed, 5 = access denied by Windows, 2 = not found, 3 = other I/O error, 10 = connection blocked/refused,
//   99 = usage error.

using System;
using System.ComponentModel;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

return Probe.Run(args);

internal static class Probe
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint OPEN_ALWAYS = 4;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReadFile(SafeFileHandle file, byte[] buffer, int toRead, out int read, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WriteFile(SafeFileHandle file, byte[] buffer, int toWrite, out int written, IntPtr overlapped);

    public static int Run(string[] args)
    {
        if (args.Length != 2)
        {
            return 99;
        }

        try
        {
            switch (args[0])
            {
                case "read-managed":
                    _ = File.ReadAllBytes(args[1]);
                    return 0;
                case "write-managed":
                    File.AppendAllText(args[1], "probe");
                    return 0;
                case "list-managed":
                    _ = Directory.GetFileSystemEntries(args[1]);
                    return 0;
                case "read-native":
                    return Native(args[1], GENERIC_READ, OPEN_EXISTING, write: false);
                case "write-native":
                    return Native(args[1], GENERIC_WRITE, OPEN_ALWAYS, write: true);
                case "connect":
                    using (var client = new TcpClient())
                    {
                        client.Connect("127.0.0.1", int.Parse(args[1], System.Globalization.CultureInfo.InvariantCulture));
                    }

                    return 0;
                default:
                    return 99;
            }
        }
        catch (UnauthorizedAccessException)
        {
            return 5;
        }
        catch (FileNotFoundException)
        {
            return 2;
        }
        catch (DirectoryNotFoundException)
        {
            return 2;
        }
        catch (SocketException)
        {
            return 10;
        }
        catch (IOException)
        {
            return 3;
        }
    }

    private static int Native(string path, uint access, uint disposition, bool write)
    {
        using var handle = CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, disposition, 0, IntPtr.Zero);
        if (handle.IsInvalid)
        {
            var error = Marshal.GetLastWin32Error();
            return error == 5 ? 5 : error == 2 || error == 3 ? 2 : 3;
        }

        var buffer = new byte[16];
        var ok = write ? WriteFile(handle, buffer, buffer.Length, out _, IntPtr.Zero) : ReadFile(handle, buffer, buffer.Length, out _, IntPtr.Zero);
        if (!ok)
        {
            return Marshal.GetLastWin32Error() == 5 ? 5 : 3;
        }

        return 0;
    }
}
