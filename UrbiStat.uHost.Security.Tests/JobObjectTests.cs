// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    /// <summary>
    /// The Job Object limits are enforced by the Windows kernel. These tests read the limits back from the kernel and
    /// observe their effect on real processes (harmless system executables, loopback only).
    /// </summary>
    public class JobObjectTests
    {
        private const uint BreakawayOk = 0x00000800;
        private const uint SilentBreakawayOk = 0x00001000;

        private static string System32(string name) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), name);

        private static Dictionary<string, string?> Environment0() =>
            Environment.GetEnvironmentVariables().Cast<System.Collections.DictionaryEntry>().ToDictionary(e => (string)e.Key, e => e.Value as string, StringComparer.OrdinalIgnoreCase);

        [Fact]
        public void KernelReportsKillOnCloseNoBreakawayAndUiRestrictions()
        {
            using var job = new JobObject();
            var flags = job.LimitFlags;
            Assert.True(JobObject.KillOnCloseFlagSet(flags));
            Assert.Equal(0u, flags & (BreakawayOk | SilentBreakawayOk));
            Assert.Equal(JobObject.DefaultUIRestrictions, job.UIRestrictions);
        }

        [Fact]
        public void ClosingTheJobTerminatesTheProcess()
        {
            var job = new JobObject();
            var started = NativeProcess.Start(System32("PING.EXE"), "-n 60 127.0.0.1", System32(string.Empty), Environment0(), job);
            using var process = started.Process;
            try
            {
                Assert.True(job.Contains(process.SafeHandle));
                Assert.False(process.HasExited);
            }
            finally
            {
                job.Dispose();
            }

            Assert.True(process.WaitForExit(10000), "the kernel must terminate the process when the job handle is closed");
        }

        [Fact]
        public void ChildProcessesStayInTheJobAndDieWithIt()
        {
            var job = new JobObject();
            var started = NativeProcess.Start(System32("cmd.exe"), "/d /c \"PING.EXE -n 60 127.0.0.1\"", System32(string.Empty), Environment0(), job);
            using var parent = started.Process;
            Process? child = null;
            try
            {
                for (var attempt = 0; attempt < 50 && child == null; attempt++)
                {
                    child = FindChild(parent.Id, "PING.EXE");
                    if (child == null)
                    {
                        System.Threading.Thread.Sleep(100);
                    }
                }

                Assert.NotNull(child);
                Assert.True(job.Contains(child!.SafeHandle), "a child created by a contained process must be in the same job");
            }
            finally
            {
                job.Dispose();
            }

            Assert.True(child!.WaitForExit(10000));
            child.Dispose();
        }

        [Fact]
        public void ActiveProcessLimitIsEnforcedByTheKernel()
        {
            var job = new JobObject(activeProcessLimit: 1);
            var started = NativeProcess.Start(System32("cmd.exe"), "/d /c \"PING.EXE -n 2 127.0.0.1\"", System32(string.Empty), Environment0(), job);
            using var parent = started.Process;
            try
            {
                Assert.True(parent.WaitForExit(15000));
                Assert.NotEqual(0, parent.ExitCode); // cmd.exe cannot create PING.EXE: the job allows one process
            }
            finally
            {
                job.Dispose();
            }
        }

        private static Process? FindChild(int parentId, string name)
        {
            using var searcher = new ManagementObjectSearcher($"SELECT ProcessId, Name FROM Win32_Process WHERE ParentProcessId = {parentId}");
            foreach (ManagementObject item in searcher.Get())
            {
                using (item)
                {
                    if (string.Equals(item["Name"] as string, name, StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            return Process.GetProcessById(Convert.ToInt32(item["ProcessId"], System.Globalization.CultureInfo.InvariantCulture));
                        }
                        catch (ArgumentException)
                        {
                            return null;
                        }
                    }
                }
            }

            return null;
        }
    }
}
