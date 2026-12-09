// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json.Nodes;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    /// <summary>Backup listing integrity and bounded diff (hardening 1.1). Fictitious data under %TEMP% only.</summary>
    public class BackupIntegrityTests
    {
        [Fact]
        public void ListSkipsEntryWhoseOriginalPathDoesNotMatchItsFolder()
        {
            using var lab = new Lab();
            var context = lab.Context();
            var first = Path.Combine(lab.Projects, "a", "web.config");
            var second = Path.Combine(lab.Projects, "b", "web.config");
            var entry = context.Backups.Backup(first, Encoding.UTF8.GetBytes("<configuration>a</configuration>"), "test", null, manual: true)!;
            context.Backups.Backup(second, Encoding.UTF8.GetBytes("<configuration>b</configuration>"), "test", null, manual: true);

            // Tamper with the metadata: claim that the backup in folder "a" belongs to file "b".
            var folder = Path.Combine(context.Paths.BackupDirectory, BackupManager.KeyFor(first));
            var meta = Path.Combine(folder, entry.Id + ".json");
            var node = JsonNode.Parse(File.ReadAllText(meta))!;
            node["OriginalPath"] = second;
            File.WriteAllText(meta, node.ToJsonString());

            Assert.Empty(context.Backups.List(first));
            Assert.Single(context.Backups.List(second));
            Assert.DoesNotContain(context.Backups.List(), e => e.Id == entry.Id);
        }

        [Fact]
        public void ListSkipsEntryWithStoredFileOutsideItsFolder()
        {
            using var lab = new Lab();
            var context = lab.Context();
            var file = Path.Combine(lab.Projects, "web.config");
            var entry = context.Backups.Backup(file, Encoding.UTF8.GetBytes("<configuration />"), "test", null, manual: true)!;

            var folder = Path.Combine(context.Paths.BackupDirectory, BackupManager.KeyFor(file));
            var meta = Path.Combine(folder, entry.Id + ".json");
            var node = JsonNode.Parse(File.ReadAllText(meta))!;
            node["StoredFile"] = @"..\" + Path.GetFileName(folder) + @"\" + entry.StoredFile;
            File.WriteAllText(meta, node.ToJsonString());

            Assert.Empty(context.Backups.List(file));
        }

        [Fact]
        public void ListKeepsUntamperedEntries()
        {
            using var lab = new Lab();
            var context = lab.Context();
            var file = Path.Combine(lab.Projects, "site", "applicationhost.config");
            context.Backups.Backup(file, Encoding.UTF8.GetBytes("v1"), "test", null, manual: true);
            context.Backups.Backup(file, Encoding.UTF8.GetBytes("v2"), "test", null, manual: true);
            Assert.Equal(2, context.Backups.List(file).Count);
            Assert.Equal(2, context.Backups.List().Count);
        }

        [Fact]
        public void DiffReportsChangedLines()
        {
            var diff = BackupManager.Diff("a\nb\nc", "a\nB\nc");
            Assert.Equal(new[] { "  a", "- b", "+ B", "  c" }, diff);
        }

        [Fact]
        public void DiffOfIdenticalTextsHasNoChanges()
        {
            var text = string.Join("\n", Enumerable.Range(0, 50_000).Select(i => "line " + i));
            var diff = BackupManager.Diff(text, text, maxLines: 100_000);
            Assert.All(diff, line => Assert.StartsWith("  ", line));
            Assert.Equal(50_000, diff.Count);
        }

        [Fact]
        public void DiffOfLargeFilesWithSmallChangeIsStillComputed()
        {
            var lines = Enumerable.Range(0, 15_000).Select(i => "<add key=\"k" + i + "\" />").ToArray();
            var before = string.Join("\n", lines);
            lines[7_000] = "<add key=\"changed\" />";
            var after = string.Join("\n", lines);
            var changes = BackupManager.Diff(before, after).Where(l => !l.StartsWith("  ", System.StringComparison.Ordinal)).ToList();
            Assert.Equal(new[] { "- <add key=\"k7000\" />", "+ <add key=\"changed\" />" }, changes);
        }

        [Fact]
        public void DiffRefusesHugeChangedRegion()
        {
            // 3000 x 3000 changed lines = 9e6 cells > MaxDiffCells (4e6): no large allocation, a single notice instead.
            var before = string.Join("\n", Enumerable.Range(0, 3_000).Select(i => "old " + i));
            var after = string.Join("\n", Enumerable.Range(0, 3_000).Select(i => "new " + i));
            var diff = BackupManager.Diff(before, after);
            Assert.Equal(new[] { BackupManager.TooLargeToDiff }, diff);
        }

        [Fact]
        public void DiffRefusesTooManyLines()
        {
            var text = string.Join("\n", Enumerable.Range(0, 30).Select(i => "x" + i));
            Assert.Equal(new[] { BackupManager.TooLargeToDiff }, BackupManager.Diff(text, text + "\ny", maxLines: 10));
        }
    }
}
