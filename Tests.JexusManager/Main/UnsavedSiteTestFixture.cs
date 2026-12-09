// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Web.Administration;
using Xunit;

namespace Tests.Main
{
    /// <summary>
    /// uHost regression: the "Add site" dialog builds the new site with new Site(collection), which attaches its
    /// &lt;site&gt; element to the configuration on the first write. When the dialog failed after that point (it crashed
    /// on non-localhost bindings), the element stayed and the next save wrote a duplicate site that IIS Express then
    /// refused to load ("Cannot add duplicate collection entry of type 'site'"). Delete() must remove exactly that
    /// element and keep the existing site with the same name and id.
    /// </summary>
    public class UnsavedSiteTestFixture
    {
        private static string Copy()
        {
            var file = Path.Combine(AppContext.BaseDirectory, $"uhost-unsaved-{Guid.NewGuid():N}.config");
            File.Copy("original.config", file);
            return file;
        }

        private static int SiteElements(string file, string name) => Regex.Matches(File.ReadAllText(file), $"<site name=\"{Regex.Escape(name)}\"").Count;

        [Fact]
        public void HalfBuiltSiteIsWrittenWhenNotDiscarded()
        {
            // Reproduces the defect seen on 2026-12-09: the orphan element ends up in the saved file.
            var file = Copy();
            try
            {
                var server = new IisExpressServerManager(file);
                var existing = server.Sites.First();
                var orphan = new Site(server.Sites) { Name = existing.Name, Id = existing.Id };
                orphan.Bindings.Add("*:80:ugeo", "http");
                server.CommitChanges();
                Assert.Equal(2, SiteElements(file, existing.Name));
            }
            finally
            {
                File.Delete(file);
            }
        }

        [Fact]
        public void HalfBuiltSiteWithTheSameKeyIsWrittenUnlessDiscarded()
        {
            var file = Copy();
            try
            {
                var server = new IisExpressServerManager(file);
                var existing = server.Sites.First();

                // What the dialog did before failing: same name and id as an existing site, attached but never added.
                var orphan = new Site(server.Sites) { Name = existing.Name, Id = existing.Id };
                orphan.Bindings.Add("*:80:ugeo", "http");
                orphan.Delete();
                server.CommitChanges();

                Assert.Equal(1, SiteElements(file, existing.Name));
                var reloaded = new IisExpressServerManager(file);
                Assert.Equal(existing.Name, reloaded.Sites[existing.Name].Name);
            }
            finally
            {
                File.Delete(file);
            }
        }
    }
}
