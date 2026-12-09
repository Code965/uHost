// Copyright (c) Lex Li. All rights reserved. 
//  
// Licensed under the MIT license. See LICENSE file in the project root for full license information. 
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using System.Xml.XPath;
using JexusManager;
using Microsoft.Extensions.Logging;
using UrbiStat.uHost.Security;

namespace Microsoft.Web.Administration
{
    internal static class AspNetCoreHelper
    {
        private static readonly ILogger _logger = LogHelper.GetLogger("AspNetCoreHelper");

        /// <summary>
        /// Adds the ASP.NET Core Module sections to an IIS Express configuration that hosts SDK-style web projects.
        /// uHost: reads and writes go through the Secure File Access Layer (authorization, backup, atomic write).
        /// </summary>
        internal static void FixConfigFile(string fileName)
        {
            var files = SecurityContext.Current.Files;
            var context = new FileOperationContext { Operation = "Add ASP.NET Core Module configuration", Reason = "The configuration hosts an ASP.NET Core project" };
            XDocument doc;
            using (var stream = files.OpenRead(fileName, context))
            {
                doc = SafeXml.Load(stream);
            }

            var fixSection = false;
            foreach (var vDir in doc.Descendants("virtualDirectory"))
            {
                var physicalPath = vDir.Attribute("physicalPath")?.Value;
                var project = physicalPath == null ? null : FindSingleProject(Environment.ExpandEnvironmentVariables(physicalPath));
                if (project == null || ReadProjectSdk(project) != "Microsoft.NET.Sdk.Web")
                {
                    continue;
                }

                fixSection = true;
                var siteName = vDir.Ancestors("site").Select(s => s.Attribute("name").Value).FirstOrDefault();
                FixSite(doc, siteName);
            }

            if (fixSection)
            {
                FixSection(doc);
                using var memory = new MemoryStream();
                doc.Save(memory);
                files.WriteAllBytes(fileName, memory.ToArray(), context);
            }
        }

        private static string FindSingleProject(string directory)
        {
            try
            {
                var projects = SecurityContext.Current.Files.EnumerateFiles(directory, "*.csproj", new FileOperationContext { Operation = "Detect project type", Interactive = false });
                return projects.Count == 1 ? projects[0] : null;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException)
            {
                return null;
            }
        }

        private static XDocument LoadProject(string project)
        {
            using var stream = SecurityContext.Current.Files.OpenRead(project, new FileOperationContext { Operation = "Detect project type", Interactive = false });
            return SafeXml.Load(stream);
        }

        private static string ReadProjectSdk(string project)
        {
            try
            {
                return LoadProject(project).Root?.Attribute("Sdk")?.Value;
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Xml.XmlException)
            {
                return null;
            }
        }

        private static void FixSite(XDocument xml, string siteName)
        {
            // Find the <location> element with a "path" attribute equal to site name
            XElement locationElement = xml.Descendants("location")
                .FirstOrDefault(e => e.Attribute("path")?.Value == siteName);

            // Create a new <location> element for site name
            XElement newLocationElement = new XElement("location",
                new XAttribute("path", siteName),
                new XAttribute("inheritInChildApplications", "false"),
                new XElement("system.webServer",
                    new XElement("modules",
                        new XElement("remove", new XAttribute("name", "WebMatrixSupportModule"))),
                    new XElement("handlers",
                        new XElement("add",
                            new XAttribute("name", "aspNetCore"),
                            new XAttribute("path", "*"),
                            new XAttribute("verb", "*"),
                            new XAttribute("modules", "AspNetCoreModuleV2"),
                            new XAttribute("resourceType", "Unspecified"))),
                    new XElement("aspNetCore",
                        new XAttribute("processPath", "%LAUNCHER_PATH%"),
                        new XAttribute("stdoutLogEnabled", "false"),
                        new XAttribute("hostingModel", "InProcess"),
                        new XAttribute("startupTimeLimit", "3600"),
                        new XAttribute("requestTimeout", "23:00:00")),
                    new XElement("httpCompression",
                        new XElement("dynamicTypes",
                            new XElement("add",
                                new XAttribute("mimeType", "text/event-stream"),
                                new XAttribute("enabled", "false"))))));

            if (locationElement != null)
            {
                // Replace the existing <location> element with the new one
                locationElement.ReplaceWith(newLocationElement);
            }
            else
            {
                // Add the new <location> element to the <configuration> element
                xml.Element("configuration").Add(newLocationElement);
            }
        }

        private static void FixSection(XDocument xml)
        {
            // Find all descendant elements named "section"
            IEnumerable<XElement> sections = xml.Descendants("section");

            // Check if any of the "section" elements have a "name" attribute equal to "aspNetCore"
            bool aspNetCoreExists = sections.Any(s => s.Attribute("name")?.Value == "aspNetCore");

            if (!aspNetCoreExists)
            {
                // Create a new section element for "aspNetCore"
                XElement aspNetCoreSection = new XElement("section",
                    new XAttribute("name", "aspNetCore"),
                    new XAttribute("overrideModeDefault", "Allow"));

                // Find the sectionGroup element with the name "system.webServer"
                XElement sectionGroup = xml.Descendants("sectionGroup")
                    .FirstOrDefault(sg => sg.Attribute("name")?.Value == "system.webServer");

                if (sectionGroup != null)
                {
                    // Add the "aspNetCore" section element to the sectionGroup
                    sectionGroup.Add(aspNetCoreSection);
                }
            }

            // Find the <globalModules> element in <system.webServer>
            XElement globalModulesElement = xml.Descendants("system.webServer")
                .Elements("globalModules").FirstOrDefault();

            // Check if the <globalModules> element already contains an <add> element with name="AspNetCoreModuleV2"
            bool aspNetCoreModuleExists = globalModulesElement?.Descendants("add")
                .Any(e => e.Attribute("name")?.Value == "AspNetCoreModuleV2") ?? false;

            if (!aspNetCoreModuleExists)
            {
                // Create a new <add> element for AspNetCoreModuleV2
                XElement aspNetCoreModuleElement = new XElement("add",
                    new XAttribute("name", "AspNetCoreModuleV2"),
                    new XAttribute("image", "%IIS_BIN%\\Asp.Net Core Module\\V2\\aspnetcorev2.dll"));

                // Add the new <add> element to the <globalModules> element
                globalModulesElement.Add(aspNetCoreModuleElement);
            }

            // Find the <modules> element under <system.webServer> inside <location>
            XElement modulesElement = xml.Descendants("location")
                .Where(e => e.Attribute("path")?.Value == "")
                .Elements("system.webServer")
                .Elements("modules")
                .FirstOrDefault();

            // Check if the <modules> element already contains an <add> element with name="AspNetCoreModuleV2"
            bool aspNetCoreModuleExistsInLocation = modulesElement?.Descendants("add")
                .Any(e => e.Attribute("name")?.Value == "AspNetCoreModuleV2") ?? false;

            if (!aspNetCoreModuleExistsInLocation)
            {
                // Create a new <add> element for AspNetCoreModuleV2
                XElement aspNetCoreModuleElement = new XElement("add",
                    new XAttribute("name", "AspNetCoreModuleV2"));

                modulesElement.Add(aspNetCoreModuleElement);
            }
        }

        /// <summary>
        /// Environment variables needed by the ASP.NET Core Module to launch an already built SDK-style project.
        /// </summary>
        /// <remarks>
        /// uHost: the upstream implementation ran "dotnet restore" and "dotnet build" in the site folder every time
        /// a site was started (arbitrary MSBuild code execution and network access) and spawned vswhere.exe for
        /// .NET Core 2.x. uHost never builds projects: build them with Visual Studio or MSBuild first.
        /// </remarks>
        private static readonly Regex TargetFrameworkPattern =
            new Regex(@"^net(coreapp)?[0-9]+(\.[0-9]+)?(-[a-z0-9.]+)?$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

        private static readonly Regex PackageVersionPattern =
            new Regex(@"^[0-9]+(\.[0-9]+){1,3}(-[A-Za-z0-9.]+)?$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

        public static IDictionary<string, string> GetLauncherEnvironment(Site site, string actualExecutable)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var root = site.PhysicalPath.ExpandIisExpressEnvironmentVariables(actualExecutable);
            var project = FindSingleProject(root);
            if (project == null)
            {
                return result;
            }

            XDocument xml;
            try
            {
                xml = LoadProject(project);
            }
            catch (Exception ex) when (ex is IOException || ex is UnauthorizedAccessException || ex is System.Xml.XmlException)
            {
                return result;
            }

            var sdk = xml.Root?.Attribute("Sdk")?.Value;
            if (sdk != "Microsoft.NET.Sdk.Web" && sdk != "Microsoft.NET.Sdk.BlazorWebAssembly")
            {
                return result;
            }

            // uHost: project values become paths (and the program IIS Express launches), so they are validated
            // strictly: a crafted value such as "\\host\share" or "..\..\x" must not leave the site folder.
            var input = xml.Root.XPathSelectElement("/Project/PropertyGroup/TargetFramework")?.Value?.Trim();
            if (input == null || !TargetFrameworkPattern.IsMatch(input))
            {
                _logger.LogWarning("Unknown target framework in project {Project}", project);
                return result;
            }

            var siteRoot = Path.GetFullPath(root);
            var output = Path.GetFullPath(Path.Combine(siteRoot, "bin", "Debug", input));
            if (!PathValidator.IsSameOrDescendant(output, siteRoot))
            {
                _logger.LogWarning("Target framework of project {Project} points outside the site folder", project);
                return result;
            }

            var buildContext = new FileOperationContext { Operation = "Detect project output", Interactive = false };
            var name = Path.GetFileNameWithoutExtension(project);
            if (sdk == "Microsoft.NET.Sdk.BlazorWebAssembly")
            {
                var devServerVersion = xml.Descendants("PackageReference")
                    .Where(e => (string)e.Attribute("Include") == "Microsoft.AspNetCore.Components.WebAssembly.DevServer")
                    .Select(e => (string)e.Attribute("Version"))
                    .FirstOrDefault();
                if (devServerVersion != null && !PackageVersionPattern.IsMatch(devServerVersion))
                {
                    _logger.LogWarning("Invalid dev server version in project {Project}", project);
                    return result;
                }

                var dotnet = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe");
                var devServer = devServerVersion == null ? null : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages", "microsoft.aspnetcore.components.webassembly.devserver", devServerVersion, "tools", "blazor-devserver.dll");
                var assembly = Path.Combine(output, name + ".dll");
                if (devServer == null || !File.Exists(devServer) || !SecurityContext.Current.Files.Exists(assembly, buildContext) || !File.Exists(dotnet))
                {
                    _logger.LogWarning("Blazor WebAssembly project {Project} is not built or its dev server is missing; build it first", project);
                    return result;
                }

                result["ANCM_LAUNCHER_PATH"] = dotnet;
                result["ANCM_LAUNCHER_ARGS"] = $"\"{devServer}\" --applicationpath \"{assembly}\"";
                return result;
            }

            var primary = Path.Combine(output, name + ".exe");
            if (!SecurityContext.Current.Files.Exists(primary, buildContext))
            {
                _logger.LogWarning("Project {Project} is not built ({Primary} not found); build it with Visual Studio or MSBuild first", project, primary);
                return result;
            }

            var versionString = input.Substring(input.IndexOf("net", StringComparison.Ordinal) + 3);
            if (Version.TryParse(versionString, out var version) && version >= new Version(5, 0))
            {
                result["ANCM_LAUNCHER_PATH"] = primary;
                result["ASPNETCORE_ENVIRONMENT"] = "Development";
            }
            else
            {
                result["LAUNCHER_PATH"] = primary;
            }

            return result;
        }
    }
}
