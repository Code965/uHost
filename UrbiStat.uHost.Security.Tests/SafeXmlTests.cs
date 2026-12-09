// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System.IO;
using System.Text;
using System.Xml;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class SafeXmlTests
    {
        private static MemoryStream Xml(string text) => new MemoryStream(Encoding.UTF8.GetBytes(text));

        [Fact]
        public void ExternalEntityIsRejected()
        {
            using var lab = new Lab();
            var secret = lab.File(@"Outside\secret.txt", "FICTITIOUS");
            var xml = $"<?xml version=\"1.0\"?><!DOCTYPE c [<!ENTITY x SYSTEM \"file:///{secret.Replace('\\', '/')}\">]><c>&x;</c>";
            Assert.Throws<XmlException>(() => SafeXml.Load(Xml(xml)));
        }

        [Fact]
        public void EntityExpansionBombIsRejected()
        {
            var xml = "<?xml version=\"1.0\"?><!DOCTYPE l [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">]><l>&c;</l>";
            Assert.Throws<XmlException>(() => SafeXml.Load(Xml(xml)));
        }

        [Fact]
        public void PlainConfigurationLoads()
        {
            var doc = SafeXml.Load(Xml("<?xml version=\"1.0\" encoding=\"utf-8\"?><configuration><system.webServer><defaultDocument enabled=\"true\" /></system.webServer></configuration>"));
            Assert.Equal("configuration", doc.Root!.Name.LocalName);
        }

        [Fact]
        public void MalformedXmlIsRejected()
        {
            Assert.Throws<XmlException>(() => SafeXml.Load(Xml("<configuration><unclosed></configuration>")));
        }
    }
}
