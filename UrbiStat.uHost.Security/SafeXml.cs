// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System.IO;
using System.Xml;
using System.Xml.Linq;

namespace UrbiStat.uHost.Security
{
    /// <summary>
    /// Hardened XML loading for configuration files. XDocument.Load parses DTDs by default (DtdProcessing.Parse);
    /// IIS configuration files never need a DTD, so DTDs are prohibited outright (no XXE, no entity expansion
    /// "billion laughs"), no external resolver is used and the document size is bounded.
    /// </summary>
    public static class SafeXml
    {
        public const long MaxCharacters = 64L * 1024 * 1024;

        public static XmlReaderSettings CreateSettings() => new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersFromEntities = 0,
            MaxCharactersInDocument = MaxCharacters,
            IgnoreProcessingInstructions = false,
            CloseInput = false,
        };

        public static XDocument Load(Stream stream, LoadOptions options = LoadOptions.None)
        {
            using var reader = XmlReader.Create(stream, CreateSettings());
            return XDocument.Load(reader, options);
        }

        public static XDocument Load(TextReader text, LoadOptions options = LoadOptions.None)
        {
            using var reader = XmlReader.Create(text, CreateSettings());
            return XDocument.Load(reader, options);
        }
    }
}
