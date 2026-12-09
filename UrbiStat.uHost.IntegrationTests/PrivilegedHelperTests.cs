// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.Collections.Generic;
using Microsoft.Web.Administration;
using Xunit;

namespace UrbiStat.uHost.IntegrationTests
{
    /// <summary>
    /// The privileged helper only accepts the HTTP.sys switches (SSL mappings, URL reservations).
    /// The switches of the removed operations (PFX import with password, appcmd, IIS Express site control) are refused
    /// before any elevation request.
    /// </summary>
    public sealed class PrivilegedHelperTests
    {
        [Theory]
        [InlineData("f")]
        [InlineData("p")]
        [InlineData("n")]
        [InlineData("verb")]
        [InlineData("input")]
        [InlineData("launcher")]
        [InlineData("config")]
        [InlineData("siteId")]
        [InlineData("resultFile")]
        [InlineData("k")]
        public void RemovedSwitchesAreRefused(string name)
        {
            var arguments = new List<KeyValuePair<string, string>> { PrivilegedHelper.Arg(name, "value") };
            Assert.Throws<ArgumentException>(() => PrivilegedHelper.BuildArguments(arguments));
        }

        [Fact]
        public void SslMappingArgumentsAreQuoted()
        {
            var arguments = new[]
            {
                PrivilegedHelper.Arg("h", "0642e76ee13f88f5ce08bfb16c57d2165e8d0172"),
                PrivilegedHelper.Arg("s", "MY"),
                PrivilegedHelper.Arg("a", "127.0.0.1"),
                PrivilegedHelper.Arg("o", 44300),
            };

            Assert.Equal("/h:\"0642e76ee13f88f5ce08bfb16c57d2165e8d0172\" /s:\"MY\" /a:\"127.0.0.1\" /o:\"44300\"", PrivilegedHelper.BuildArguments(arguments));
        }

        [Theory]
        [InlineData("localhost\" /verb:\"appcmd")]
        [InlineData("host\r\nname")]
        [InlineData("C:\\folder\\")]
        public void InjectionAttemptsAreRefused(string value)
        {
            var arguments = new[] { PrivilegedHelper.Arg("x", value) };
            Assert.Throws<ArgumentException>(() => PrivilegedHelper.BuildArguments(arguments));
        }
    }
}
