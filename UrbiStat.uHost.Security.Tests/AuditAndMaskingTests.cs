// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System;
using System.IO;
using System.Linq;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class AuditAndMaskingTests
    {
        [Theory]
        [InlineData("Server=db01;Database=uGeo;User Id=app;Password=Fict1t10us!;", "Fict1t10us!")]
        [InlineData("Data Source=.;pwd=hunter2-fake", "hunter2-fake")]
        [InlineData("<add name=\"x\" connectionString=\"Server=a;Password=abc123fake\" />", "abc123fake")]
        [InlineData("<virtualDirectory userName=\"u\" password=\"VdirFakePwd\" />", "VdirFakePwd")]
        [InlineData("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlZmFrZQ", "eyJhbGciOiJIUzI1NiJ9")]
        [InlineData("Cookie: ASP.NET_SessionId=fakesession123", "fakesession123")]
        [InlineData("https://user:FakeUrlPass@intranet.example/", "FakeUrlPass")]
        [InlineData("CertificateInstaller.exe /f:c.pfx /p:FakePfxPassword", "FakePfxPassword")]
        [InlineData("token ghp_abcdefghijklmnopqrstuvwxyz0123456789", "ghp_abcdefghijklmnopqrstuvwxyz0123456789")]
        [InlineData("key AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP")]
        [InlineData("?api_key=FAKEKEY123&x=1", "FAKEKEY123")]
        [InlineData("-----BEGIN RSA PRIVATE KEY-----\nMIIFAKE\n-----END RSA PRIVATE KEY-----", "MIIFAKE")]
        [InlineData("AccountKey=FakeStorageKey==;", "FakeStorageKey")]
        // Independent verification 1.1, gap 7.
        [InlineData("{ \"password\": \"FakeJsonPwd\" }", "FakeJsonPwd")]
        [InlineData("{\"Authentication\":{\"ClientSecret\": \"FakeClientSecret\"}}", "FakeClientSecret")]
        [InlineData("DB_PASSWORD=FakeEnvPwd", "FakeEnvPwd")]
        [InlineData("AZURE_CLIENT_SECRET=FakeAzureSecret", "FakeAzureSecret")]
        [InlineData("<add key=\"SmtpPassword\" value=\"FakeAppSettingPwd\" />", "FakeAppSettingPwd")]
        [InlineData("<add key=\"ApiKey\" value=\"FakeAppSettingKey\" />", "FakeAppSettingKey")]
        [InlineData("<machineKey validationKey=\"FAKEVALIDATIONKEY0123\" decryptionKey=\"FAKEDECRYPTIONKEY0123\" />", "FAKEVALIDATIONKEY0123")]
        [InlineData("<machineKey validationKey=\"FAKEVALIDATIONKEY0123\" decryptionKey=\"FAKEDECRYPTIONKEY0123\" />", "FAKEDECRYPTIONKEY0123")]
        [InlineData("Server=db;User ID=sa;Pass Word=FakeSpacedPwd;", "FakeSpacedPwd")]
        public void MasksSecrets(string input, string secret)
        {
            var masked = SecretMasker.Redact(input);
            Assert.DoesNotContain(secret, masked);
            Assert.Contains(SecretMasker.Mask, masked);
        }

        [Fact]
        public void KeepsNonSecretText()
        {
            const string text = @"Started site uGeo-Dev on *:8080:localhost from C:\Development\uGeo";
            Assert.Equal(text, SecretMasker.Redact(text));
        }

        [Fact]
        public void ExceptionRedactionHasNoStackTrace()
        {
            var ex = new InvalidOperationException("Login failed; Password=FakeExceptionSecret");
            var masked = SecretMasker.Redact(ex);
            Assert.DoesNotContain("FakeExceptionSecret", masked);
            Assert.DoesNotContain(" at ", masked);
        }

        [Fact]
        public void AuditLogIsStructuredAndMasked()
        {
            using var lab = new Lab();
            var context = lab.Context();
            context.Audit.Write("Site.Modified", AuditSeverity.Information, "Edit site", AuditOutcome.Success, "uGeo-Dev", "connectionString=\"Server=a;Password=FakeAuditPwd\"", "uGeo");
            var file = Directory.GetFiles(context.Paths.LogDirectory, "audit-*.jsonl").Single();
            var content = File.ReadAllText(file);
            Assert.DoesNotContain("FakeAuditPwd", content);
            var entry = context.Audit.Query(e => e.EventType == "Site.Modified").Single();
            Assert.Equal("uGeo", entry.Project);
            Assert.Equal(AuditOutcome.Success, entry.Outcome);
            Assert.Equal(Environment.UserName, entry.User.Split('\\').Last());
            Assert.Equal("test", entry.Version);
        }

        [Fact]
        public void AuditLogRotatesBySize()
        {
            using var lab = new Lab();
            lab.WriteEnterprisePolicy(new { AuditMaxFileSizeBytes = 64 * 1024 });
            var context = lab.Context();
            var payload = new string('x', 2000);
            for (var i = 0; i < 80; i++)
            {
                context.Audit.Write("Test.Rotation", AuditSeverity.Information, "rotation", AuditOutcome.Success, payload);
            }

            Assert.True(Directory.GetFiles(context.Paths.LogDirectory, "audit-*.jsonl").Length >= 2);
        }

        [Fact]
        public void ExportContainsOnlyMaskedEvents()
        {
            using var lab = new Lab();
            var context = lab.Context();
            context.Audit.Write("X", AuditSeverity.Warning, "op", AuditOutcome.Denied, "r", "pwd=FakeExportSecret");
            var destination = Path.Combine(lab.Root, "export.jsonl");
            Assert.Equal(1, context.Audit.Export(destination, e => e.EventType == "X"));
            Assert.DoesNotContain("FakeExportSecret", File.ReadAllText(destination));
        }

        [Fact]
        public void DisabledAuditStillTracksLastDenied()
        {
            using var lab = new Lab();
            var logger = new AuditLogger(Path.Combine(lab.Root, "logs"), () => new SecuritySettings { EnableAuditLog = false }, "test");
            logger.Write("Security.AccessDenied", AuditSeverity.Warning, "Read", AuditOutcome.Denied, @"C:\x");
            Assert.NotNull(logger.LastDenied);
            Assert.Empty(Directory.GetFiles(logger.Directory));
        }

        [Fact]
        public void PrivateFoldersAreNotWritableByOtherUsers()
        {
            using var lab = new Lab();
            var context = lab.Context();
            context.Audit.Write("X", AuditSeverity.Information, "op", AuditOutcome.Success);
            Assert.False(SecureDirectory.IsWritableByNonAdministratorsExcept(context.Paths.LogDirectory, System.Security.Principal.WindowsIdentity.GetCurrent().User!));
        }
    }
}
