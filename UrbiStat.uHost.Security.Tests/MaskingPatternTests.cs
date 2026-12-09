// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    /// <summary>Additional SecretMasker patterns (hardening 1.1). Fictitious values only.</summary>
    public class MaskingPatternTests
    {
        [Theory]
        // XML attributes where the value precedes the key.
        [InlineData("<add value=\"FakeValueFirstPwd\" key=\"DbPassword\" />", "FakeValueFirstPwd")]
        [InlineData("<add value='FakeSingleQuoted' key='SmtpPwd' />", "FakeSingleQuoted")]
        [InlineData("<add value=\"FakeTokenValue\" key=\"GitHubToken\"/>", "FakeTokenValue")]
        [InlineData("<add value=\"FakeApiKeyValue\" key=\"Maps.ApiKey\" />", "FakeApiKeyValue")]
        [InlineData("<add value=\"FakeSecretValue\" key=\"ClientSecret\" />", "FakeSecretValue")]
        [InlineData("<add value=\"Server=a;Database=b\" key=\"MainConnectionString\" />", "Server=a;Database=b")]
        [InlineData("<add value=\"FakeWithOtherAttr\" xdt:Transform=\"Replace\" key=\"DbPassword\" />", "FakeWithOtherAttr")]
        [InlineData("<add value=\"Fake'Quote\" key=\"DbPassword\" />", "Fake'Quote")]
        // Key first with another attribute in between.
        [InlineData("<add key=\"DbPassword\" xdt:Transform=\"Replace\" value=\"FakeKeyFirstPwd\" />", "FakeKeyFirstPwd")]
        // Storage / Service Bus connection strings.
        [InlineData("DefaultEndpointsProtocol=https;AccountName=fakeacct;AccountKey=RmFrZUtleQ+/abc==;EndpointSuffix=core.windows.net", "RmFrZUtleQ")]
        [InlineData("Endpoint=sb://fake.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=FakeSbKey123=", "FakeSbKey123")]
        [InlineData("BlobEndpoint=https://fake.blob.core.windows.net/;SharedAccessSignature=sv=2020-08-04&ss=b&srt=sco&sp=rl&se=2030-01-01&sig=FakeSig%2Babc", "FakeSig%2Babc")]
        [InlineData("BlobEndpoint=https://fake.blob.core.windows.net/;SharedAccessSignature=sv=2020-08-04&ss=b&srt=sco&sp=rl&se=2030-01-01&sig=FakeSig%2Babc", "srt=sco")]
        // PFX passphrase switches.
        [InlineData("tool.exe -f:c.pfx -p:FakeDashPfxPwd", "FakeDashPfxPwd")]
        [InlineData("CertificateInstaller.exe /f:c.pfx /p:FakeSlashPfxPwd", "FakeSlashPfxPwd")]
        [InlineData("tool --password FakeLongSwitchPwd --out c.pfx", "FakeLongSwitchPwd")]
        [InlineData("tool --password=FakeEqualsPwd", "FakeEqualsPwd")]
        [InlineData("openssl pkcs12 -export -in c.pem -out c.pfx -passout pass:FakeOpensslPwd", "FakeOpensslPwd")]
        public void MasksAdditionalSecrets(string input, string secret)
        {
            var masked = SecretMasker.Redact(input);
            Assert.DoesNotContain(secret, masked);
            Assert.Contains(SecretMasker.Mask, masked);
        }

        [Theory]
        [InlineData("Server=db01;Database=uGeo;User ID=fakeuser;Password=FakePwd1;", "User ID=fakeuser")]
        [InlineData("Server=db01;Uid=fakeuser;Pwd=FakePwd2;", "Uid=fakeuser")]
        [InlineData("DefaultEndpointsProtocol=https;AccountName=fakeacct;AccountKey=FakeKey==;", "AccountName=fakeacct")]
        [InlineData("Endpoint=sb://fake.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=FakeKey=", "SharedAccessKeyName=RootManageSharedAccessKey")]
        [InlineData("<add value=\"FakeValueFirstPwd\" key=\"DbPassword\" />", "key=\"DbPassword\"")]
        public void KeepsNonSecretParts(string input, string expected)
        {
            Assert.Contains(expected, SecretMasker.Redact(input));
        }

        [Theory]
        [InlineData("<add value=\"uGeo-Dev\" key=\"SiteName\" />")]
        [InlineData("<add key=\"Theme\" value=\"dark\" />")]
        [InlineData("iisexpress.exe /config:C:\\Temp\\applicationhost.config /site:uGeo /apppool:Clr4IntegratedAppPool")]
        [InlineData("Started site on port 8080 with -port:8080")]
        public void KeepsNonSecretText(string text)
        {
            Assert.Equal(text, SecretMasker.Redact(text));
        }
    }
}
