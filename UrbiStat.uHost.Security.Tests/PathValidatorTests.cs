// Copyright (c) 2026 uHost contributors.
// Licensed under the MIT license. See LICENSE.md in the repository root.

using System.IO;
using Xunit;

namespace UrbiStat.uHost.Security.Tests
{
    public class PathValidatorTests
    {
        private readonly PathValidator _validator = new PathValidator();

        [Theory]
        [InlineData(null, PathRejectionReason.Empty)]
        [InlineData("", PathRejectionReason.Empty)]
        [InlineData("   ", PathRejectionReason.Empty)]
        [InlineData(@"relative\web.config", PathRejectionReason.NotFullyQualified)]
        [InlineData(@"..\..\Windows\win.ini", PathRejectionReason.NotFullyQualified)]
        [InlineData(@"\Windows\win.ini", PathRejectionReason.NotFullyQualified)]
        [InlineData(@"C:Windows\win.ini", PathRejectionReason.NotFullyQualified)]
        [InlineData(@"\\server\share\web.config", PathRejectionReason.NetworkPath)]
        [InlineData(@"//server/share/web.config", PathRejectionReason.NetworkPath)]
        [InlineData(@"\\?\C:\Windows\win.ini", PathRejectionReason.DevicePath)]
        [InlineData(@"\\.\C:\Windows\win.ini", PathRejectionReason.DevicePath)]
        [InlineData(@"\\.\PhysicalDrive0", PathRejectionReason.DevicePath)]
        [InlineData(@"\??\C:\Windows\win.ini", PathRejectionReason.DevicePath)]
        [InlineData(@"\\?\GLOBALROOT\Device\HarddiskVolume1\x", PathRejectionReason.DevicePath)]
        [InlineData(@"C:\site\web.config:secret", PathRejectionReason.AlternateDataStream)]
        [InlineData(@"C:\site\web.config::$DATA", PathRejectionReason.AlternateDataStream)]
        [InlineData(@"C:\site\CON", PathRejectionReason.ReservedName)]
        [InlineData(@"C:\site\nul.txt", PathRejectionReason.ReservedName)]
        [InlineData(@"C:\site\COM1.config", PathRejectionReason.ReservedName)]
        [InlineData(@"C:\site\LPT9", PathRejectionReason.ReservedName)]
        [InlineData(@"C:\site\web.config.", PathRejectionReason.TrailingDotOrSpace)]
        [InlineData(@"C:\site\web.config ", PathRejectionReason.TrailingDotOrSpace)]
        [InlineData(@"C:\site. \web.config", PathRejectionReason.TrailingDotOrSpace)]
        [InlineData("C:\\site\\we\0b.config", PathRejectionReason.InvalidCharacters)]
        [InlineData("C:\\site\\web\".config", PathRejectionReason.InvalidCharacters)]
        [InlineData(@"C:\site\*.config", PathRejectionReason.InvalidCharacters)]
        [InlineData("C:\\site\\a\nb", PathRejectionReason.InvalidCharacters)]
        public void RejectsDangerousForms(string? path, PathRejectionReason expected)
        {
            var result = _validator.ValidateSyntax(path);
            Assert.False(result.IsValid);
            Assert.Equal(expected, result.Reason);
        }

        [Fact]
        public void RejectsTooLongPath()
        {
            var result = _validator.ValidateSyntax(@"C:\" + new string('a', PathValidator.MaxPathLength + 10));
            Assert.Equal(PathRejectionReason.TooLong, result.Reason);
        }

        [Theory]
        [InlineData(@"C:\Development\uGeo\..\..\Windows\win.ini", @"C:\Windows\win.ini")]
        [InlineData(@"C:/Development/uGeo/web.config", @"C:\Development\uGeo\web.config")]
        [InlineData(@"C:\Development\\uGeo\.\web.config", @"C:\Development\uGeo\web.config")]
        [InlineData(@"C:\Development\uGeo\", @"C:\Development\uGeo")]
        public void NormalizesTraversalAndSeparators(string input, string expected)
        {
            var result = _validator.ValidateSyntax(input);
            Assert.True(result.IsValid, result.Message);
            Assert.Equal(expected, result.ApparentPath, ignoreCase: true);
        }

        [Fact]
        public void UncAllowedOnlyWhenPolicyAllows()
        {
            var permissive = new PathValidator(() => true);
            Assert.True(permissive.ValidateSyntax(@"\\server\share\web.config").IsValid);
        }

        [Theory]
        [InlineData(@"C:\Development\uGeo\web.config", @"C:\Development\uGeo", true)]
        [InlineData(@"C:\Development\uGeo", @"C:\Development\uGeo", true)]
        [InlineData(@"c:\development\UGEO\web.config", @"C:\Development\uGeo", true)]
        [InlineData(@"C:\Development\uGeoEvil\web.config", @"C:\Development\uGeo", false)]
        [InlineData(@"C:\Development\uGeo-Backup", @"C:\Development\uGeo", false)]
        [InlineData(@"C:\Development", @"C:\Development\uGeo", false)]
        [InlineData(@"D:\Development\uGeo", @"C:\Development\uGeo", false)]
        public void ContainmentIsComponentWiseNotStartsWith(string candidate, string directory, bool expected)
        {
            Assert.Equal(expected, PathValidator.IsSameOrDescendant(candidate, directory));
        }

        [Theory]
        [InlineData(@"web.config", true)]
        [InlineData(@"App_Data\local.config", true)]
        [InlineData(@"..\Outside\secret.txt", false)]
        [InlineData(@"App_Data\..\..\Outside\secret.txt", false)]
        [InlineData(@"C:\Windows\win.ini", false)]
        public void ResolveWithinStaysInsideBase(string relative, bool expected)
        {
            using var lab = new Lab();
            Assert.Equal(expected, _validator.ResolveWithin(lab.Projects, relative).IsValid);
        }

        [Fact]
        public void DetectsJunctionAndResolvesRealTarget()
        {
            using var lab = new Lab();
            var target = Directory.CreateDirectory(Path.Combine(lab.Outside, "secret")).FullName;
            File.WriteAllText(Path.Combine(target, "data.txt"), "fictitious");
            var link = Path.Combine(lab.Projects, "innocent");
            Assert.True(lab.TryCreateJunction(link, target), "mklink /J must work without elevation");

            var strict = _validator.Validate(Path.Combine(link, "data.txt"));
            Assert.False(strict.IsValid);
            Assert.Equal(PathRejectionReason.ReparsePoint, strict.Reason);

            var permissive = new PathValidator(allowReparsePoints: () => true).Validate(Path.Combine(link, "data.txt"));
            Assert.True(permissive.IsValid);
            Assert.True(permissive.TraversesLink);
            Assert.Equal(Path.Combine(target, "data.txt"), permissive.RealPath, ignoreCase: true);
        }

        [Fact]
        public void DetectsJunctionForNotYetExistingFile()
        {
            using var lab = new Lab();
            var target = Directory.CreateDirectory(Path.Combine(lab.Outside, "t")).FullName;
            var link = Path.Combine(lab.Projects, "j");
            Assert.True(lab.TryCreateJunction(link, target));
            var result = new PathValidator(allowReparsePoints: () => true).Validate(Path.Combine(link, "new", "web.config"));
            Assert.True(result.TraversesLink);
            Assert.Equal(Path.Combine(target, "new", "web.config"), result.RealPath, ignoreCase: true);
        }

        [Fact]
        public void DetectsSymbolicLinkWhenPlatformAllowsCreatingOne()
        {
            using var lab = new Lab();
            var target = lab.File(@"Outside\secret.txt", "fictitious");
            var link = Path.Combine(lab.Projects, "link.txt");
            if (!Lab.TryCreateSymlink(link, target))
            {
                // Creating symlinks needs Developer Mode or SeCreateSymbolicLinkPrivilege; junction tests cover the logic.
                return;
            }

            Assert.Equal(PathRejectionReason.ReparsePoint, _validator.Validate(link).Reason);
        }

        [Fact]
        public void PlainExistingPathIsValidAndRealEqualsApparent()
        {
            using var lab = new Lab();
            var file = lab.File(@"Development\uGeo\web.config");
            var result = _validator.Validate(file);
            Assert.True(result.IsValid, result.Message);
            Assert.False(result.TraversesLink);
            Assert.Equal(result.ApparentPath, result.RealPath, ignoreCase: true);
        }
    }
}
