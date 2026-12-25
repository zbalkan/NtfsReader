using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("Platform")]
public sealed class WindowsInteropTests
{
    [TestMethod]
    public void ResolveMountedSystemVolumeReturnsVolumeGuidPath()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Requires the Windows volume management API.");
        }

        var root = Path.GetPathRoot(Environment.SystemDirectory);
        Assert.IsNotNull(root);

        var path = Reader.ResolveVolumeDevicePath(new DriveInfo(root));

        const string prefix = @"\\?\Volume";
        StringAssert.StartsWith(path, prefix);
        Assert.IsTrue(Guid.TryParseExact(path[prefix.Length..], "B", out _), path);
    }
}
