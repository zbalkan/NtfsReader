using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("Platform")]
public sealed class WindowsInteropTests
{
    [TestMethod]
    public void NativeVolumeApisRejectNonWindows()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Requires a non-Windows platform.");
        }

        Assert.ThrowsExactly<PlatformNotSupportedException>(() =>
            Reader.ResolveVolumeDevicePath(new DriveInfo("/")));
        Assert.ThrowsExactly<PlatformNotSupportedException>(() =>
        {
            using var source = Reader.OpenVolume(@"\\.\C:", "C:", VolumeReadConsistency.BestEffort);
        });
#pragma warning disable CA1416 // Verify the runtime guard on the intentionally unsupported platform.
        Assert.ThrowsExactly<PlatformNotSupportedException>(() =>
        {
            using var reader = new Reader(@"\\.\C:", "C:");
        });
#pragma warning restore CA1416
    }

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
    [TestMethod]
    public void CanOpenMountedNtfsVolumeUsingDocumentedReadAndShareMode()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Inconclusive("Requires the Windows volume management API.");
        }

        var root = Path.GetPathRoot(Environment.SystemDirectory);
        Assert.IsNotNull(root);
        var drive = new DriveInfo(root);
        Assert.AreEqual("NTFS", drive.DriveFormat);
        using var source = Reader.OpenVolume(Reader.ResolveVolumeDevicePath(drive), root,
            VolumeReadConsistency.BestEffort);
        var boot = new byte[4096];
        source.ReadExactly(boot, 0);
        CollectionAssert.AreEqual("NTFS    "u8.ToArray(), boot.AsSpan(3, 8).ToArray());
    }
}
