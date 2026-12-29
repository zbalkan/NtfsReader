using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("Unit")]
public sealed class VolumeReaderTests
{
    [TestMethod]
    public void PublicImageFactoryClosesSourceOnParsingFailure()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, new byte[4096]);
            Assert.ThrowsExactly<NtfsException>(() =>
            {
                using var reader = Reader.OpenImage(path, "C:", RetrieveMode.Minimal);
            });
            using var exclusive = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.None);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [TestMethod]
    public void FailedParsingDisposesVolumeSource()
    {
        var source = new TestVolumeReader();

        Assert.ThrowsExactly<NtfsException>(() =>
        {
            using var reader = new Reader(source, "C:", RetrieveMode.Minimal);
        });

        Assert.AreEqual(1, source.ReadCount);
        Assert.AreEqual(0UL, source.LastOffset);
        Assert.AreEqual(4096, source.LastLength);
        Assert.IsTrue(source.Disposed);
    }

    [TestMethod]
    public void IoFailureRemainsDistinctFromParsingFailure()
    {
        var failure = new IOException("Test read failure.");
        var source = new TestVolumeReader(failure);

        var actual = Assert.ThrowsExactly<IOException>(() =>
        {
            using var reader = new Reader(source, "C:", RetrieveMode.Minimal);
        });

        Assert.AreSame(failure, actual);
        Assert.IsTrue(source.Disposed);
    }

    [TestMethod]
    public void InvalidRootDisposesSourceWithoutReading()
    {
        var source = new TestVolumeReader();

        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            using var reader = new Reader(source, "", RetrieveMode.Minimal);
        });

        Assert.AreEqual(0, source.ReadCount);
        Assert.IsTrue(source.Disposed);
    }

    [TestMethod]
    public void TolerantModeDoesNotSuppressVolumeIoOrBootstrapFailure()
    {
        var failure = new IOException("Test read failure.");
        var failedSource = new TestVolumeReader(failure);
        Assert.AreSame(failure, Assert.ThrowsExactly<IOException>(() =>
        {
            using var reader = new Reader(failedSource, "C:", RetrieveMode.Minimal, ScanErrorMode.Tolerant);
        }));
        Assert.IsTrue(failedSource.Disposed);

        var emptySource = new TestVolumeReader();
        Assert.ThrowsExactly<NtfsException>(() =>
        {
            using var reader = new Reader(emptySource, "C:", RetrieveMode.Minimal, ScanErrorMode.Tolerant);
        });
        Assert.IsTrue(emptySource.Disposed);
    }

    [TestMethod]
    public void InvalidScanPolicyDisposesSourceWithoutReading()
    {
        var source = new TestVolumeReader();
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
        {
            using var reader = new Reader(source, "C:", RetrieveMode.Minimal, (ScanErrorMode)99);
        });
        Assert.AreEqual(0, source.ReadCount);
        Assert.IsTrue(source.Disposed);
    }

    [TestMethod]
    public void InvalidRetrieveModeDisposesSourceWithoutReading()
    {
        var source = new TestVolumeReader();
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
        {
            using var reader = new Reader(source, "C:", (RetrieveMode)8);
        });
        Assert.AreEqual(0, source.ReadCount);
        Assert.IsTrue(source.Disposed);
    }

    [TestMethod]
    public void UnsupportedSharingPolicyIsRejectedBeforeOpeningDevice()
    {
        Assert.ThrowsExactly<NotSupportedException>(() =>
        {
            using var source = Reader.OpenVolume(@"\\.\C:", "C:", VolumeReadConsistency.DenyConcurrentWrites);
        });
    }

    private sealed class TestVolumeReader(IOException? failure = null) : IVolumeReader
    {
        public int ReadCount { get; private set; }
        public ulong LastOffset { get; private set; }
        public int LastLength { get; private set; }
        public bool Disposed { get; private set; }

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            ReadCount++;
            LastOffset = offset;
            LastLength = destination.Length;

            if (failure is not null)
            {
                throw failure;
            }

            destination.Clear();
        }

        public void Dispose() => Disposed = true;
    }
}
