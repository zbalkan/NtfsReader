using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
public sealed class NtfsImageTests
{
    [TestMethod]
    [DataRow(RetrieveMode.Minimal)]
    [DataRow(RetrieveMode.All)]
    public void ReadsKnownFilesFromFormattedNtfsImage(RetrieveMode mode)
    {
        var path = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(path))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(path);
        var source = new ImageVolumeReader(path);
        using var reader = new Reader(source, "C:", mode);

        Assert.IsTrue(source.Disposed);
        Assert.AreEqual((ushort)512, reader.DiskInfo.BytesPerSector);
        Assert.AreEqual(4096UL, reader.DiskInfo.BytesPerCluster);

        AssertFile(reader, @"C:\resident.txt", 12UL, mode);
        AssertFile(reader, @"C:\nonresident.bin", 32768UL, mode);
    }

    private static void AssertFile(Reader reader, string path, ulong size, RetrieveMode mode)
    {
        var nodes = reader.GetNodes(path);
        Assert.AreEqual(1, nodes.Count, path);
        var node = nodes[0];
        Assert.AreEqual(path, node.FullName);
        Assert.AreEqual(size, node.Size);
        Assert.IsFalse(node.Attributes.HasFlag(Attributes.Directory), path);
        CollectionAssert.AreEqual(new[] { path }, reader.GetNodePaths(node.NodeIndex).ToArray());

        if (mode.HasFlag(RetrieveMode.Streams))
        {
            Assert.IsNotNull(node.Streams);
            var defaultStream = node.Streams.Single(stream => string.IsNullOrEmpty(stream.Name));
            Assert.AreEqual(size, defaultStream.Size);
        }
    }

    private sealed class ImageVolumeReader(string path) : IVolumeReader
    {
        private readonly FileStream _stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        public bool Disposed { get; private set; }

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            _stream.Position = checked((long)offset);
            _stream.ReadExactly(destination);
        }

        public void Dispose()
        {
            _stream.Dispose();
            Disposed = true;
        }
    }
}
