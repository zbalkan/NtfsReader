using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("Unit")]
public sealed class MftRangeTests
{
    private static readonly int[] SplitReadLengths = [512, 512];
    private static readonly int[] RoundedReadLengths = [1024];
    private static readonly int[] SequentialReadLengths = [512, 512, 1024];

    [TestMethod]
    public void ReadsARecordAcrossTwoPhysicalFragmentsAndContinuesWithNextRecord()
    {
        const int clusterSize = 512;
        var source = new TestVolumeReader();
        using (source)
        {
            // Logical clusters 0..2 are stored at physical 8..10; 3..5 at 2..4.
            // Logical record 1 (clusters 2 and 3) crosses the fragment boundary.
            List<Reader.Fragment> fragments = [new(8, 3), new(2, 6)];
            var cursor = new Reader.MftReadCursor();
            var record = new byte[1024];

            Reader.ReadMftRange(source, fragments, 3072, clusterSize, record, 1024, ref cursor);
            Assert.IsTrue(record.AsSpan(0, 512).ToArray().All(value => value == 10));
            Assert.IsTrue(record.AsSpan(512).ToArray().All(value => value == 2));
            CollectionAssert.AreEqual(new ulong[] { 5120, 1024 }, source.Offsets);
            CollectionAssert.AreEqual(SplitReadLengths, source.Lengths);

            Reader.ReadMftRange(source, fragments, 3072, clusterSize, record, 2048, ref cursor);
            Assert.IsTrue(record.AsSpan(0, 512).ToArray().All(value => value == 3));
            Assert.IsTrue(record.AsSpan(512).ToArray().All(value => value == 4));
            CollectionAssert.AreEqual(new ulong[] { 5120, 1024, 1536 }, source.Offsets);
            CollectionAssert.AreEqual(SequentialReadLengths, source.Lengths);
        }
    }

    [TestMethod]
    public void ReadsAContiguousRangeWithOneIoOperation()
    {
        using var source = new TestVolumeReader();
        List<Reader.Fragment> fragments = [new(8, 6)];
        var cursor = new Reader.MftReadCursor();
        var chunk = new byte[2048];

        Reader.ReadMftRange(source, fragments, 3072, 512, chunk, 512, ref cursor);

        CollectionAssert.AreEqual(new ulong[] { 4608 }, source.Offsets);
        Assert.AreEqual(2048, source.Lengths.Single());
        Assert.IsTrue(chunk.AsSpan(0, 512).ToArray().All(value => value == 9));
        Assert.IsTrue(chunk.AsSpan(1536).ToArray().All(value => value == 12));
    }

    [TestMethod]
    public void IndependentReadsLocateTheCorrectFragmentAtBoundaries()
    {
        const int clusterSize = 512;
        using var source = new TestVolumeReader();
        var fragments = Enumerable.Range(0, 4096)
            .Select(index => new Reader.Fragment((ulong)(8192 - index * 2), (ulong)index + 1))
            .ToList();
        var record = new byte[clusterSize * 2];

        foreach (var index in new[] { 0, 1, 2047, 4094 })
        {
            source.Offsets.Clear();
            source.Lengths.Clear();
            var cursor = new Reader.MftReadCursor();
            Reader.ReadMftRange(source, fragments, 4096UL * clusterSize, clusterSize,
                record, (ulong)index * clusterSize, ref cursor);
            CollectionAssert.AreEqual(new ulong[] {
                (ulong)(8192 - index * 2) * clusterSize,
                (ulong)(8192 - (index + 1) * 2) * clusterSize
            }, source.Offsets);
            CollectionAssert.AreEqual(SplitReadLengths, source.Lengths);
            Assert.AreEqual((byte)(8192 - index * 2), record[0]);
            Assert.AreEqual((byte)(8192 - (index + 1) * 2), record[clusterSize]);
        }
    }

    [TestMethod]
    public void IndependentReadRejectsAnUnmappedOrUncoveredRange()
    {
        using var source = new TestVolumeReader();
        List<Reader.Fragment> fragments = [new(2, 1), new(ulong.MaxValue, 2), new(4, 3)];
        var destination = new byte[512];
        var cursor = new Reader.MftReadCursor();

        Assert.ThrowsExactly<NtfsException>(() =>
            Reader.ReadMftRange(source, fragments, 2048, 512, destination, 512, ref cursor));
        cursor = new Reader.MftReadCursor();
        Assert.ThrowsExactly<NtfsException>(() =>
            Reader.ReadMftRange(source, fragments, 2048, 512, destination, 1536, ref cursor));
        Assert.AreEqual(0, source.Offsets.Count);
    }

    [TestMethod]
    public void MftFragmentExtentsMustContinueAtThePreviousExclusiveEnd()
    {
        List<Reader.Fragment> fragments = [new(2, 3), new(5, 6)];
        Reader.ValidateMftFragmentExtent(null, 0);
        Reader.ValidateMftFragmentExtent(fragments, 6);
        Assert.ThrowsExactly<NtfsException>(() => Reader.ValidateMftFragmentExtent(null, 1));
        Assert.ThrowsExactly<NtfsException>(() => Reader.ValidateMftFragmentExtent(fragments, 5));
        Assert.ThrowsExactly<NtfsException>(() => Reader.ValidateMftFragmentExtent(fragments, 7));
    }

    [TestMethod]
    public void NonResidentAttributeReadPreservesSparseRunsAndSectorRoundedLength()
    {
        using var source = new TestVolumeReader();
        byte[] runs = [0x11, 1, 8, 0x01, 1, 0x11, 2, 2, 0];
        var data = Reader.ReadNonResidentAttributeData(source, runs, 512, 512, 1100);
        Assert.AreEqual(1536, data.Length);
        Assert.IsTrue(data.AsSpan(0, 512).ToArray().All(value => value == 8));
        Assert.IsTrue(data.AsSpan(512, 512).ToArray().All(value => value == 0));
        Assert.IsTrue(data.AsSpan(1024, 512).ToArray().All(value => value == 10));
        CollectionAssert.AreEqual(new ulong[] { 4096, 5120 }, source.Offsets);
        CollectionAssert.AreEqual(SplitReadLengths, source.Lengths);
    }

    [TestMethod]
    public void NonResidentAttributeReadStopsAtRoundedLogicalLengthWithinCluster()
    {
        using var source = new TestVolumeReader();
        byte[] runs = [0x11, 2, 2, 0];
        var data = Reader.ReadNonResidentAttributeData(source, runs, 512, 4096, 513);
        Assert.AreEqual(1024, data.Length);
        Assert.IsTrue(data.AsSpan(0, 512).ToArray().All(value => value == 16));
        Assert.IsTrue(data.AsSpan(512, 512).ToArray().All(value => value == 17));
        CollectionAssert.AreEqual(new ulong[] { 8192 }, source.Offsets);
        CollectionAssert.AreEqual(RoundedReadLengths, source.Lengths);
    }

    [TestMethod]
    public void NonResidentAttributeWithZeroLogicalLengthDoesNotRead()
    {
        using var source = new TestVolumeReader();
        byte[] runs = [0x11, 1, 2, 0];
        var data = Reader.ReadNonResidentAttributeData(source, runs, 512, 512, 0);
        Assert.AreEqual(0, data.Length);
        Assert.AreEqual(0, source.Offsets.Count);
    }

    private sealed class TestVolumeReader : IVolumeReader
    {
        public List<ulong> Offsets { get; } = [];
        public List<int> Lengths { get; } = [];

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            Offsets.Add(offset);
            Lengths.Add(destination.Length);
            for (var index = 0; index < destination.Length; index++)
            {
                destination[index] = (byte)((offset + (ulong)index) / 512);
            }
        }

        public void Dispose() { }
    }
}
