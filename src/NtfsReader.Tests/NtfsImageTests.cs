using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("Integration")]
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

    [TestMethod]
    [DataRow(RetrieveMode.Minimal)]
    [DataRow(RetrieveMode.All)]
    public void RootQueriesIncludeKnownFilesAndMftButNotRootPseudoEntry(RetrieveMode mode)
    {
        using var reader = OpenImage(mode);
        var root = reader.GetNodes(@"C:\");
        var paths = root.Select(node => node.FullName).ToArray();
        CollectionAssert.AreEqual(paths, reader.GetNodes("C:").Select(node => node.FullName).ToArray());
        CollectionAssert.AreEqual(paths, reader.GetNodes("c:/").Select(node => node.FullName).ToArray());
        CollectionAssert.Contains(paths, @"C:\resident.txt");
        CollectionAssert.Contains(paths, @"C:\nonresident.bin");
        Assert.IsFalse(root.Any(node => node.NodeIndex == 5));
        var mft = root.Single(node => node.NodeIndex == 0);
        Assert.AreEqual(@"C:\$MFT", mft.FullName);
        Assert.AreEqual("$MFT", mft.Name);
        Assert.AreEqual(0U, reader.GetNodes(@"C:\$MFT").Single().NodeIndex);
        Assert.AreEqual(0, reader.GetNodes(@"D:\").Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\missing").Count);
    }

    [TestMethod]
    [DataRow(RetrieveMode.Minimal)]
    [DataRow(RetrieveMode.All)]
    public void FilteredQueriesPreserveOrderAndLinkMetadata(RetrieveMode mode)
    {
        using var reader = OpenImage(mode);
        var all = reader.GetNodes(@"C:\");
        var visited = 0;
        var matches = reader.GetNodes(@"C:\", info =>
        {
            var expected = all[visited++];
            Assert.AreEqual(expected.NodeIndex, info.NodeIndex);
            Assert.AreEqual(expected.ParentNodeIndex, info.ParentNodeIndex);
            Assert.AreEqual(expected.Name, info.Name);
            Assert.AreEqual(expected.Attributes, info.Attributes);
            Assert.AreEqual(expected.Size, info.Size);
            Assert.AreEqual(expected.RawTimestamps, info.RawTimestamps);
            return info.Size >= 12 && !info.Attributes.HasFlag(Attributes.Directory);
        });

        Assert.AreEqual(all.Count, visited);
        CollectionAssert.AreEqual(
            all.Where(node => node.Size >= 12 && !node.Attributes.HasFlag(Attributes.Directory))
                .Select(node => node.FullName).ToArray(),
            matches.Select(node => node.FullName).ToArray());
        CollectionAssert.AreEqual(all.Select(node => node.FullName).ToArray(),
            reader.GetNodes(@"C:\", static _ => true).Select(node => node.FullName).ToArray());
        Assert.AreEqual(0, reader.GetNodes(@"C:\", static _ => false).Count);
        Assert.AreEqual(0, reader.GetNodes(@"D:\", static _ => throw new InvalidOperationException()).Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\missing", static _ => throw new InvalidOperationException()).Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\resident.txt", static _ => false).Count);
        Assert.AreEqual(@"C:\resident.txt", reader.GetNodes(@"C:\resident.txt",
            static info => info.Name == "resident.txt").Single().FullName);
        Assert.ThrowsExactly<ArgumentNullException>(() => reader.GetNodes(@"C:\", null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => reader.GetNodes(null!, static _ => true));
        Assert.ThrowsExactly<InvalidOperationException>(() =>
            reader.GetNodes(@"C:\", static _ => throw new InvalidOperationException()));
    }

    [TestMethod]
    public void BootFileHasPhysicalClusterZero()
    {
        using var reader = OpenImage(RetrieveMode.All);
        var boot = reader.GetNodes(@"C:\$Boot").Single();
        Assert.IsNotNull(boot.Streams);
        var stream = boot.Streams.Single(value => string.IsNullOrEmpty(value.Name));
        Assert.IsNotNull(stream.Fragments);
        Assert.IsTrue(stream.Fragments.Count > 0);
        Assert.AreEqual(0UL, stream.Fragments[0].Lcn);
        Assert.IsTrue(stream.Fragments[0].NextVcn > 0);
    }

    [TestMethod]
    [DataRow("4kn", (ushort)4096, 4096UL)]
    [DataRow("small-clusters", (ushort)512, 512UL)]
    [DataRow("large-clusters", (ushort)512, 131072UL)]
    public void ReadsRealImagesWithAlternativeGeometry(string fixture, ushort sectorSize, ulong clusterSize)
    {
        var baseline = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(baseline))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(baseline);
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(baseline))!, fixture, "volume.ntfs");
        var source = new ImageVolumeReader(path, sectorSize);
        using var reader = new Reader(source, "C:", RetrieveMode.All);
        Assert.IsTrue(source.Disposed);
        Assert.AreEqual(sectorSize, reader.DiskInfo.BytesPerSector);
        Assert.AreEqual(clusterSize, reader.DiskInfo.BytesPerCluster);
        Assert.AreEqual((uint)(clusterSize / sectorSize), reader.DiskInfo.SectorsPerCluster);
        if (fixture == "small-clusters")
        {
            Assert.IsTrue(reader.DiskInfo.BytesPerMftRecord > clusterSize);
        }

        AssertFile(reader, @"C:\resident.txt", 12UL, RetrieveMode.All);
        AssertFile(reader, @"C:\nonresident.bin", 32768UL, RetrieveMode.All);
    }

    [TestMethod]
    [DataRow(RetrieveMode.Minimal)]
    [DataRow(RetrieveMode.All)]
    public void ListsHardLinksAndCaseVariantsFromRealImage(RetrieveMode mode)
    {
        var baseline = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(baseline))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(baseline);
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(baseline))!, "links", "volume.ntfs");
        using var reader = new Reader(new ImageVolumeReader(path), "C:", mode);
        var a = reader.GetNodes(@"C:\a.txt").Single();
        var b = reader.GetNodes(@"C:\b.txt").Single();
        var c = reader.GetNodes(@"C:\Other\c.txt").Single();
        var filtered = reader.GetNodes(@"C:\", info => info.NodeIndex == a.NodeIndex && info.Name != "a.txt");
        CollectionAssert.AreEqual(
            reader.GetNodes(@"C:\").Where(node => node.NodeIndex == a.NodeIndex && node.Name != "a.txt")
                .Select(node => node.FullName).ToArray(), filtered.Select(node => node.FullName).ToArray());
        Assert.AreEqual(2, filtered.Count);
        Assert.AreEqual(@"C:\Other\c.txt", reader.GetNodes(@"C:\",
            static info => !info.Attributes.HasFlag(Attributes.Directory) && info.FullName == @"C:\Other\c.txt")
            .Single().FullName);
        Assert.AreEqual(@"C:\README", reader.GetNodes(@"C:\", static info => info.Name == "README").Single().FullName);
        Assert.AreEqual(@"C:\Readme", reader.GetNodes(@"C:\", static info => info.Name == "Readme").Single().FullName);
        Assert.AreEqual(a.NodeIndex, b.NodeIndex);
        Assert.AreEqual(a.NodeIndex, c.NodeIndex);
        Assert.AreEqual(a.ParentNodeIndex, b.ParentNodeIndex);
        Assert.AreNotEqual(a.ParentNodeIndex, c.ParentNodeIndex);
        Assert.AreEqual("b.txt", b.Name);
        Assert.AreEqual("c.txt", c.Name);
        Assert.AreEqual(9UL, a.Size);
        Assert.AreEqual(a.Size, b.Size);
        Assert.AreEqual(a.Size, c.Size);
        string[] paths = [@"C:\a.txt", @"C:\b.txt", @"C:\Other\c.txt"];
        Parallel.For(0, 64, _ =>
        {
            Assert.AreEqual(paths[0], a.FullName);
            Assert.AreEqual(paths[1], b.FullName);
            Assert.AreEqual(paths[2], c.FullName);
        });
        CollectionAssert.AreEquivalent(paths, reader.GetNodePaths(a.NodeIndex).ToArray());
        CollectionAssert.AreEquivalent(paths, reader.GetNodes(@"C:\")
            .Where(node => node.NodeIndex == a.NodeIndex).Select(node => node.FullName).ToArray());
        Assert.AreEqual(@"C:\Other\c.txt", reader.GetNodes(@"C:\Other")
            .Single(node => node.NodeIndex == a.NodeIndex).FullName);
        Assert.AreEqual(@"C:\b.txt", b.FullName);
        Assert.AreEqual(@"C:\Other\c.txt", c.FullName);
        Assert.AreEqual(@"C:\b.txt", reader.GetNodes(@"C:\B.TXT").Single().FullName);

        var upper = reader.GetNodes(@"C:\README").Single();
        var mixed = reader.GetNodes(@"C:\Readme").Single();
        Assert.AreNotEqual(upper.NodeIndex, mixed.NodeIndex);
        Assert.AreEqual(@"C:\README", upper.FullName);
        Assert.AreEqual(@"C:\Readme", mixed.FullName);
        Assert.AreEqual(5UL, upper.Size);
        Assert.AreEqual(3UL, mixed.Size);
        Assert.AreEqual(0, reader.GetNodes(@"C:\readme").Count);
    }

    [TestMethod]
    public void CleanTolerantScanMatchesStrictScan()
    {
        using var strict = OpenImage(RetrieveMode.All);
        using var tolerant = OpenImage(RetrieveMode.All, ScanErrorMode.Tolerant);
        Assert.IsTrue(strict.IsComplete);
        Assert.IsTrue(tolerant.IsComplete);
        Assert.AreEqual(0, tolerant.Skipped.Count);
        CollectionAssert.AreEqual(strict.GetNodes(@"C:\").Select(node => node.FullName).ToArray(),
            tolerant.GetNodes(@"C:\").Select(node => node.FullName).ToArray());
    }

    [TestMethod]
    public void TolerantScanReportsRecordThatBecameInactive()
    {
        var path = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(path))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(path);
        using var baseline = OpenImage(RetrieveMode.All);
        var target = baseline.GetNodes(@"C:\resident.txt").Single();
        var offset = baseline.DiskInfo.MftStartLcn * baseline.DiskInfo.BytesPerCluster +
            target.NodeIndex * baseline.DiskInfo.BytesPerMftRecord;

        using var strictSource = new InactiveRecordReader(path, offset);
        Assert.ThrowsExactly<NtfsException>(() =>
        {
            using var strict = new Reader(strictSource, "C:", RetrieveMode.All);
        });
        Assert.IsTrue(strictSource.RecordObserved);
        Assert.IsTrue(strictSource.Disposed);

        var tolerantSource = new InactiveRecordReader(path, offset);
        using var tolerant = new Reader(tolerantSource, "C:", RetrieveMode.All, ScanErrorMode.Tolerant);
        Assert.IsTrue(tolerantSource.RecordObserved);
        Assert.IsTrue(tolerantSource.Disposed);
        Assert.IsFalse(tolerant.IsComplete);
        var issue = tolerant.Skipped.Single();
        Assert.AreEqual(target.NodeIndex, issue.NodeIndex);
        Assert.IsNull(issue.ExtensionRecordIndex);
        Assert.AreEqual(0, tolerant.GetNodes(@"C:\resident.txt").Count);
        Assert.AreEqual(0, tolerant.GetNodePaths(target.NodeIndex).Count);
        AssertFile(tolerant, @"C:\nonresident.bin", 32768UL, RetrieveMode.All);
    }

    // Simulate an ordinary concurrent deletion between reading the bitmap and reading the
    // file record. The fixture is never modified on disk.
    private sealed class InactiveRecordReader(string path, ulong recordOffset) : IVolumeReader
    {
        private readonly ImageVolumeReader _source = new(path);
        public bool RecordObserved { get; private set; }
        public bool Disposed => _source.Disposed;

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            _source.ReadExactly(destination, offset);
            if (recordOffset >= offset && recordOffset - offset + 24 <= (ulong)destination.Length)
            {
                var index = checked((int)(recordOffset - offset));
                Assert.AreEqual("FILE", System.Text.Encoding.ASCII.GetString(destination.Slice(index, 4)));
                Assert.IsTrue((destination[index + 22] & 1) != 0);
                destination[index + 22] &= 0xfe;
                RecordObserved = true;
            }
        }

        public void Dispose() => _source.Dispose();
    }

    [TestMethod]
    [DataRow(ScanErrorMode.Strict)]
    [DataRow(ScanErrorMode.Tolerant)]
    public void ScanStopsWhenItIsCancelled(ScanErrorMode scanErrorMode)
    {
        var path = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(path))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(path);
        using var cancellation = new CancellationTokenSource();
        var source = new CancellingReader(path, cancellation);

        Assert.ThrowsExactly<OperationCanceledException>(() =>
        {
            using var reader = new Reader(source, "C:", RetrieveMode.All, scanErrorMode, cancellation.Token);
        });
        Assert.IsTrue(source.Disposed);
    }

    // Cancel the scan while it reads the volume.
    private sealed class CancellingReader(string path, CancellationTokenSource cancellation) : IVolumeReader
    {
        private readonly ImageVolumeReader _source = new(path);
        public bool Disposed => _source.Disposed;

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            _source.ReadExactly(destination, offset);
            cancellation.Cancel();
        }

        public void Dispose() => _source.Dispose();
    }

    [TestMethod]
    public void MftBitmapContainsAllocationBitsAndReturnsIndependentCopies()
    {
        using var reader = OpenImage(RetrieveMode.Minimal);
        var bitmap = reader.MftBitmap;
        Assert.IsTrue(bitmap.Length > 0);
        foreach (var node in reader.GetNodes(@"C:\"))
        {
            Assert.IsTrue((bitmap[node.NodeIndex / 8] & (1 << (int)(node.NodeIndex % 8))) != 0,
                $"Record {node.NodeIndex} should be allocated.");
        }

        Assert.IsTrue((bitmap[0] & 1) != 0);
        bitmap[0] = 0;
        Assert.IsTrue((reader.MftBitmap[0] & 1) != 0);
#pragma warning disable CS0618 // Verify the compatibility alias.
        CollectionAssert.AreEqual(reader.MftBitmap, reader.VolumeBitmap);
#pragma warning restore CS0618
        Assert.IsTrue(reader.MftBitmap.Length < (int)reader.DiskInfo.BytesPerCluster,
            "The small baseline image should expose logical bitmap bytes, not allocation padding.");
    }

    [TestMethod]
    [DataRow(RetrieveMode.Fragments, true)]
    [DataRow(RetrieveMode.Streams, false)]
    [DataRow(RetrieveMode.All, true)]
    public void FragmentModeImpliesStreamsAndMftDataIsAvailable(RetrieveMode mode, bool fragmentsRequested)
    {
        using var reader = OpenImage(mode);
        foreach (var path in new[] { @"C:\nonresident.bin", @"C:\$MFT" })
        {
            var node = reader.GetNodes(path).Single();
            Assert.IsNotNull(node.Streams);
            var stream = node.Streams.Single(value => string.IsNullOrEmpty(value.Name));
            Assert.AreEqual(node.Size, stream.Size);
            if (fragmentsRequested)
            {
                Assert.IsNotNull(stream.Fragments);
                Assert.IsTrue(stream.FragmentCount > 0);
                Assert.AreEqual(stream.Fragments.Count, stream.FragmentCount);
            }
            else
            {
                Assert.IsNull(stream.Fragments);
                Assert.AreEqual(0, stream.FragmentCount);
            }
        }

        var resident = reader.GetNodes(@"C:\resident.txt").Single();
        Assert.IsNotNull(resident.Streams);
        Assert.AreEqual(0, resident.Streams.Single().FragmentCount);
        Assert.IsNull(resident.Streams.Single().Fragments);
    }

    [TestMethod]
    public void MetadataViewsRemainReadOnlyCachedAndUsableAfterDisposal()
    {
        using var reader = OpenImage(RetrieveMode.All);
        var node = reader.GetNodes(@"C:\nonresident.bin").Single();
        var streams = node.Streams;
        Assert.IsNotNull(streams);
        Assert.IsTrue(streams.IsReadOnly);
        Assert.AreSame(streams, node.Streams);

        var stream = streams.Single(value => string.IsNullOrEmpty(value.Name));
        var fragments = stream.Fragments;
        Assert.IsNotNull(fragments);
        Assert.IsTrue(fragments.IsReadOnly);
        Assert.AreSame(fragments, stream.Fragments);
        Assert.AreEqual(stream.FragmentCount, fragments.Count);

        var first = fragments[0];
        var expectedSize = node.Size;
        var expectedLcn = first.Lcn;
        var expectedEnd = first.NextVcn;
        Assert.ThrowsExactly<NotSupportedException>(() => streams.Clear());
        Assert.ThrowsExactly<NotSupportedException>(() => fragments.Clear());

        reader.Dispose();
        Assert.AreEqual(expectedSize, stream.Size);
        Assert.AreEqual(expectedLcn, fragments[0].Lcn);
        Assert.AreEqual(expectedEnd, fragments[0].NextVcn);
        Assert.AreEqual(@"C:\nonresident.bin", node.FullName);
        Assert.AreEqual("nonresident.bin", node.Name);
        Assert.AreSame(first, fragments[0]);
    }

    [TestMethod]
    public void ExposesRawStandardInformationTimestampsOnlyWhenRetrieved()
    {
        using var minimal = OpenImage(RetrieveMode.Minimal);
        var minimalNode = minimal.GetNodes(@"C:\resident.txt").Single();
        Assert.IsNull(minimalNode.RawTimestamps);
        Assert.ThrowsExactly<NotSupportedException>(() => _ = minimalNode.CreationTime);

        using var full = OpenImage(RetrieveMode.StandardInformations);
        var node = full.GetNodes(@"C:\resident.txt").Single();
        Assert.IsTrue(node.RawTimestamps.HasValue);
        var raw = node.RawTimestamps.Value;
        Assert.AreEqual(node.CreationTime, raw.CreationTimeUtc);
        Assert.AreEqual(node.LastAccessTime, raw.LastAccessTimeUtc);
        Assert.AreEqual(node.LastChangeTime, raw.LastWriteTimeUtc);
        Assert.IsNotNull(raw.MftChangeTimeUtc);
        Assert.AreEqual(DateTimeKind.Utc, node.CreationTime.Kind);
    }

    [TestMethod]
    public void CompressedFileReportsLogicalSizeAndPhysicalFragments()
    {
        var baseline = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(baseline))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(baseline);
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(baseline))!, "links", "volume.ntfs");
        using var reader = new Reader(new ImageVolumeReader(path), "C:", RetrieveMode.All);
        const string filePath = @"C:\Compressed\data.bin";
        AssertFile(reader, filePath, 18UL * 65536, RetrieveMode.All);
        var node = reader.GetNodes(filePath).Single();
        Assert.IsTrue(node.Attributes.HasFlag(Attributes.Compressed));
        var stream = node.Streams!.Single(value => string.IsNullOrEmpty(value.Name));
        Assert.IsTrue(stream.FragmentCount > 0);
        Assert.IsNotNull(stream.Fragments);
        Assert.IsTrue(stream.Fragments.Any(fragment => fragment.Lcn != ulong.MaxValue));
    }

    [TestMethod]
    public void TolerantScanReportsLinksWhoseDirectoryDisappeared()
    {
        var baseline = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(baseline))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(baseline);
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(baseline))!, "links", "volume.ntfs");
        using var original = new Reader(new ImageVolumeReader(path), "C:", RetrieveMode.All);
        var directory = original.GetNodes(@"C:\Other").Single(node => node.Name == "Other");
        var linkedFile = original.GetNodes(@"C:\a.txt").Single();
        var offset = original.DiskInfo.MftStartLcn * original.DiskInfo.BytesPerCluster +
            directory.NodeIndex * original.DiskInfo.BytesPerMftRecord;

        using var reader = new Reader(new InactiveRecordReader(path, offset), "C:", RetrieveMode.All,
            ScanErrorMode.Tolerant);
        Assert.IsFalse(reader.IsComplete);
        CollectionAssert.AreEquivalent(new[] { directory.NodeIndex, linkedFile.NodeIndex },
            reader.Skipped.Select(issue => issue.NodeIndex).ToArray());
        Assert.AreEqual(0, reader.GetNodes(@"C:\Other").Count);
        Assert.AreEqual(0, reader.GetNodePaths(linkedFile.NodeIndex).Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\a.txt").Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\b.txt").Count);
        AssertFile(reader, @"C:\resident.txt", 12UL, RetrieveMode.All);
    }

    [TestMethod]
    public void TolerantScanKeepsTheLaterRecordOfAReplacedFile()
    {
        var path = LinksImagePath();
        using var original = new Reader(new ImageVolumeReader(path), "C:", RetrieveMode.All);
        var earlier = original.GetNodes(@"C:\README").Single();
        var later = original.GetNodes(@"C:\Readme").Single();
        Assert.IsTrue(earlier.NodeIndex < later.NodeIndex);

        // The first file was deleted after its record was read, and the second one got its name.
        var source = new RenamedRecordReader(path, "Readme", "README");
        using var reader = new Reader(source, "C:", RetrieveMode.All, ScanErrorMode.Tolerant);

        Assert.IsTrue(source.RecordObserved);
        Assert.IsFalse(reader.IsComplete);
        Assert.AreEqual(earlier.NodeIndex, reader.Skipped.Single().NodeIndex);
        Assert.AreEqual(later.NodeIndex, reader.GetNodes(@"C:\README").Single().NodeIndex);
        AssertFile(reader, @"C:\resident.txt", 12UL, RetrieveMode.All);
    }

    [TestMethod]
    public void TolerantScanOmitsTheContentOfAReplacedDirectory()
    {
        var path = LinksImagePath();
        using var original = new Reader(new ImageVolumeReader(path), "C:", RetrieveMode.All);
        var directory = original.GetNodes(@"C:\Other").Single(node => node.Name == "Other");
        var linkedFile = original.GetNodes(@"C:\Other\c.txt").Single();
        Assert.IsTrue(directory.NodeIndex < linkedFile.NodeIndex);

        // The linked file now has the name of the directory that still contains one of its links.
        using var reader = new Reader(new RenamedRecordReader(path, "a.txt", "Other"), "C:", RetrieveMode.All,
            ScanErrorMode.Tolerant);

        CollectionAssert.AreEquivalent(new[] { directory.NodeIndex, linkedFile.NodeIndex },
            reader.Skipped.Select(issue => issue.NodeIndex).ToArray());
        Assert.AreEqual(0, reader.GetNodes(@"C:\Other").Count);
        AssertFile(reader, @"C:\resident.txt", 12UL, RetrieveMode.All);
    }

    [TestMethod]
    public void StrictScanRejectsADuplicateName()
    {
        var path = LinksImagePath();
        Assert.ThrowsExactly<InvalidDataException>(() =>
        {
            using var reader = new Reader(new RenamedRecordReader(path, "Readme", "README"), "C:", RetrieveMode.All);
        });
    }

    private static string LinksImagePath()
    {
        var baseline = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(baseline))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(baseline);
        return Path.Combine(Path.GetDirectoryName(Path.GetFullPath(baseline))!, "links", "volume.ntfs");
    }

    // Simulate a rename between reading two records. The fixture is never modified on disk.
    private sealed class RenamedRecordReader(string path, string name, string newName) : IVolumeReader
    {
        private readonly ImageVolumeReader _source = new(path);
        private readonly byte[] _name = System.Text.Encoding.Unicode.GetBytes(name);
        private readonly byte[] _newName = System.Text.Encoding.Unicode.GetBytes(newName);
        public bool RecordObserved { get; private set; }

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            _source.ReadExactly(destination, offset);
            for (var index = destination.IndexOf(_name); index >= 0; index = destination.IndexOf(_name))
            {
                _newName.CopyTo(destination[index..]);
                RecordObserved = true;
            }
        }

        public void Dispose() => _source.Dispose();
    }

    private static Reader OpenImage(RetrieveMode mode, ScanErrorMode scanErrorMode = ScanErrorMode.Strict)
    {
        var path = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(path))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(path);
        return new Reader(new ImageVolumeReader(path), "C:", mode, scanErrorMode);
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

    private sealed class ImageVolumeReader(string path, ushort sectorSize = 512) : IVolumeReader
    {
        private readonly FileStream _stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        public bool Disposed { get; private set; }

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            // Simulate the logical-sector alignment required by raw volume reads.
            Assert.AreEqual(0UL, offset % sectorSize, "Volume read offset is not sector aligned.");
            Assert.AreEqual(0, destination.Length % sectorSize, "Volume read length is not sector aligned.");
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
