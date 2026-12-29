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
    public void PublicImageFactoryUsesLogicalRootAndClosesSource(RetrieveMode mode)
    {
        var path = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(path))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(path);
        var copy = Path.GetTempFileName();
        try
        {
            File.Copy(path, copy, overwrite: true);
            using var reader = Reader.OpenImage(copy, "D:", mode);
            using var exclusive = new FileStream(copy, FileMode.Open, FileAccess.Read, FileShare.None);
            AssertFile(reader, @"D:\resident.txt", 12UL, mode);
            Assert.AreEqual(0, reader.GetNodes(@"C:\resident.txt").Count);
        }
        finally
        {
            File.Delete(copy);
        }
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
        using var reader = Reader.OpenImage(path, "C:", mode);
        var a = reader.GetNodes(@"C:\a.txt").Single();
        var b = reader.GetNodes(@"C:\b.txt").Single();
        var c = reader.GetNodes(@"C:\Other\c.txt").Single();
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
    [DataRow(RetrieveMode.Minimal)]
    [DataRow(RetrieveMode.All)]
    public void FilterPreservesSubtreeOrderAndDistinctHardlinkPaths(RetrieveMode mode)
    {
        var baseline = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(baseline))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }
        Assert.IsNotNull(baseline);
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(baseline))!, "links", "volume.ntfs");
        using var reader = Reader.OpenImage(path, "C:", mode);
        var root = reader.GetNodes(@"C:\");
        CollectionAssert.AreEqual(root.Select(n => n.FullName).ToArray(),
            reader.GetNodes(@"C:\", static (_, _, _) => true).Select(n => n.FullName).ToArray());
        var expected = root.Where(n => n.Name is "b.txt" or "c.txt").Select(n => n.FullName).ToArray();
        Assert.AreEqual(2, expected.Length);
        CollectionAssert.AreEqual(expected, reader.GetNodes(@"C:\", static (name, _, _) => name is "b.txt" or "c.txt").Select(n => n.FullName).ToArray());
        Assert.AreEqual(@"C:\Other\c.txt", reader.GetNodes(@"C:\Other", static (name, _, size) => size == 9 && name == "c.txt").Single().FullName);
        Assert.AreEqual(0, reader.GetNodes(@"C:\", static (_, _, _) => false).Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\missing", static (_, _, _) => true).Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\readme", static (_, _, _) => true).Count);
        var calls = 0;
        var files = reader.GetNodes(@"C:\", (_, attributes, _) =>
        {
            calls++;
            return (attributes & Attributes.Directory) == 0;
        });
        Assert.AreEqual(root.Count, calls);
        CollectionAssert.AreEqual(root.Where(n => (n.Attributes & Attributes.Directory) == 0)
            .Select(n => n.FullName).ToArray(), files.Select(n => n.FullName).ToArray());
        Assert.IsTrue(files.Any(n => n.FullName == @"C:\Other\c.txt"));
        Assert.ThrowsExactly<ArgumentNullException>(() => reader.GetNodes(null!, static (_, _, _) => true));
        Assert.ThrowsExactly<ArgumentNullException>(() => reader.GetNodes(@"C:\", (Func<string?, Attributes, ulong, bool>)null!));
    }

    [TestMethod]
    [DataRow("", RetrieveMode.Minimal)]
    [DataRow("", RetrieveMode.All)]
    [DataRow("4kn", RetrieveMode.Minimal)]
    [DataRow("4kn", RetrieveMode.All)]
    [DataRow("small-clusters", RetrieveMode.Minimal)]
    [DataRow("small-clusters", RetrieveMode.All)]
    [DataRow("large-clusters", RetrieveMode.Minimal)]
    [DataRow("large-clusters", RetrieveMode.All)]
    [DataRow("links", RetrieveMode.Minimal)]
    [DataRow("links", RetrieveMode.All)]
    public void NodePredicateMatchesLinqOnEveryImage(string fixture, RetrieveMode mode)
    {
        var baseline = Environment.GetEnvironmentVariable("NTFSREADER_TEST_IMAGE");
        if (string.IsNullOrWhiteSpace(baseline))
        {
            Assert.Inconclusive("Set NTFSREADER_TEST_IMAGE to a generated fixture.");
        }

        Assert.IsNotNull(baseline);
        var path = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(baseline))!, fixture, "volume.ntfs");
        using var reader = Reader.OpenImage(path, "C:", mode);
        var root = reader.GetNodes(@"C:\");
        static (uint Index, string Path) Identity(INode node) => (node.NodeIndex, node.FullName);
        static bool Select(INode node) => node.NodeIndex >= 24 &&
            !node.FullName.StartsWith(@"C:\Other\", StringComparison.OrdinalIgnoreCase) &&
            (node.Attributes & Attributes.Directory) == 0 &&
            !node.FullName.EndsWith(".bin", StringComparison.OrdinalIgnoreCase);

        CollectionAssert.AreEqual(root.Select(Identity).ToArray(),
            reader.GetNodes(@"C:\", static _ => true).Select(Identity).ToArray());
        var expected = root.Where(Select).Select(Identity).ToArray();
        var actual = reader.GetNodes(@"C:\", Select).Select(Identity).ToArray();
        Assert.IsTrue(expected.Length > 0);
        CollectionAssert.AreEqual(expected, actual);
        Assert.IsFalse(actual.Any(item => item.Index < 24));
        Assert.AreEqual(0, reader.GetNodes(@"C:\", static _ => false).Count);
        Assert.AreEqual(0, reader.GetNodes(@"C:\missing", static _ => true).Count);
        Assert.AreEqual(0, reader.GetNodes(@"D:\", static _ => true).Count);
    }

    [TestMethod]
    [DataRow(RetrieveMode.Minimal)]
    [DataRow(RetrieveMode.All)]
    public void NodePredicateVisitsEveryHardLinkAndDoesNotPruneDirectories(RetrieveMode mode)
    {
        using var reader = Reader.OpenImage(LinksImagePath(), "C:", mode);
        var root = reader.GetNodes(@"C:\");
        var linkedIndex = reader.GetNodes(@"C:\a.txt").Single().NodeIndex;
        var visited = new List<INode>();
        var result = reader.GetNodes(@"C:\", node =>
        {
            visited.Add(node);
            return node.NodeIndex == linkedIndex &&
                (node.Attributes & Attributes.Directory) == 0;
        });

        CollectionAssert.AreEqual(root.Select(n => (n.NodeIndex, n.FullName)).ToArray(),
            visited.Select(n => (n.NodeIndex, n.FullName)).ToArray());
        CollectionAssert.AreEqual(root.Where(n => n.NodeIndex == linkedIndex).Select(n => n.FullName).ToArray(),
            result.Select(n => n.FullName).ToArray());
        CollectionAssert.AreEquivalent(new[] { @"C:\a.txt", @"C:\b.txt", @"C:\Other\c.txt" },
            result.Select(n => n.FullName).ToArray());
        Assert.AreEqual(3, visited.Count(n => n.NodeIndex == linkedIndex));
        Assert.IsFalse(visited.Any(n => n.NodeIndex == 5));
        foreach (var node in result)
        {
            Assert.AreSame(visited.Single(n => n.FullName == node.FullName), node);
        }

        var outsideOther = reader.GetNodes(@"C:\", n => n.NodeIndex == linkedIndex &&
            !n.FullName.StartsWith(@"C:\Other\", StringComparison.OrdinalIgnoreCase));
        CollectionAssert.AreEqual(result.Where(n => !n.FullName.StartsWith(@"C:\Other\", StringComparison.OrdinalIgnoreCase))
            .Select(n => n.FullName).ToArray(), outsideOther.Select(n => n.FullName).ToArray());
        CollectionAssert.AreEquivalent(new[] { @"C:\a.txt", @"C:\b.txt" },
            outsideOther.Select(n => n.FullName).ToArray());

        var subset = reader.GetNodes(@"C:\Other", n => n.NodeIndex == linkedIndex);
        Assert.AreEqual(@"C:\Other\c.txt", subset.Single().FullName);
        Assert.AreEqual(@"C:\b.txt", reader.GetNodes(@"C:\B.TXT", n => n.NodeIndex == linkedIndex).Single().FullName);
        Assert.AreEqual(0, reader.GetNodes(@"C:\readme", static _ => true).Count);
    }

    [TestMethod]
    public void NodePredicateValidatesArgumentsAndPropagatesExceptions()
    {
        using var reader = OpenImage(RetrieveMode.Minimal);
        var nullRoot = Assert.ThrowsExactly<ArgumentNullException>(() => reader.GetNodes(null!, static _ => true));
        Assert.AreEqual("rootPath", nullRoot.ParamName);
        var nullPredicate = Assert.ThrowsExactly<ArgumentNullException>(() =>
            reader.GetNodes(@"C:\", (Func<INode, bool>)null!));
        Assert.AreEqual("predicate", nullPredicate.ParamName);

        var failure = new InvalidOperationException("Predicate failure.");
        var calls = 0;
        var actual = Assert.ThrowsExactly<InvalidOperationException>(() => reader.GetNodes(@"C:\", _ =>
        {
            calls++;
            throw failure;
        }));
        Assert.AreSame(failure, actual);
        Assert.AreEqual(1, calls);
        Assert.IsTrue(reader.GetNodes(@"C:\").Count > 0);
    }

    [TestMethod]
    public void NodePredicateDoesNotBuildPathsUnlessRequested()
    {
        using var reader = OpenImage(RetrieveMode.Minimal);
        // Inspect the existing lazy cache without adding a production diagnostic API.
        var cacheField = typeof(Reader).GetField("_fullPathCache",
            System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic);
        Assert.IsNotNull(cacheField);
        var cache = (string?[])cacheField.GetValue(reader)!;
        var before = cache.Count(path => path is not null);
        var result = reader.GetNodes(@"C:\", static n => n.NodeIndex >= 24);
        Assert.IsTrue(result.Count > 0);
        Assert.AreEqual(before, cache.Count(path => path is not null));

        var target = reader.GetNodes(@"C:\resident.txt", static n => n.FullName == @"C:\resident.txt").Single();
        Assert.AreEqual(@"C:\resident.txt", cache[target.NodeIndex]);
        Assert.IsTrue(cache.Count(path => path is not null) > before);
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
        using var reader = Reader.OpenImage(path, "C:", RetrieveMode.All);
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
        using var original = Reader.OpenImage(path, "C:", RetrieveMode.All);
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
        using var original = Reader.OpenImage(path, "C:", RetrieveMode.All);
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
        using var original = Reader.OpenImage(path, "C:", RetrieveMode.All);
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
        return Reader.OpenImage(path, "C:", mode, scanErrorMode);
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
