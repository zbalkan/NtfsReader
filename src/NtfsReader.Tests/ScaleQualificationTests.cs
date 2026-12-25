using System.Diagnostics;
using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("Scale")]
public sealed class ScaleQualificationTests
{
    [TestMethod]
    [DataRow(RetrieveMode.Minimal)]
    [DataRow(RetrieveMode.All)]
    public void ScanMatchesIndependentManifest(RetrieveMode mode)
    {
        var path = Environment.GetEnvironmentVariable("NTFSREADER_SCALE_IMAGE");
        if (string.IsNullOrWhiteSpace(path))
        {
            Assert.Inconclusive("Set NTFSREADER_SCALE_IMAGE to a generated scale fixture.");
        }

        Assert.IsNotNull(path);
        var manifest = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path))!, "manifest.tsv");

        // Measure the reader and listing independently of the manifest comparison.
        var baselineMemory = GC.GetTotalMemory(forceFullCollection: true);
        var startAllocated = GC.GetTotalAllocatedBytes(precise: true);
        var scanWatch = Stopwatch.StartNew();
        using var reader = new Reader(new ScaleImageReader(path), "C:", mode);
        scanWatch.Stop();
        var scanAllocated = GC.GetTotalAllocatedBytes(precise: true) - startAllocated;
        var retained = GC.GetTotalMemory(forceFullCollection: true) - baselineMemory;
        Assert.IsTrue(reader.IsComplete);
        var listingAllocatedStart = GC.GetTotalAllocatedBytes(precise: true);
        var listingWatch = Stopwatch.StartNew();
        var nodes = reader.GetNodes(@"C:\Corpus");
        listingWatch.Stop();
        var listingAllocated = GC.GetTotalAllocatedBytes(precise: true) - listingAllocatedStart;
        var retainedWithListing = GC.GetTotalMemory(forceFullCollection: true) - baselineMemory;
        Assert.AreEqual(0U, reader.GetNodes(@"C:\$MFT").Single().NodeIndex);

        var expected = new Dictionary<string, (uint Index, bool Directory, ulong Size)>(StringComparer.Ordinal);
        foreach (var line in File.ReadLines(manifest))
        {
            var fields = line.Split('\t');
            expected.Add(fields[0], (uint.Parse(fields[1], System.Globalization.CultureInfo.InvariantCulture),
                fields[2] == "1", ulong.Parse(fields[3], System.Globalization.CultureInfo.InvariantCulture)));
        }

        Assert.AreEqual(expected.Count, nodes.Count);
        foreach (var node in nodes)
        {
            Assert.IsTrue(expected.Remove(node.FullName, out var item), node.FullName);
            Assert.AreEqual(item.Index, node.NodeIndex, node.FullName);
            Assert.AreEqual(item.Directory, node.Attributes.HasFlag(Attributes.Directory), node.FullName);
            if (!item.Directory)
            {
                Assert.AreEqual(item.Size, node.Size, node.FullName);
            }
        }

        Assert.AreEqual(0, expected.Count);
        Console.WriteLine($"QUALIFICATION mode={mode} entries={nodes.Count} scan_ms={scanWatch.Elapsed.TotalMilliseconds:F3} " +
            $"listing_ms={listingWatch.Elapsed.TotalMilliseconds:F3} allocated_bytes={scanAllocated} retained_bytes={retained} " +
            $"listing_allocated_bytes={listingAllocated} retained_with_listing_bytes={retainedWithListing}");

        if (mode == RetrieveMode.All)
        {
            var mft = reader.GetNodes(@"C:\$MFT").Single();
            var stream = mft.Streams!.Single(value => string.IsNullOrEmpty(value.Name));
            Assert.IsNotNull(stream.Fragments);
            var splitBoundaries = stream.Fragments.Take(stream.Fragments.Count - 1).Count(fragment =>
                fragment.NextVcn * reader.DiskInfo.BytesPerCluster % reader.DiskInfo.BytesPerMftRecord != 0);
            Console.WriteLine($"QUALIFICATION mft_fragments={stream.FragmentCount} split_record_boundaries={splitBoundaries}");
        }

        GC.KeepAlive(nodes);
        GC.KeepAlive(reader);
    }

    private sealed class ScaleImageReader(string path) : IVolumeReader
    {
        private readonly FileStream _stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            Assert.AreEqual(0UL, offset % 512);
            Assert.AreEqual(0, destination.Length % 512);
            _stream.Position = checked((long)offset);
            _stream.ReadExactly(destination);
        }

        public void Dispose() => _stream.Dispose();
    }
}
