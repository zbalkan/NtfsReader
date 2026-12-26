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
        // An identical exported-signature snapshot is required for baseline and candidate.
        var signatures = typeof(Reader).Assembly.GetExportedTypes()
            .OrderBy(type => type.FullName, StringComparer.Ordinal)
            .SelectMany(type => new[] { type.ToString() + " : " + type.BaseType }
                .Concat(type.GetInterfaces().Select(value => type.FullName + " interface " + value))
                .Concat(type.GetMembers(System.Reflection.BindingFlags.DeclaredOnly |
                    System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Instance |
                    System.Reflection.BindingFlags.Static)
                    .Select(member => type.FullName + " " + member.MemberType + " " + member +
                        (member is System.Reflection.FieldInfo { IsLiteral: true } field ? " = " + field.GetRawConstantValue() : ""))))
            .OrderBy(value => value, StringComparer.Ordinal);
        var apiBytes = System.Text.Encoding.UTF8.GetBytes(string.Join("\n", signatures));
        Console.WriteLine("API_SHA256 " + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(apiBytes)));



        // Measure the reader and listing independently of the manifest comparison.
        var baselineMemory = GC.GetTotalMemory(forceFullCollection: true);
        var startAllocated = GC.GetTotalAllocatedBytes(precise: true);
        var scanWatch = Stopwatch.StartNew();
        using var reader = new Reader(new ScaleImageReader(path), "C:", mode);
        scanWatch.Stop();
        var scanAllocated = GC.GetTotalAllocatedBytes(precise: true) - startAllocated;
        var heapBeforeScanCollection = GC.GetTotalMemory(forceFullCollection: false) - baselineMemory;
        using var process = Process.GetCurrentProcess();
        var scanWorkingSet = process.WorkingSet64;
        var scanProcessPeak = process.PeakWorkingSet64;
        var retained = GC.GetTotalMemory(forceFullCollection: true) - baselineMemory;
        Assert.IsTrue(reader.IsComplete);
        var listingAllocatedStart = GC.GetTotalAllocatedBytes(precise: true);
        var listingWatch = Stopwatch.StartNew();
        var nodes = reader.GetNodes(@"C:\Corpus");
        listingWatch.Stop();
        var listingAllocated = GC.GetTotalAllocatedBytes(precise: true) - listingAllocatedStart;
        var retainedWithListing = GC.GetTotalMemory(forceFullCollection: true) - baselineMemory;
        Assert.AreEqual(0U, reader.GetNodes(@"C:\$MFT").Single().NodeIndex);

        var pathAllocatedStart = GC.GetTotalAllocatedBytes(precise: true);
        var pathWatch = Stopwatch.StartNew();
        long firstPathLength = 0;
        foreach (var node in nodes)
        {
            firstPathLength += node.FullName.Length;
        }
        pathWatch.Stop();
        var pathAllocated = GC.GetTotalAllocatedBytes(precise: true) - pathAllocatedStart;
        var retainedWithPaths = GC.GetTotalMemory(forceFullCollection: true) - baselineMemory;

        var repeatAllocatedStart = GC.GetTotalAllocatedBytes(precise: true);
        var repeatWatch = Stopwatch.StartNew();
        long secondPathLength = 0;
        foreach (var node in nodes)
        {
            secondPathLength += node.FullName.Length;
        }
        repeatWatch.Stop();
        var repeatAllocated = GC.GetTotalAllocatedBytes(precise: true) - repeatAllocatedStart;
        Assert.AreEqual(firstPathLength, secondPathLength);

        var queries = nodes.Where(node => !node.Attributes.HasFlag(Attributes.Directory))
            .Where((_, index) => index % Math.Max(1, nodes.Count / 1000) == 0)
            .Select(node => (node.FullName, node.NodeIndex)).Take(1000).ToArray();
        // Warm the query path before timing repeated lookups; avoid timing assertions.
        foreach (var query in queries)
        {
            var match = reader.GetNodes(query.FullName);
            Assert.AreEqual(1, match.Count);
            Assert.AreEqual(query.NodeIndex, match[0].NodeIndex);
        }
        const int queryRepetitions = 10;
        var queryAllocatedStart = GC.GetTotalAllocatedBytes(precise: true);
        var queryWatch = Stopwatch.StartNew();
        ulong queryChecksum = 0;
        for (var repetition = 0; repetition < queryRepetitions; repetition++)
        {
            foreach (var query in queries)
            {
                var match = reader.GetNodes(query.FullName);
                queryChecksum += match[0].NodeIndex;
            }
        }
        queryWatch.Stop();
        var queryAllocated = GC.GetTotalAllocatedBytes(precise: true) - queryAllocatedStart;
        Assert.AreEqual(queries.Aggregate(0UL, (sum, query) => sum + query.NodeIndex) * queryRepetitions, queryChecksum);

        var metadataAllocatedStart = GC.GetTotalAllocatedBytes(precise: true);
        var metadataWatch = Stopwatch.StartNew();
        long streamCount = 0;
        long fragmentCount = 0;
        ulong metadataHash = 14695981039346656037UL;
        static ulong Mix(ulong hash, ulong value) => unchecked((hash ^ value) * 1099511628211UL);
        if (mode == RetrieveMode.All)
        {
            foreach (var node in nodes)
            {
                metadataHash = Mix(metadataHash, node.NodeIndex);
                if (node.RawTimestamps is { } timestamps)
                {
                    metadataHash = Mix(metadataHash, timestamps.CreationTime);
                    metadataHash = Mix(metadataHash, timestamps.LastWriteTime);
                    metadataHash = Mix(metadataHash, timestamps.MftChangeTime);
                    metadataHash = Mix(metadataHash, timestamps.LastAccessTime);
                }
                else
                {
                    metadataHash = Mix(metadataHash, ulong.MaxValue);
                }
                if (node.Streams is not { } streams)
                {
                    metadataHash = Mix(metadataHash, ulong.MaxValue);
                    continue;
                }
                metadataHash = Mix(metadataHash, (uint)streams.Count);
                streamCount += streams.Count;
                foreach (var stream in streams)
                {
                    metadataHash = Mix(metadataHash, stream.Size);
                    metadataHash = Mix(metadataHash, (uint)stream.FragmentCount);
                    if (stream.Name is { } streamName)
                    {
                        foreach (var character in streamName)
                        {
                            metadataHash = Mix(metadataHash, character);
                        }
                    }
                    else
                    {
                        metadataHash = Mix(metadataHash, ulong.MaxValue);
                    }
                    if (stream.Fragments is not { } fragments)
                    {
                        continue;
                    }
                    fragmentCount += fragments.Count;
                    foreach (var fragment in fragments)
                    {
                        metadataHash = Mix(metadataHash, fragment.Lcn);
                        metadataHash = Mix(metadataHash, fragment.NextVcn);
                    }
                }
            }
        }
        metadataWatch.Stop();
        var metadataAllocated = GC.GetTotalAllocatedBytes(precise: true) - metadataAllocatedStart;
        var retainedWithMetadata = GC.GetTotalMemory(forceFullCollection: true) - baselineMemory;
        var rootAllocatedStart = GC.GetTotalAllocatedBytes(precise: true);
        var rootWatch = Stopwatch.StartNew();
        var rootListing = reader.GetNodes(@"C:\");
        rootWatch.Stop();
        var rootAllocated = GC.GetTotalAllocatedBytes(precise: true) - rootAllocatedStart;
        var rootCount = rootListing.Count;
        ulong orderHash = 14695981039346656037UL;
        foreach (var node in rootListing)
        {
            orderHash = unchecked((orderHash ^ node.NodeIndex) * 1099511628211UL);
            if (node.Name is { } name)
            {
                foreach (var character in name)
                {
                    orderHash = unchecked((orderHash ^ character) * 1099511628211UL);
                }
            }
        }
        rootListing = null!;
        Console.WriteLine(FormattableString.Invariant(
            $"BENCHMARK mode={mode} entries={nodes.Count} scan_ms={scanWatch.Elapsed.TotalMilliseconds:F3} listing_ms={listingWatch.Elapsed.TotalMilliseconds:F3} path_ms={pathWatch.Elapsed.TotalMilliseconds:F3} repeat_ms={repeatWatch.Elapsed.TotalMilliseconds:F3} query_ms={queryWatch.Elapsed.TotalMilliseconds:F3} query_count={queries.Length * queryRepetitions} metadata_ms={metadataWatch.Elapsed.TotalMilliseconds:F3} scan_allocated={scanAllocated} listing_allocated={listingAllocated} path_allocated={pathAllocated} repeat_allocated={repeatAllocated} query_allocated={queryAllocated} metadata_allocated={metadataAllocated} retained_scan={retained} scan_heap_before_gc={heapBeforeScanCollection} scan_process_working_set={scanWorkingSet} scan_process_peak={scanProcessPeak} retained_listing={retainedWithListing} retained_paths={retainedWithPaths} retained_metadata={retainedWithMetadata} stream_count={streamCount} fragment_count={fragmentCount} metadata_hash_lo={(uint)metadataHash} metadata_hash_hi={(uint)(metadataHash >> 32)} root_listing_ms={rootWatch.Elapsed.TotalMilliseconds:F3} root_listing_allocated={rootAllocated} root_count={rootCount} order_lo={(uint)orderHash} order_hi={(uint)(orderHash >> 32)}"));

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
