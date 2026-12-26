using System.Diagnostics;
using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using Reader = System.IO.Filesystem.Ntfs.NtfsReader;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("FragmentBenchmark")]
public sealed class FragmentSearchBenchmarkTests
{
    private const int FragmentCount = 32768;
    private const int ClusterSize = 512;

    [TestMethod]
    [DataRow("independent")]
    [DataRow("spanning")]
    [DataRow("sequential")]
    public void ReadsFragmentedMftWithIndependentOracle(string workload)
    {
        var fragments = Enumerable.Range(0, FragmentCount)
            .Select(index => new Reader.Fragment(PhysicalCluster(index), (ulong)index + 1))
            .ToList();
        var sequential = workload == "sequential";
        var spanning = workload == "spanning";
        var queries = sequential
            ? Enumerable.Range(0, FragmentCount).ToArray()
            : Enumerable.Range(0, 4096).Select(index =>
                (index * 7919) % (FragmentCount - (spanning ? 1 : 0))).ToArray();
        var buffer = new byte[ClusterSize * (spanning ? 2 : 1)];
        ulong expected = 0;
        foreach (var query in queries)
        {
            expected += PhysicalCluster(query) * ClusterSize;
            if (spanning)
            {
                expected += PhysicalCluster(query + 1) * ClusterSize;
            }
        }

        // Warm both the mapper and synthetic source outside the measured interval.
        using var source = new MappingSource();
        var warmCursor = new Reader.MftReadCursor();
        Reader.ReadMftRange(source, fragments, FragmentCount * (ulong)ClusterSize,
            ClusterSize, buffer, 0, ref warmCursor);
        source.Reset();

        var cursor = new Reader.MftReadCursor();
        var allocated = GC.GetAllocatedBytesForCurrentThread();
        var start = Stopwatch.GetTimestamp();
        foreach (var query in queries)
        {
            if (!sequential)
            {
                cursor = new Reader.MftReadCursor();
            }
            Reader.ReadMftRange(source, fragments, FragmentCount * (ulong)ClusterSize,
                ClusterSize, buffer, (ulong)query * ClusterSize, ref cursor);
        }
        var elapsed = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
        allocated = GC.GetAllocatedBytesForCurrentThread() - allocated;

        Assert.AreEqual(expected, source.OffsetSum);
        Assert.AreEqual(queries.Length * (spanning ? 2 : 1), source.ReadCount);
        Console.WriteLine(FormattableString.Invariant(
            $"FRAGMENT_RESULT workload={workload} elapsed_ms={elapsed:F3} allocated={allocated} reads={source.ReadCount} offset_sum={source.OffsetSum}"));
    }

    private static ulong PhysicalCluster(int index) => 1000000UL - (ulong)index * 2;

    private sealed class MappingSource : IVolumeReader
    {
        public ulong OffsetSum { get; private set; }
        public int ReadCount { get; private set; }

        public void ReadExactly(Span<byte> destination, ulong offset)
        {
            OffsetSum += offset;
            ReadCount++;
            destination.Fill((byte)(offset / ClusterSize));
        }

        public void Reset()
        {
            OffsetSum = 0;
            ReadCount = 0;
        }

        public void Dispose() { }
    }
}
