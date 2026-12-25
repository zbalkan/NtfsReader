using System.IO.Filesystem.Ntfs;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace NtfsReader.Tests;

[TestClass]
[TestCategory("Unit")]
public sealed class NtfsTimestampTests
{
    [TestMethod]
    public void RawTimestampConversionPreservesUnrepresentableValues()
    {
        var maxUtc = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc);
        var maxFileTime = (ulong)maxUtc.ToFileTimeUtc();
        var raw = new NtfsTimestamps(0UL, maxFileTime, maxFileTime + 1, ulong.MaxValue);
        Assert.AreEqual(DateTime.FromFileTimeUtc(0), raw.CreationTimeUtc);
        Assert.AreEqual(maxUtc, raw.LastWriteTimeUtc);
        Assert.IsNull(raw.MftChangeTimeUtc);
        Assert.IsNull(raw.LastAccessTimeUtc);
        Assert.AreEqual(maxFileTime + 1, raw.MftChangeTime);
        Assert.AreEqual(ulong.MaxValue, raw.LastAccessTime);
    }
}
