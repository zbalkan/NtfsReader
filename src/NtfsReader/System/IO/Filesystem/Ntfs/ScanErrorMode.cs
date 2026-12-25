namespace System.IO.Filesystem.Ntfs
{
    /// <summary>Controls recovery from individual MFT record parsing failures.</summary>
    public enum ScanErrorMode
    {
        Strict,
        Tolerant
    }

    /// <summary>A record omitted from the scan and the reason it could not be interpreted.</summary>
    public sealed record ScanIssue(uint NodeIndex, uint? ExtensionRecordIndex, string Reason);
}
