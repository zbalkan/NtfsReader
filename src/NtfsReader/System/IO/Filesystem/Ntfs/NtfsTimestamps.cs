namespace System.IO.Filesystem.Ntfs
{
    /// <summary>Raw unsigned FILETIME values from the NTFS $STANDARD_INFORMATION attribute.</summary>
    public readonly record struct NtfsTimestamps(
        ulong CreationTime,
        ulong LastWriteTime,
        ulong MftChangeTime,
        ulong LastAccessTime)
    {
        private static readonly ulong MaxFileTime = (ulong)DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc).ToFileTimeUtc();

        /// <summary>Converts to UTC, or returns null when the raw value is outside the .NET DateTime range.</summary>
        public static DateTime? ToUtc(ulong fileTime) =>
            fileTime <= MaxFileTime ? DateTime.FromFileTimeUtc((long)fileTime) : null;

        public DateTime? CreationTimeUtc => ToUtc(CreationTime);
        public DateTime? LastWriteTimeUtc => ToUtc(LastWriteTime);
        public DateTime? MftChangeTimeUtc => ToUtc(MftChangeTime);
        public DateTime? LastAccessTimeUtc => ToUtc(LastAccessTime);
    }
}
