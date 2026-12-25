namespace System.IO.Filesystem.Ntfs
{
    // All reads are exact and use byte offsets relative to the beginning of the volume.
    // The reader owns and disposes this source during construction.
    internal interface IVolumeReader : IDisposable
    {
        void ReadExactly(Span<byte> destination, ulong offset);
    }
}
