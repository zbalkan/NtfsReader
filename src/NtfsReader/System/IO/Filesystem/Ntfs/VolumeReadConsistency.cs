#pragma warning disable IDE0130 // Namespace does not match folder structure
namespace System.IO.Filesystem.Ntfs
#pragma warning restore IDE0130 // Namespace does not match folder structure
{
    /// <summary>
    /// Controls how the raw volume handle is shared while NTFS metadata is scanned.
    /// </summary>
    public enum VolumeReadConsistency
    {
        /// <summary>
        /// Preserve the historic behavior: permit concurrent reads, writes, and deletes.
        /// Results are a best-effort view and are not a point-in-time snapshot.
        /// </summary>
        BestEffort = 0,

        /// <summary>
        /// Legacy unsupported mode. Windows requires write sharing for volume handles.
        /// A VSS snapshot is the supported approach for point-in-time consistency.
        /// </summary>
        DenyConcurrentWrites = 1,
    }
}
