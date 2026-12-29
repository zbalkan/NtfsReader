/*
    The NtfsReader library.

    Copyright (C) 2008 Danny Couture

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License as published by the Free Software Foundation; either
    version 2.1 of the License, or (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public
    License along with this library; if not, write to the Free Software
    Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA

    For the full text of the license see the "License.txt" file.

    This library is based on the work of Jeroen Kessels, Author of JkDefrag.
    http://www.kessels.com/Jkdefrag/

    Special thanks goes to him.

    Danny Couture
    Software Architect
*/

using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Threading;

namespace System.IO.Filesystem.Ntfs
{
    /// <summary>
    /// <para>Ntfs metadata reader.</para>
    /// <para>
    /// This class is used to get files & directories information of an NTFS volume.
    /// This is a lot faster than using conventional directory browsing method
    /// particularly when browsing really big directories.
    /// </para>
    /// </summary>
    /// <remarks>Native Windows volume access requires suitable privileges. Raw NTFS image files can be read on any supported platform.</remarks>
    public partial class NtfsReader
    {
        /// <summary>
        /// Initializes the reader from a mounted live volume.
        /// </summary>
        /// <param name="driveInfo">The drive whose metadata will be read.</param>
        /// <param name="retrieveMode">Information to retrieve from each node while scanning the disk. StandardInformation is the default.</param>
        /// <param name="consistency">
        /// Controls sharing of the raw volume handle. Neither option creates a point-in-time snapshot;
        /// use the device-path overload with a VSS snapshot for forensic or backup-grade consistency.
        /// </param>
        /// <remarks>Streams & Fragments are expensive to store in memory, if you don't need them, don't retrieve them.</remarks>
        [SupportedOSPlatform("windows")]
        public NtfsReader(
            DriveInfo driveInfo,
            RetrieveMode retrieveMode = RetrieveMode.StandardInformations,
            VolumeReadConsistency consistency = VolumeReadConsistency.BestEffort)
            : this(ResolveVolumeDevicePath(driveInfo), driveInfo.Name, retrieveMode, consistency)
        {
        }

        /// <summary>
        /// Initializes the reader from a raw volume device path.
        /// </summary>
        /// <param name="volumeDevicePath">
        /// A Win32 volume-device path, such as a volume GUID path, <c>\\.\C:</c>, or a VSS
        /// <c>SnapshotDeviceObject</c>. A VSS snapshot device path has no trailing backslash.
        /// </param>
        /// <param name="logicalDriveRoot">
        /// The root used in returned node paths and query paths, for example <c>C:</c>. This is
        /// independent of <paramref name="volumeDevicePath"/> so callers can preserve normal path
        /// semantics while reading an immutable VSS snapshot.
        /// </param>
        /// <param name="retrieveMode">Information to retrieve from each node while scanning the disk. StandardInformation is the default.</param>
        /// <param name="consistency">Controls sharing of the raw volume handle.</param>
        [SupportedOSPlatform("windows")]
        public NtfsReader(
            string volumeDevicePath,
            string logicalDriveRoot,
            RetrieveMode retrieveMode = RetrieveMode.StandardInformations,
            VolumeReadConsistency consistency = VolumeReadConsistency.BestEffort)
            : this(OpenVolume(volumeDevicePath, logicalDriveRoot, consistency), logicalDriveRoot, retrieveMode)
        {
        }

        /// <summary>Initializes a mounted volume scan with an explicit record error policy.</summary>
        /// <exception cref="OperationCanceledException">The scan was cancelled.</exception>
        [SupportedOSPlatform("windows")]
        public NtfsReader(DriveInfo driveInfo, RetrieveMode retrieveMode,
            VolumeReadConsistency consistency, ScanErrorMode scanErrorMode, CancellationToken cancellationToken = default)
            : this(ResolveVolumeDevicePath(driveInfo), driveInfo.Name,
                retrieveMode, consistency, scanErrorMode, cancellationToken)
        {
        }

        /// <summary>Initializes a device-path scan with an explicit record error policy.</summary>
        /// <exception cref="OperationCanceledException">The scan was cancelled.</exception>
        [SupportedOSPlatform("windows")]
        public NtfsReader(string volumeDevicePath, string logicalDriveRoot, RetrieveMode retrieveMode,
            VolumeReadConsistency consistency, ScanErrorMode scanErrorMode, CancellationToken cancellationToken = default)
            : this(OpenVolume(volumeDevicePath, logicalDriveRoot, consistency), logicalDriveRoot, retrieveMode, scanErrorMode, cancellationToken)
        {
        }

        /// <summary>
        /// Reads an uncompressed raw NTFS volume image from a file, starting at its boot sector.
        /// The image must remain unchanged during construction; this method does not create a snapshot.
        /// </summary>
        /// <param name="imagePath">The host filesystem path to the raw NTFS volume image.</param>
        /// <param name="logicalDriveRoot">The logical root for NTFS queries and returned paths, for example <c>C:</c>.</param>
        /// <param name="retrieveMode">The metadata to retrieve.</param>
        /// <param name="scanErrorMode">The record error policy.</param>
        /// <param name="cancellationToken">Cancels the scan.</param>
        public static NtfsReader OpenImage(string imagePath, string logicalDriveRoot,
            RetrieveMode retrieveMode = RetrieveMode.StandardInformations,
            ScanErrorMode scanErrorMode = ScanErrorMode.Strict, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(imagePath);
            return new NtfsReader(new ImageVolumeReader(imagePath), logicalDriveRoot,
                retrieveMode, scanErrorMode, cancellationToken);
        }

        private sealed class ImageVolumeReader(string imagePath) : IVolumeReader
        {
            private readonly FileStream _stream = new(imagePath, global::System.IO.FileMode.Open,
                global::System.IO.FileAccess.Read, global::System.IO.FileShare.Read);

            public void ReadExactly(Span<byte> destination, ulong offset)
            {
                _stream.Position = checked((long)offset);
                _stream.ReadExactly(destination);
            }

            public void Dispose() => _stream.Dispose();
        }

        /// <summary>Records omitted by tolerant recovery. An empty list does not imply snapshot consistency.</summary>
        public IReadOnlyList<ScanIssue> Skipped => _skipped.AsReadOnly();

        /// <summary>Whether the reader detected any record omissions.</summary>
        public bool IsComplete => _skipped.Count == 0;

        // The constructor owns the supplied source and closes it even when parsing fails.
        internal NtfsReader(IVolumeReader volumeReader, string logicalDriveRoot, RetrieveMode retrieveMode,
            ScanErrorMode scanErrorMode = ScanErrorMode.Strict, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(volumeReader);

            using (volumeReader)
            {
                if (!Enum.IsDefined(scanErrorMode))
                {
                    throw new ArgumentOutOfRangeException(nameof(scanErrorMode));
                }

                _scanErrorMode = scanErrorMode;
                _driveRoot = NormalizeLogicalDriveRoot(logicalDriveRoot);
                if ((retrieveMode & ~RetrieveMode.All) != 0)
                {
                    throw new ArgumentOutOfRangeException(nameof(retrieveMode));
                }

                _retrieveMode = (retrieveMode & RetrieveMode.Fragments) != 0
                    ? retrieveMode | RetrieveMode.Streams
                    : retrieveMode;
                _volumeReader = volumeReader;
                try
                {
                    _diskInfo = InitializeDiskInfo();
                    _nodes = ProcessMft(cancellationToken);
                }
                finally
                {
                    _volumeReader = null;
                }
            }

            // Omitting a directory with an outdated name also invalidates its content.
            do
            {
                cancellationToken.ThrowIfCancellationRequested();
                ValidateHierarchy();
            }
            while (!BuildHierarchyIndexes());

            // Cleanup state only used while reading the MFT. Do not force collection in the host process.
            _nameIndex = null;
        }

        internal static unsafe string ResolveVolumeDevicePath(DriveInfo driveInfo)
        {
            ArgumentNullException.ThrowIfNull(driveInfo);
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("Mounted volume resolution requires Windows. Use OpenImage for a raw NTFS image.");
            }

            Span<char> volumeNameBuffer = stackalloc char[1024];
            fixed (char* buffer = volumeNameBuffer)
            {
                if (!GetVolumeNameForVolumeMountPoint(driveInfo.RootDirectory.Name, buffer, (uint)volumeNameBuffer.Length))
                {
                    throw new IOException(
                        $"Unable to resolve the volume name for {driveInfo}. Win32 error: {Marshal.GetLastPInvokeError()}."
                    );
                }
            }

            var volumeNameLength = volumeNameBuffer.IndexOf('\0');
            if (volumeNameLength <= 0)
            {
                throw new IOException($"The resolved volume name for {driveInfo} is empty or unterminated.");
            }

            return new string(
                volumeNameBuffer[..(volumeNameBuffer[volumeNameLength - 1] == '\\'
                    ? volumeNameLength - 1
                    : volumeNameLength)]
            );
        }

        internal static string NormalizeVolumeDevicePath(string volumeDevicePath)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(volumeDevicePath);

            var normalized = volumeDevicePath.AsSpan().TrimEnd('\\').ToString();
            if (normalized.Length == 0 ||
                (!normalized.StartsWith(@"\\?\", StringComparison.Ordinal) &&
                 !normalized.StartsWith(@"\\.\", StringComparison.Ordinal)))
            {
                throw new ArgumentException(
                    "The volume device path must use the Win32 device namespace (for example \\\\?\\Volume{GUID}, \\\\.\\C:, or a VSS SnapshotDeviceObject).",
                    nameof(volumeDevicePath)
                );
            }

            return normalized;
        }

        internal static string NormalizeLogicalDriveRoot(string logicalDriveRoot)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(logicalDriveRoot);

            var normalized = logicalDriveRoot.AsSpan().TrimEnd('\\').ToString();
            if (normalized.Length == 0)
            {
                throw new ArgumentException("The logical drive root must contain at least one non-separator character.", nameof(logicalDriveRoot));
            }

            return normalized;
        }

        public IDiskInfo DiskInfo => _diskInfo;

        /// <summary>Returns a copy of the MFT record-allocation bitmap, not the volume cluster bitmap.</summary>
        public byte[] MftBitmap => (byte[])_bitmapData!.Clone();

        /// <summary>Compatibility alias for <see cref="MftBitmap"/>.</summary>
        [Obsolete("VolumeBitmap contains MFT record allocation, not volume cluster allocation. Use MftBitmap.")]
        public byte[]? VolumeBitmap => MftBitmap;

        /// <summary>
        /// Gets every path recorded for an MFT node, including hard-link paths represented by
        /// multiple <c>$FILE_NAME</c> attributes. The existing <see cref="INode.FullName"/>
        /// remains the primary path selected during parsing.
        /// </summary>
        /// <param name="nodeIndex">The MFT node index.</param>
        public IReadOnlyList<string> GetNodePaths(uint nodeIndex)
        {
            if (nodeIndex >= _nodes.Length)
            {
                throw new ArgumentOutOfRangeException(nameof(nodeIndex));
            }

            if (_nodes[nodeIndex].NameIndex == 0)
            {
                return [];
            }

            if (!_fileNameLinks.TryGetValue(nodeIndex, out var links))
            {
                return [GetNodeFullNameCore(nodeIndex)];
            }

            var paths = new string[links.Count];
            for (var index = 0; index < links.Count; index++)
            {
                var link = links[index];
                paths[index] = BuildLinkPath(link.ParentNodeIndex, link.NameIndex);
            }

            return Array.AsReadOnly(paths);
        }

        /// <summary>
        /// Get all paths under the specified rootPath. Hard links share a NodeIndex but each path is returned.
        /// Exact case is preferred; ambiguous case-insensitive queries return no results.
        /// The volume root itself is not included.
        /// </summary>
        /// <param name="rootPath">The rootPath must at least contains the drive and may include any number of subdirectories. Wildcards aren't supported.</param>
        public List<INode> GetNodes(string rootPath)
        {
            ArgumentNullException.ThrowIfNull(rootPath);
            var stopwatch = new Stopwatch();
            stopwatch.Start();

            var nodes = new List<INode>();
            if (TryResolveRootPath(rootPath, out var rootEntry))
            {
                if (rootEntry.NodeIndex == ROOT_DIRECTORY)
                {
                    nodes.Capacity = _children.Length;
                }
                foreach (var entry in EnumerateSubtree(rootEntry))
                {
                    if (entry.NodeIndex != ROOT_DIRECTORY && entry.NameIndex != 0)
                    {
                        nodes.Add(new NodeWrapper(this, entry));
                    }
                }
            }

            stopwatch.Stop();

            Trace.WriteLine(
                string.Format(
                    "{0} node{1} have been retrieved in {2} ms",
                    nodes.Count,
                    nodes.Count > 1 ? "s" : string.Empty,
                    (float)stopwatch.ElapsedTicks / TimeSpan.TicksPerMillisecond
                )
            );

            return nodes;
        }

        /// <summary>
        /// Enumerates the indexed subtree and returns only matching paths.
        /// The predicate does not prune descendant traversal. It is evaluated before node wrappers are created.
        /// </summary>
        /// <param name="rootPath">The root path that limits the search, as in <see cref="GetNodes(string)"/>.</param>
        /// <param name="predicate">A predicate over the entry name, file attributes and size in bytes.</param>
        /// <returns>Matching nodes in deterministic traversal order, including distinct hard-link paths.</returns>
        public List<INode> GetNodes(string rootPath, Func<string?, Attributes, ulong, bool> predicate)
        {
            ArgumentNullException.ThrowIfNull(rootPath);
            ArgumentNullException.ThrowIfNull(predicate);
            var stopwatch = Stopwatch.StartNew();
            var nodes = new List<INode>();
            if (TryResolveRootPath(rootPath, out var rootEntry))
            {
                foreach (var entry in EnumerateSubtree(rootEntry))
                {
                    if (entry.NodeIndex == ROOT_DIRECTORY || entry.NameIndex == 0)
                    {
                        continue;
                    }
                    ref readonly var node = ref _nodes[entry.NodeIndex];
                    if (predicate(GetNameFromIndex(entry.NameIndex), node.Attributes, node.Size))
                    {
                        nodes.Add(new NodeWrapper(this, entry));
                    }
                }
            }

            stopwatch.Stop();
            Trace.WriteLine(string.Format(
                "{0} node{1} have been retrieved in {2} ms",
                nodes.Count,
                nodes.Count > 1 ? "s" : string.Empty,
                (float)stopwatch.ElapsedTicks / TimeSpan.TicksPerMillisecond));
            return nodes;
        }

        /// <summary>
        /// Enumerates the indexed subtree and returns paths matching a predicate over the node.
        /// The predicate is called once per path, including distinct hard-link paths, and does not prune descendants.
        /// Full paths are computed lazily when accessed.
        /// </summary>
        /// <param name="rootPath">The root path that limits the search, as in <see cref="GetNodes(string)"/>.</param>
        /// <param name="predicate">A predicate over the node, including its record number and full path.</param>
        /// <returns>Matching nodes in the same deterministic order as unfiltered enumeration.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="rootPath"/> or <paramref name="predicate"/> is null.</exception>
        public List<INode> GetNodes(string rootPath, Func<INode, bool> predicate)
        {
            ArgumentNullException.ThrowIfNull(rootPath);
            ArgumentNullException.ThrowIfNull(predicate);
            var stopwatch = Stopwatch.StartNew();
            var nodes = new List<INode>();
            if (TryResolveRootPath(rootPath, out var rootEntry))
            {
                foreach (var entry in EnumerateSubtree(rootEntry))
                {
                    if (entry.NodeIndex == ROOT_DIRECTORY || entry.NameIndex == 0)
                    {
                        continue;
                    }
                    var node = new NodeWrapper(this, entry);
                    if (predicate(node))
                    {
                        nodes.Add(node);
                    }
                }
            }

            stopwatch.Stop();
            Trace.WriteLine(string.Format(
                "{0} node{1} have been retrieved in {2} ms",
                nodes.Count,
                nodes.Count > 1 ? "s" : string.Empty,
                (float)stopwatch.ElapsedTicks / TimeSpan.TicksPerMillisecond));
            return nodes;
        }

        #region IDisposable Members

        public void Dispose()
        {
            _volumeReader?.Dispose();
            _volumeReader = null;
        }

        #endregion IDisposable Members
    }
}
