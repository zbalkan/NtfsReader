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
    /// <remarks>Admnistrator rights are required in order to use this method.</remarks>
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
        public NtfsReader(DriveInfo driveInfo, RetrieveMode retrieveMode,
            VolumeReadConsistency consistency, ScanErrorMode scanErrorMode, CancellationToken cancellationToken = default)
            : this(ResolveVolumeDevicePath(driveInfo), driveInfo.Name,
                retrieveMode, consistency, scanErrorMode, cancellationToken)
        {
        }

        /// <summary>Initializes a device-path scan with an explicit record error policy.</summary>
        /// <exception cref="OperationCanceledException">The scan was cancelled.</exception>
        public NtfsReader(string volumeDevicePath, string logicalDriveRoot, RetrieveMode retrieveMode,
            VolumeReadConsistency consistency, ScanErrorMode scanErrorMode, CancellationToken cancellationToken = default)
            : this(OpenVolume(volumeDevicePath, logicalDriveRoot, consistency), logicalDriveRoot, retrieveMode, scanErrorMode, cancellationToken)
        {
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
        /// A lightweight, read-only view of an enumerated link and its node metadata.
        /// Values are supplied by the filtered GetNodes overload.
        /// </summary>
        public readonly struct NodeFilterInfo
        {
            private readonly NtfsReader _reader;
            private readonly int _nameIndex;

            internal NodeFilterInfo(NtfsReader reader, uint nodeIndex, uint parentNodeIndex, int nameIndex)
            {
                _reader = reader;
                NodeIndex = nodeIndex;
                ParentNodeIndex = parentNodeIndex;
                _nameIndex = nameIndex;
            }

            public uint NodeIndex { get; }
            public uint ParentNodeIndex { get; }
            public string? Name => _reader.GetNameFromIndex(_nameIndex);
            public Attributes Attributes => _reader._nodes[NodeIndex].Attributes;
            public ulong Size => _reader._nodes[NodeIndex].Size;
            public NtfsTimestamps? RawTimestamps => _reader._standardInformations?[NodeIndex];

            /// <summary>Resolves the path of this particular link only when accessed.</summary>
            public string FullName => _reader.GetLinkFullName(NodeIndex, ParentNodeIndex, _nameIndex);
        }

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
        /// Gets matching nodes under the specified path in the same order as GetNodes(string).
        /// The filter is evaluated once per eligible link before its node wrapper is allocated.
        /// A rejected directory does not prune its descendants. Full paths are resolved only
        /// when explicitly accessed by the filter or on a returned node.
        /// </summary>
        /// <param name="rootPath">The drive root or a path below it. Wildcards are not supported.</param>
        /// <param name="filter">A predicate on the link's metadata. Must not be null.</param>
        public List<INode> GetNodes(string rootPath, Func<NodeFilterInfo, bool> filter)
        {
            ArgumentNullException.ThrowIfNull(rootPath);
            ArgumentNullException.ThrowIfNull(filter);

            var nodes = new List<INode>();
            if (TryResolveRootPath(rootPath, out var rootEntry))
            {
                foreach (var entry in EnumerateSubtree(rootEntry))
                {
                    if (entry.NodeIndex != ROOT_DIRECTORY && entry.NameIndex != 0 &&
                        filter(new NodeFilterInfo(this, entry.NodeIndex, entry.ParentNodeIndex, entry.NameIndex)))
                    {
                        nodes.Add(new NodeWrapper(this, entry));
                    }
                }
            }

            return nodes;
        }

        /// <summary>
        /// Gets all nodes under the specified root path. This compatibility API now preserves the
        /// deterministic traversal order and avoids parallel scheduling overhead for lightweight wrappers.
        /// </summary>
        /// <param name="rootPath">The root path must contain the drive and may include subdirectories. Wildcards are not supported.</param>
        [Obsolete("GetNodesParallel no longer provides a performance benefit. Use GetNodes instead.")]
        public List<INode> GetNodesParallel(string rootPath) => GetNodes(rootPath);

        #region IDisposable Members

        public void Dispose()
        {
            _volumeReader?.Dispose();
            _volumeReader = null;
        }

        #endregion IDisposable Members
    }
}
