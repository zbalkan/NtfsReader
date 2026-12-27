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

using System.Buffers;
using System.Collections.Generic;
using System.Threading;

namespace System.IO.Filesystem.Ntfs
{
    public partial class NtfsReader
    {
        private readonly record struct ChildKey(uint ParentNodeIndex, string Name);
        private readonly record struct ChildEntry(uint NodeIndex, uint ParentNodeIndex, int NameIndex);

        private readonly ref struct ChildPathKey(uint parentNodeIndex, ReadOnlySpan<char> name)
        {
            public uint ParentNodeIndex { get; } = parentNodeIndex;
            public ReadOnlySpan<char> Name { get; } = name;
        }

        private sealed class ChildKeyComparer(StringComparison comparison) :
            IEqualityComparer<ChildKey>,
            IAlternateEqualityComparer<ChildPathKey, ChildKey>
        {
            public static ChildKeyComparer Instance { get; } = new(StringComparison.OrdinalIgnoreCase);
            public static ChildKeyComparer Ordinal { get; } = new(StringComparison.Ordinal);

            public bool Equals(ChildKey x, ChildKey y) =>
                x.ParentNodeIndex == y.ParentNodeIndex &&
                string.Equals(x.Name, y.Name, comparison);

            public int GetHashCode(ChildKey obj) =>
                HashCode.Combine(obj.ParentNodeIndex, string.GetHashCode(obj.Name.AsSpan(), comparison));

            public bool Equals(ChildPathKey alternate, ChildKey other) =>
                alternate.ParentNodeIndex == other.ParentNodeIndex &&
                alternate.Name.Equals(other.Name.AsSpan(), comparison);

            public int GetHashCode(ChildPathKey alternate) =>
                HashCode.Combine(
                    alternate.ParentNodeIndex,
                    string.GetHashCode(alternate.Name, comparison)
                );

            public ChildKey Create(ChildPathKey alternate) =>
                new(alternate.ParentNodeIndex, alternate.Name.ToString());
        }

        /// <summary>
        /// Constructs and caches a full path with one exact-length string allocation. Traversal
        /// storage is rented only while the cache miss is being resolved.
        /// </summary>
        private string GetNodeFullNameCore(uint nodeIndex)
        {
            if (nodeIndex >= _nodes.Length)
            {
                throw new InvalidDataException($"Node index {nodeIndex} is outside the MFT.");
            }

            var cachedPath = Volatile.Read(ref _fullPathCache[nodeIndex]);
            if (cachedPath != null)
            {
                return cachedPath;
            }

            var node = nodeIndex;
            var prefix = _driveRoot;
            var pathNodes = ArrayPool<uint>.Shared.Rent(8);
            var pathNodeCount = 0;

            try
            {
                while (true)
                {
                    cachedPath = Volatile.Read(ref _fullPathCache[node]);
                    if (cachedPath != null)
                    {
                        prefix = cachedPath;
                        break;
                    }

                    if (pathNodes.AsSpan(0, pathNodeCount).Contains(node))
                    {
                        throw new InvalidDataException($"Detected a parent cycle while resolving node {nodeIndex}.");
                    }

                    if (pathNodeCount == pathNodes.Length)
                    {
                        var expandedPathNodes = ArrayPool<uint>.Shared.Rent(checked(pathNodes.Length * 2));
                        pathNodes.AsSpan(0, pathNodeCount).CopyTo(expandedPathNodes);
                        ArrayPool<uint>.Shared.Return(pathNodes);
                        pathNodes = expandedPathNodes;
                    }

                    pathNodes[pathNodeCount++] = node;
                    var parent = _nodes[node].ParentNodeIndex;
                    if (parent == ROOT_DIRECTORY)
                    {
                        break;
                    }

                    if (parent >= _nodes.Length)
                    {
                        throw new InvalidDataException($"Parent node index {parent} for node {node} is outside the MFT.");
                    }

                    node = parent;
                }

                var fullPathLength = checked(prefix.Length + pathNodeCount);
                for (var index = 0; index < pathNodeCount; index++)
                {
                    fullPathLength = checked(fullPathLength + (GetNameFromIndex(_nodes[pathNodes[index]].NameIndex)?.Length ?? 0));
                }

                var computedPath = string.Create(
                    fullPathLength,
                    (Reader: this, Prefix: prefix, Nodes: pathNodes, Count: pathNodeCount),
                    static (destination, state) =>
                    {
                        var destinationOffset = state.Prefix.Length;
                        state.Prefix.AsSpan().CopyTo(destination);

                        for (var index = state.Count - 1; index >= 0; index--)
                        {
                            destination[destinationOffset++] = '\\';
                            var name = state.Reader.GetNameFromIndex(state.Reader._nodes[state.Nodes[index]].NameIndex);
                            if (name != null)
                            {
                                name.AsSpan().CopyTo(destination[destinationOffset..]);
                                destinationOffset += name.Length;
                            }
                        }
                    }
                );
                return Interlocked.CompareExchange(ref _fullPathCache[nodeIndex], computedPath, null) ?? computedPath;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(pathNodes);
            }
        }

        private string GetLinkFullName(uint nodeIndex, uint parentIndex, int nameIndex)
        {
            var node = _nodes[nodeIndex];
            if (node.ParentNodeIndex == parentIndex && node.NameIndex == nameIndex)
            {
                return GetNodeFullNameCore(nodeIndex);
            }

            return BuildLinkPath(parentIndex, nameIndex);
        }

        private string BuildLinkPath(uint parentIndex, int nameIndex)
        {
            var parentPath = parentIndex == ROOT_DIRECTORY ? _driveRoot : GetNodeFullNameCore(parentIndex);
            return $"{parentPath}\\{GetNameFromIndex(nameIndex)}";
        }

        private IEnumerable<ChildEntry> EnumerateLinks()
        {
            for (uint nodeIndex = 0; nodeIndex < _nodes.Length; nodeIndex++)
            {
                if (_fileNameLinks.TryGetValue(nodeIndex, out var links))
                {
                    foreach (var link in links)
                    {
                        if (link.NameIndex != 0 && link.ParentNodeIndex < _nodes.Length && link.ParentNodeIndex != nodeIndex)
                        {
                            yield return new ChildEntry(nodeIndex, link.ParentNodeIndex, link.NameIndex);
                        }
                    }
                }
                else
                {
                    var node = _nodes[nodeIndex];
                    if (node.NameIndex != 0 && node.ParentNodeIndex < _nodes.Length && node.ParentNodeIndex != nodeIndex)
                    {
                        yield return new ChildEntry(nodeIndex, node.ParentNodeIndex, node.NameIndex);
                    }
                }
            }
        }

        /// <returns>False if records were omitted because their name is used twice.</returns>
        private bool BuildHierarchyIndexes()
        {
            var omittedBefore = _skipped.Count;
            _caseVariants.Clear();
            _fullPathCache = new string?[_nodes.Length];

            _childOffsets = new uint[_nodes.Length + 1];
            _childLookup = new Dictionary<ChildKey, ChildEntry>(ChildKeyComparer.Instance);
            foreach (var entry in EnumerateLinks())
            {
                var offsetIndex = checked(entry.ParentNodeIndex + 1);
                _childOffsets[offsetIndex] = checked(_childOffsets[offsetIndex] + 1);
                var key = new ChildKey(entry.ParentNodeIndex, GetNameFromIndex(entry.NameIndex)!);
                if (_childLookup.TryAdd(key, entry))
                {
                    continue;
                }

                var first = _childLookup[key];
                if (first.NameIndex != 0)
                {
                    var firstKey = new ChildKey(first.ParentNodeIndex, GetNameFromIndex(first.NameIndex)!);
                    _caseVariants.Add(firstKey, first);
                    _childLookup[key] = default; // Ambiguous case-insensitive lookup.
                }

                if (!_caseVariants.TryAdd(key, entry))
                {
                    var reason = $"The MFT contains duplicate child names for parent {entry.ParentNodeIndex}: {key.Name}.";
                    if (_scanErrorMode == ScanErrorMode.Strict)
                    {
                        throw new InvalidDataException(reason);
                    }

                    // The name moved to another record during the scan. Records are read in ascending
                    // order, so the one with the lower number was read earlier and is outdated.
                    OmitRecord(_nodes, _caseVariants[key].NodeIndex, new NtfsException(reason));
                    _caseVariants[key] = entry;
                }
            }

            if (_skipped.Count != omittedBefore)
            {
                return false;
            }

            for (var i = 1; i < _childOffsets.Length; i++)
            {
                _childOffsets[i] = checked(_childOffsets[i] + _childOffsets[i - 1]);
            }

            _children = new ChildEntry[_childOffsets[^1]];
            foreach (var entry in EnumerateLinks())
            {
                _children[_childOffsets[entry.ParentNodeIndex]++] = entry;
            }
            // The write cursors now contain each directory's end; restore its start offsets.
            for (var i = _childOffsets.Length - 1; i > 0; i--)
            {
                _childOffsets[i] = _childOffsets[i - 1];
            }
            _childOffsets[0] = 0;

            return true;
        }

        private bool TryResolveRootPath(string rootPath, out ChildEntry entry)
        {
            var driveRoot = _driveRoot;
            var normalizedPath = rootPath.Contains('/')
                ? rootPath.Replace('/', '\\').AsSpan().TrimEnd('\\')
                : rootPath.AsSpan().TrimEnd('\\');
            if (!normalizedPath.StartsWith(driveRoot, StringComparison.OrdinalIgnoreCase) ||
                (normalizedPath.Length > driveRoot.Length && normalizedPath[driveRoot.Length] != '\\'))
            {
                entry = default;
                return false;
            }

            entry = new ChildEntry(ROOT_DIRECTORY, ROOT_DIRECTORY, _nodes[ROOT_DIRECTORY].NameIndex);
            var relativePath = normalizedPath[driveRoot.Length..].TrimStart('\\');
            if (relativePath.IsEmpty)
            {
                return true;
            }

            foreach (var segmentRange in relativePath.Split('\\'))
            {
                var segment = relativePath[segmentRange];
                if (!segment.IsEmpty)
                {
                    var key = new ChildPathKey(entry.NodeIndex, segment);
                    if (_caseVariants.GetAlternateLookup<ChildPathKey>().TryGetValue(key, out entry) ||
                        (_childLookup.GetAlternateLookup<ChildPathKey>().TryGetValue(key, out entry) &&
                         entry.NameIndex != 0))
                    {
                        continue;
                    }
                }

                entry = default;
                return false;
            }

            return true;
        }

        private IEnumerable<ChildEntry> EnumerateSubtree(ChildEntry rootEntry)
        {
            yield return rootEntry;
            var next = _childOffsets[rootEntry.NodeIndex];
            var end = _childOffsets[rootEntry.NodeIndex + 1];
            Stack<(uint Next, uint End)>? pending = null;

            while (true)
            {
                if (next == end)
                {
                    if (pending == null || !pending.TryPop(out var frame))
                    {
                        yield break;
                    }
                    (next, end) = frame;
                    continue;
                }

                var entry = _children[next++];
                yield return entry;

                var childStart = _childOffsets[entry.NodeIndex];
                var childEnd = _childOffsets[entry.NodeIndex + 1];
                if (childStart < childEnd)
                {
                    if (next < end)
                    {
                        (pending ??= new()).Push((next, end));
                    }
                    next = childStart;
                    end = childEnd;
                }
            }
        }
    }
}
