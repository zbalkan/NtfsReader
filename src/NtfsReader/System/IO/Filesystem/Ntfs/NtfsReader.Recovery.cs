using System.Collections.Generic;

namespace System.IO.Filesystem.Ntfs
{
    public partial class NtfsReader
    {
        private sealed class MftMappingException(NtfsException cause) : NtfsException(cause.Message, cause)
        {
        }

        private sealed class ExtensionRecordException(uint recordIndex, NtfsException cause)
            : NtfsException(cause.Message, cause)
        {
            public uint RecordIndex { get; } = recordIndex;
        }

        private void OmitRecord(Node[] nodes, uint nodeIndex, NtfsException exception)
        {
            if (_scanErrorMode == ScanErrorMode.Strict || nodeIndex == 0 || nodeIndex == ROOT_DIRECTORY)
            {
                throw new NtfsException($"MFT record {nodeIndex}: {exception.Message}", exception);
            }

            _skipped.Add(new ScanIssue(nodeIndex, (exception as ExtensionRecordException)?.RecordIndex, exception.Message));
            nodes[nodeIndex] = default;
            _fileNameLinks.Remove(nodeIndex);
            if (_standardInformations != null)
            {
                _standardInformations[nodeIndex] = default;
                _timestampPresence![nodeIndex >> 3] &= (byte)~(1 << (int)(nodeIndex & 7));
            }
        }

        // Resolve directory ancestry once, then validate each file's links against the resolved
        // directories. A failed ancestor cannot leave a seemingly valid descendant path.
        private void ValidateHierarchy(Node[] nodes)
        {
            if (nodes.Length <= ROOT_DIRECTORY || nodes[ROOT_DIRECTORY].NameIndex == 0 ||
                (nodes[ROOT_DIRECTORY].Attributes & Attributes.Directory) == 0)
            {
                throw new NtfsException("The MFT root directory is missing.");
            }

            foreach (var links in _fileNameLinks.Values)
            {
                RemoveDosAliases(links);
            }

            var states = new byte[nodes.Length];
            states[ROOT_DIRECTORY] = 2;
            var chain = new List<uint>();
            for (uint index = 0; index < nodes.Length; index++)
            {
                if (states[index] != 0 || nodes[index].NameIndex == 0 ||
                    (nodes[index].Attributes & Attributes.Directory) == 0)
                {
                    continue;
                }

                chain.Clear();
                var current = index;
                var valid = true;
                while (states[current] == 0)
                {
                    states[current] = 1;
                    chain.Add(current);
                    var node = nodes[current];
                    if (!IsValidParent(nodes, node.ParentNodeIndex, node.ParentSequenceNumber) ||
                        (_fileNameLinks.TryGetValue(current, out var directoryLinks) &&
                            directoryLinks.Exists(link => link.ParentNodeIndex != node.ParentNodeIndex ||
                                !IsValidParent(nodes, link.ParentNodeIndex, link.ParentSequenceNumber))))
                    {
                        valid = false;
                        break;
                    }
                    current = node.ParentNodeIndex;
                }

                valid &= states[current] == 2;
                foreach (var member in chain)
                {
                    states[member] = valid ? (byte)2 : (byte)3;
                    if (!valid)
                    {
                        OmitRecord(nodes, member, new NtfsException("Directory ancestry cannot be resolved."));
                    }
                }
            }

            for (uint index = 0; index < nodes.Length; index++)
            {
                var node = nodes[index];
                if (index == ROOT_DIRECTORY || node.NameIndex == 0 || (node.Attributes & Attributes.Directory) != 0)
                {
                    continue;
                }

                var valid = IsValidParent(nodes, node.ParentNodeIndex, node.ParentSequenceNumber);
                if (_fileNameLinks.TryGetValue(index, out var links))
                {
                    foreach (var link in links)
                    {
                        valid &= IsValidParent(nodes, link.ParentNodeIndex, link.ParentSequenceNumber);
                    }
                }

                if (!valid)
                {
                    OmitRecord(nodes, index, new NtfsException("A filename parent reference is unavailable or stale."));
                }
            }
        }

        private static bool IsValidParent(Node[] nodes, uint parent, ushort sequence) =>
            parent < nodes.Length && nodes[parent].NameIndex != 0 &&
            (nodes[parent].Attributes & Attributes.Directory) != 0 &&
            nodes[parent].SequenceNumber == sequence;
    }
}
