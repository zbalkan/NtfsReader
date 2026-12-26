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
            }
        }

        private enum DirectoryState : byte
        {
            Unvisited,
            Visiting,
            Valid,
            Invalid
        }

        // Resolve directory ancestry once, then validate each file's links against the resolved
        // directories. A failed ancestor cannot leave a seemingly valid descendant path.
        private void ValidateHierarchy()
        {
            if (_nodes.Length <= ROOT_DIRECTORY || _nodes[ROOT_DIRECTORY].NameIndex == 0 ||
                (_nodes[ROOT_DIRECTORY].Attributes & Attributes.Directory) == 0)
            {
                throw new NtfsException("The MFT root directory is missing.");
            }

            foreach (var links in _fileNameLinks.Values)
            {
                RemoveDosAliases(links);
            }

            var states = new DirectoryState[_nodes.Length];
            states[ROOT_DIRECTORY] = DirectoryState.Valid;
            var chain = new List<uint>();
            for (uint index = 0; index < _nodes.Length; index++)
            {
                if (states[index] != DirectoryState.Unvisited || _nodes[index].NameIndex == 0 ||
                    (_nodes[index].Attributes & Attributes.Directory) == 0)
                {
                    continue;
                }

                chain.Clear();
                var current = index;
                var valid = true;
                while (states[current] == DirectoryState.Unvisited)
                {
                    states[current] = DirectoryState.Visiting;
                    chain.Add(current);
                    var node = _nodes[current];
                    if (!IsValidParent(node.ParentNodeIndex, node.ParentSequenceNumber) ||
                        (_fileNameLinks.TryGetValue(current, out var directoryLinks) &&
                            directoryLinks.Exists(link => link.ParentNodeIndex != node.ParentNodeIndex ||
                                !IsValidParent(link.ParentNodeIndex, link.ParentSequenceNumber))))
                    {
                        valid = false;
                        break;
                    }
                    current = node.ParentNodeIndex;
                }

                valid &= states[current] == DirectoryState.Valid;
                foreach (var member in chain)
                {
                    states[member] = valid ? DirectoryState.Valid : DirectoryState.Invalid;
                    if (!valid)
                    {
                        OmitRecord(_nodes, member, new NtfsException("Directory ancestry cannot be resolved."));
                    }
                }
            }

            for (uint index = 0; index < _nodes.Length; index++)
            {
                var node = _nodes[index];
                if (index == ROOT_DIRECTORY || node.NameIndex == 0 || (node.Attributes & Attributes.Directory) != 0)
                {
                    continue;
                }

                var valid = IsValidParent(node.ParentNodeIndex, node.ParentSequenceNumber);
                if (_fileNameLinks.TryGetValue(index, out var links))
                {
                    foreach (var link in links)
                    {
                        valid &= IsValidParent(link.ParentNodeIndex, link.ParentSequenceNumber);
                    }
                }

                if (!valid)
                {
                    OmitRecord(_nodes, index, new NtfsException("A filename parent reference is unavailable or stale."));
                }
            }
        }

        private bool IsValidParent(uint parent, ushort sequence) =>
            parent < _nodes.Length && _nodes[parent].NameIndex != 0 &&
            (_nodes[parent].Attributes & Attributes.Directory) != 0 &&
            _nodes[parent].SequenceNumber == sequence;
    }
}
