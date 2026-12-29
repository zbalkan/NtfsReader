using System.Runtime.InteropServices;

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

using Microsoft.Win32.SafeHandles;

namespace System.IO.Filesystem.Ntfs
{
    public partial class NtfsReader
    {
        private enum FileAccess : uint
        {
            Read = 0x80000000 // GENERIC_READ
        }

        private enum FileMode : int
        {
            Open = 3
        }

        [Flags]
        private enum FileShare : int
        {
            Read = 1,
            Write = 1 << 1,
            Delete = 1 << 2,
            All = Read | Write | Delete
        }

        [LibraryImport("kernel32", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        private static partial SafeFileHandle CreateFile(string lpFileName, FileAccess fileAccess, FileShare fileShare, IntPtr lpSecurityAttributes, FileMode fileMode, int dwFlagsAndAttributes, IntPtr hTemplateFile);

        [LibraryImport("kernel32", EntryPoint = "GetVolumeNameForVolumeMountPointW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static unsafe partial bool GetVolumeNameForVolumeMountPoint(string volumeName, char* uniqueVolumeName, uint bufferLength);

        [LibraryImport("kernel32", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static partial bool ReadFile(SafeFileHandle hFile, IntPtr lpBuffer, uint nNumberOfBytesToRead, out uint lpNumberOfBytesRead, ref NativeOverlapped lpOverlapped);

        internal static IVolumeReader OpenVolume(string volumeDevicePath, string logicalDriveRoot, VolumeReadConsistency consistency)
        {
            if (!Enum.IsDefined(consistency))
            {
                throw new ArgumentOutOfRangeException(nameof(consistency));
            }

            // Validate arguments before acquiring the handle.
            _ = NormalizeLogicalDriveRoot(logicalDriveRoot);
            var normalizedVolumeDevicePath = NormalizeVolumeDevicePath(volumeDevicePath);
            if (consistency == VolumeReadConsistency.DenyConcurrentWrites)
            {
                throw new NotSupportedException("Windows requires write sharing when opening a volume. Use a VSS snapshot for point-in-time consistency.");
            }

            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("Win32 volume access requires Windows. Use OpenImage for a raw NTFS image.");
            }

            var handle = CreateFile(normalizedVolumeDevicePath, FileAccess.Read, FileShare.All,
                IntPtr.Zero, FileMode.Open, 0, IntPtr.Zero);

            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw new IOException(
                    $"Unable to open volume device '{normalizedVolumeDevicePath}'. " +
                    $"Make sure it exists and that the process has Administrator or backup privileges. Win32 error: {error}.",
                    new System.ComponentModel.Win32Exception(error));
            }

            return new WindowsVolumeReader(handle);
        }

        private sealed class WindowsVolumeReader(SafeFileHandle handle) : IVolumeReader
        {
            public unsafe void ReadExactly(Span<byte> destination, ulong offset)
            {
                if (destination.IsEmpty)
                {
                    return;
                }

                var overlapped = new NativeOverlapped(offset);
                fixed (byte* buffer = destination)
                {
                    if (!ReadFile(handle, (IntPtr)buffer, (uint)destination.Length, out var read, ref overlapped))
                    {
                        var error = Marshal.GetLastPInvokeError();
                        throw new IOException($"Unable to read volume information. Win32 error: {error}.",
                            new System.ComponentModel.Win32Exception(error));
                    }

                    if (read != (uint)destination.Length)
                    {
                        throw new EndOfStreamException($"Expected {destination.Length} volume bytes at offset {offset}, but read {read}.");
                    }
                }
            }

            public void Dispose() => handle.Dispose();
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeOverlapped
        {
            public IntPtr privateLow;
            public IntPtr privateHigh;
            public ulong Offset;
            public IntPtr EventHandle;

            public NativeOverlapped(ulong offset)
            {
                Offset = offset;
                EventHandle = IntPtr.Zero;
                privateLow = IntPtr.Zero;
                privateHigh = IntPtr.Zero;
            }
        }
    }
}
