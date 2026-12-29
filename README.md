# NtfsReader

Cross-platform, read-only .NET library for enumerating files and directories on NTFS volumes directly from the Master File Table (MFT).

## Requirements

- .NET 10 (`net10.0` or a compatible target).
- Read permission for the source image, or permission to access a raw Windows volume (typically Administrator privileges).

| Source | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Raw NTFS volume image (`OpenImage`) | Yes | Yes | Yes |
| Mounted volumes, Win32 device paths and VSS snapshots | Yes | No | No |

Native volume access is Windows-only; native Linux and macOS block-device access is not supported. The same parser, metadata and query APIs are used for both supported source types.

## Usage

Reference [NtfsReader.csproj](src/NtfsReader/NtfsReader.csproj) from your application:

```sh
dotnet add MyApp.csproj reference path/to/NtfsReader/src/NtfsReader/NtfsReader.csproj
```

### Windows native volume

```csharp
using System;
using System.IO;
using System.IO.Filesystem.Ntfs;

using var reader = new NtfsReader(new DriveInfo(@"C:\"), RetrieveMode.Minimal);

foreach (INode node in reader.GetNodes(@"C:\Data"))
{
    Console.WriteLine($"{node.FullName} - {node.Size:N0} bytes");
}
```

### Raw volume image (cross-platform)

```csharp
using System;
using System.IO.Filesystem.Ntfs;

using var reader = NtfsReader.OpenImage("volume.ntfs", "C:", RetrieveMode.Minimal);
foreach (INode node in reader.GetNodes(@"C:\Data"))
{
    Console.WriteLine(node.FullName);
}
```

Supply an uncompressed raw NTFS volume image starting at the NTFS boot sector, not a whole partitioned disk or a VHD/VHDX/E01 container. Keep the image unchanged during the scan; opening it does not create a snapshot. Ordinary image files need no administrative privileges if the process has read permission. The logical root (`C:` here) identifies paths inside the image, independently of the host filesystem. Returned paths retain NTFS/Windows separators on every platform. Native volume/device constructors remain Windows-only.

Construction (including `OpenImage`) scans the source and closes it before returning, even on failure. Subsequent queries use the metadata retained in memory. `GetNodes` enumerates descendants of a drive root or directory; wildcards are not supported and the volume root is excluded.

### Filtered queries

Use the metadata predicate overload to select entries within a root without creating wrappers for rejected records:

```csharp
var images = reader.GetNodes(@"C:\Data", (name, attributes, size) =>
    (attributes & Attributes.Directory) == 0 &&
    size > 0 &&
    name?.EndsWith(".png", StringComparison.OrdinalIgnoreCase) == true);
```

The metadata predicate receives the entry name, attributes and size in bytes. Use this overload when those fields are sufficient: wrappers are created only for matching paths.

Use the node predicate overload when filtering needs other metadata, such as the MFT record number or full path:

```csharp
var nodes = reader.GetNodes(@"C:\Data", node =>
    node.NodeIndex >= 24 &&
    !node.FullName.StartsWith(@"C:\Data\Cache\", StringComparison.OrdinalIgnoreCase));
```

All three overloads preserve traversal order and distinct hard-link paths. The node predicate is called once per path; it creates a wrapper per entry but does not store rejected entries in an intermediate list. Full paths are computed lazily when accessed. It is equivalent to unfiltered enumeration followed by `Where(predicate).ToList()` for the same predicate. Filtering happens after scanning the MFT and does not reduce scan I/O or retained scan state. Rejecting a directory does not prune descendants; exclude the full path prefix explicitly. Use the single-argument overload when no filtering is required.

### Metadata

| `RetrieveMode` | Information |
| --- | --- |
| `Minimal` | Names, sizes, attributes and hierarchy |
| `StandardInformations` (default) | `Minimal` plus timestamps |
| `Streams` | Named and unnamed data streams |
| `Fragments` | Stream fragments; implies `Streams` |
| `All` | All available metadata |

Combine optional modes with the bitwise OR operator. Request only the information you need to reduce memory usage.

Use `GetNodePaths(node.NodeIndex)` for all paths to a node. `GetNodes` returns separate entries for hard links; deduplicate by `NodeIndex` when aggregating file sizes. Path queries prefer exact case and reject ambiguous case-insensitive matches.

`RawTimestamps` exposes the original FILETIME values and is null when timestamps are unavailable or not requested. Legacy timestamp properties can throw; `LastChangeTime` means last write, not MFT change. `DiskInfo` provides volume geometry, and `MftBitmap` contains MFT record allocation, not volume cluster allocation.

### Consistency and errors

On Windows, live-volume scans are not point-in-time snapshots. Use an externally managed VSS snapshot when consistent volume metadata is required:

```csharp
using var reader = new NtfsReader(
    snapshotProperties.SnapshotDeviceObject,
    logicalDriveRoot: "C:");
```

Supply the device path without a trailing backslash and keep the snapshot alive until the constructor completes.

For Windows native access, `BestEffort` is the default volume sharing mode; `DenyConcurrentWrites` is unsupported. Strict scanning is the default for all sources. To allow recoverable record omissions when reading an image:

```csharp
using var reader = NtfsReader.OpenImage(
    "volume.ntfs", "C:", RetrieveMode.StandardInformations,
    ScanErrorMode.Tolerant);

foreach (var issue in reader.Skipped)
{
    Console.Error.WriteLine(issue);
}
```

Check `IsComplete` for detected omissions; it does not guarantee snapshot consistency. I/O and fundamental MFT failures remain fatal. `OpenImage` and the explicit Windows error-policy constructors accept a `CancellationToken`. Windows native constructors throw `PlatformNotSupportedException` on other platforms.

`GetNodesParallel` has been removed; use `GetNodes` instead. Use `MftBitmap` rather than the obsolete `VolumeBitmap` alias.

## Build and test

Install the .NET 10 SDK and run from the repository root:

```sh
dotnet build src/NtfsReader.slnx --configuration Release
dotnet test src/NtfsReader.slnx --configuration Release
```

CI builds and tests the image API on Windows, Linux and macOS using the same NTFS fixtures; Windows-only volume tests run on Windows. The [cross-platform qualification](https://github.com/zbalkan/NtfsReader/actions/runs/52507846755) passed on all three platforms. See [test fixtures](src/NtfsReader.Tests/Fixtures/README.md) for running the image and scale tests locally.

See [performance measurements](PERFORMANCE.md) for benchmark results.

## Licence

[LGPL-2.1-or-later](LICENSE). Originally developed by Danny Couture (2008), based on the work of Jeroen Kessels (JkDefrag).
