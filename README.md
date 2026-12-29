# NtfsReader

Read-only .NET library for enumerating files and directories on NTFS volumes directly from the Master File Table (MFT).

## Requirements

- .NET 10 (`net10.0` or a compatible target).
- Raw NTFS volume images: Windows, Linux and macOS.
- Native mounted volumes and VSS snapshots: Windows only, with permission to read the raw volume (typically Administrator privileges).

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

Supply an uncompressed raw NTFS volume image starting at the NTFS boot sector, not a whole partitioned disk or a VHD/VHDX/E01 container. Keep the image unchanged during the scan. The logical root (`C:` here) identifies paths inside the image, independently of the host filesystem. Returned paths retain NTFS/Windows separators on every platform. Native volume/device constructors remain Windows-only.

Construction scans the volume and closes the volume handle. Subsequent queries use the metadata retained in memory. `GetNodes` enumerates descendants of a drive root or directory; wildcards are not supported and the volume root is excluded.

### Filtered queries

Use the metadata predicate overload to select entries within a root without creating wrappers for rejected records:

```csharp
var images = reader.GetNodes(@"C:\Data", (name, attributes, size) =>
    (attributes & Attributes.Directory) == 0 &&
    size > 0 &&
    name?.EndsWith(".png", StringComparison.OrdinalIgnoreCase) == true);
```

The predicate receives the entry name, attributes and size in bytes. Root selection precedes filtering; rejecting a directory does not prune its descendants. This does not reduce initial MFT scan I/O. Use LINQ on the existing overload when filtering requires other node properties.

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

Live-volume scans are not point-in-time snapshots. Use an externally managed VSS snapshot when consistent volume metadata is required:

```csharp
using var reader = new NtfsReader(
    snapshotProperties.SnapshotDeviceObject,
    logicalDriveRoot: "C:");
```

Supply the device path without a trailing backslash and keep the snapshot alive until the constructor completes.

`BestEffort` is the default volume sharing mode; `DenyConcurrentWrites` is unsupported. Strict scanning is the default. To allow recoverable record omissions:

```csharp
using var reader = new NtfsReader(
    new DriveInfo(@"C:\"),
    RetrieveMode.StandardInformations,
    VolumeReadConsistency.BestEffort,
    ScanErrorMode.Tolerant);

foreach (var issue in reader.Skipped)
{
    Console.Error.WriteLine(issue);
}
```

Check `IsComplete` for detected omissions; it does not guarantee snapshot consistency. I/O and fundamental MFT failures remain fatal. The explicit error-policy constructors also accept a `CancellationToken`.

`GetNodesParallel` has been removed; use `GetNodes` instead. Use `MftBitmap` rather than the obsolete `VolumeBitmap` alias.

## Build and test

Install the .NET 10 SDK and run from the repository root:

```sh
dotnet build src/NtfsReader.slnx --configuration Release
dotnet test src/NtfsReader.slnx --configuration Release
```

CI builds and tests the image API on Windows, Linux and macOS. Opening native volumes requires Windows. See [test fixtures](src/NtfsReader.Tests/Fixtures/README.md) to run the image and scale tests locally.

See [performance measurements](PERFORMANCE.md) for benchmark results.

## Licence

[LGPL-2.1-or-later](LICENSE). Originally developed by Danny Couture (2008), based on the work of Jeroen Kessels (JkDefrag).
