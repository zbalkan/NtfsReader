# NtfsReader

NtfsReader is a read-only .NET library for enumerating files and directories on Windows NTFS volumes directly from the Master File Table (MFT). It provides file metadata, hard-link paths, timestamps, data streams, fragments and volume geometry without walking the filesystem through ordinary directory APIs.

This fork is maintained for personal projects. Evaluate its suitability before using it in production.

See [PERFORMANCE.md](PERFORMANCE.md) for historical and current benchmark results.

## Requirements

- Windows with an NTFS volume and permission to read the raw volume (typically Administrator privileges).
- A .NET 10 application targeting `net10.0-windows10.0.17763.0` or a compatible Windows target.
- For development, the .NET 10 SDK.

Live-volume scans are not point-in-time snapshots. Use a VSS snapshot when consistent volume metadata is required.

## Getting started

Reference [NtfsReader.csproj](src/NtfsReader/NtfsReader.csproj) from your application, adjusting the path to your checkout:

```xml
<ItemGroup>
  <ProjectReference Include="..\NtfsReader\src\NtfsReader\NtfsReader.csproj" />
</ItemGroup>
```

```csharp
using System;
using System.IO;
using System.IO.Filesystem.Ntfs;

using var reader = new NtfsReader(new DriveInfo(@"C:\"));

foreach (INode node in reader.GetNodes(@"C:\Data"))
{
    Console.WriteLine($"{node.FullName} - {node.Size:N0} bytes");
}
```

The reader scans the volume during construction and closes the volume handle before returning. Subsequent queries use the metadata retained in memory.

`GetNodes` returns nodes under the specified path, including descendants. Queries accept a drive root or a path below it, but not wildcards. The volume root itself is excluded.

### Filter nodes

Use the filtered overload to select entries before allocating their node wrappers. The predicate receives a lightweight, read-only view of the link and its metadata.

```csharp
foreach (INode node in reader.GetNodes(@"C:\Data", static entry =>
    !entry.Attributes.HasFlag(Attributes.Directory) &&
    entry.Size >= 1024 * 1024 &&
    entry.Name?.EndsWith(".log", StringComparison.OrdinalIgnoreCase) == true))
{
    Console.WriteLine(node.FullName);
}
```

The filter preserves enumeration order and does not prune descendants of rejected directories. Name, size, attributes, node indexes and available timestamps can be inspected without resolving full paths. Accessing `FullName` in the predicate resolves the particular link's path on demand; prefer metadata-only filtering when possible.

### Select metadata

Request only the metadata required by your application. Streams and fragments increase memory consumption.

| `RetrieveMode` | Metadata |
| --- | --- |
| `Minimal` | Names, sizes, attributes and hierarchy |
| `StandardInformations` (default) | Minimal metadata plus standard-information timestamps |
| `Streams` | File data streams |
| `Fragments` | Stream fragments; implies `Streams` |
| `All` | All available metadata |

Optional modes can be combined:

```csharp
using var reader = new NtfsReader(
    new DriveInfo(@"C:\"),
    RetrieveMode.StandardInformations | RetrieveMode.Streams);
```

Stream metadata includes unnamed and named data streams. If fragments were not requested or a stream is resident, `Fragments` is null and `FragmentCount` is zero.

### Paths and hard links

Path queries prefer exact case, fall back to case-insensitive matching when unambiguous and return no matches for ambiguous names. `GetNodes` returns a separate entry for each matching hard link, sharing the same `NodeIndex`.

Use `GetNodePaths` to obtain all paths of an MFT node, excluding redundant DOS aliases when another name exists in the same directory. Deduplicate by `NodeIndex` when aggregating logical file sizes.

```csharp
foreach (INode node in reader.GetNodes(@"C:\Data"))
{
    foreach (string path in reader.GetNodePaths(node.NodeIndex))
    {
        Console.WriteLine(path);
    }
}
```

### Timestamps and allocation

With standard information enabled, `INode.RawTimestamps` provides the four original unsigned FILETIME values: creation, last write, MFT change and last access. `RawTimestamps` is null when standard information is unavailable or not requested. The nullable UTC properties return null for values outside the .NET timestamp range; legacy `DateTime` properties throw when timestamps are unavailable or out of range. `INode.LastChangeTime` represents last write, not MFT metadata change.

`DiskInfo` exposes volume geometry, including the decoded `uint` value of `SectorsPerCluster`. `MftBitmap` returns an independent copy of the MFT record-allocation bitmap, without cluster padding. Bit `n` represents allocation of record `n`, not allocation of a volume cluster. The bitmap may include records omitted during a tolerant scan.

## Scan consistency and error handling

The default `VolumeReadConsistency.BestEffort` opens the volume for read access with normal Windows volume sharing. `DenyConcurrentWrites` is unsupported because Windows requires write sharing for volume handles; selecting it throws `NotSupportedException`.

### Read a VSS snapshot

NtfsReader does not create, manage or delete VSS snapshots. Supply the `SnapshotDeviceObject` returned by your VSS requester, without a trailing backslash:

```csharp
using var reader = new NtfsReader(
    snapshotProperties.SnapshotDeviceObject,
    logicalDriveRoot: "C:",
    retrieveMode: RetrieveMode.StandardInformations);
```

The logical drive root determines returned paths and query paths, independently of the volume device being read. Keep the snapshot alive until the constructor completes.

See Microsoft's [Requestor Access to Shadow-Copied Data](https://learn.microsoft.com/en-us/windows/win32/vss/requestor-access-to-shadow-copied-data) for the VSS requester lifecycle.

### Handle record errors

Strict scanning is the default. Tolerant scanning can omit records with uninterpretable metadata, invalid references or unresolved directory ancestry, including affected descendants. When duplicate child names are detected, the earlier record is omitted. I/O failures, MFT bootstrap or mapping failures, and a missing root directory remain fatal.

```csharp
using var reader = new NtfsReader(
    new DriveInfo(@"C:\"),
    RetrieveMode.StandardInformations,
    VolumeReadConsistency.BestEffort,
    ScanErrorMode.Tolerant);

if (!reader.IsComplete)
{
    foreach (var issue in reader.Skipped)
    {
        Console.Error.WriteLine(issue);
    }
}
```

`IsComplete` indicates whether any record omissions were detected. It does not guarantee snapshot consistency. The explicit error-policy constructors also accept a `CancellationToken`; cancellation throws `OperationCanceledException` and closes the volume.

### Compatibility

Use `GetNodes` instead of the obsolete `GetNodesParallel`, and `MftBitmap` instead of `VolumeBitmap`. The obsolete `BitmapDataAvailable` event cannot notify subscribers because scanning finishes during construction.

## Build, test and contribute

From the repository root:

```sh
dotnet restore src/NtfsReader.slnx
dotnet build src/NtfsReader.slnx --configuration Release
dotnet test src/NtfsReader.slnx --configuration Release
```

The library is in [src/NtfsReader](src/NtfsReader), and the MSTest suite is in [src/NtfsReader.Tests](src/NtfsReader.Tests). Parser tests run on Windows and Linux; tests requiring native Windows volume access run on Windows. The public volume-opening API is Windows-only.

Keep changes focused, preserve the public API, and include regression tests for behavioural changes. Benchmark changes affecting scanning, path lookup, enumeration or memory usage against the existing implementation at representative scales.

## Licence and credits

Licensed under [LGPL-2.1-or-later](LICENSE).

Originally developed by Danny Couture (copyright 2008) as the [NtfsReader project on SourceForge](https://sourceforge.net/projects/ntfsreader/), based on the work of Jeroen Kessels, author of JkDefrag.
