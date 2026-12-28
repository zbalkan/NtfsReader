# Test fixtures

Run the following commands from the repository root on Linux with the .NET 10 SDK, ntfs-3g, FUSE, Python 3 and sudo available. The generators create new regular image files; they do not format host volumes.

## Image tests

```sh
fixture_dir=$(mktemp -d)
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir"
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir/4kn" 4096 4096 64M
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir/small-clusters" 512 512 32M
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir/large-clusters" 512 131072 128M
bash src/NtfsReader.Tests/Fixtures/generate-links.sh "$fixture_dir/links"
NTFSREADER_TEST_IMAGE="$fixture_dir/volume.ntfs" dotnet test src/NtfsReader.slnx --configuration Release --filter "TestCategory!=Scale"
```

The images cover resident and non-resident files, sector and cluster sizes, hard links, case-distinct names and compression. CI uses the same generated images on Windows and Linux. Tests requiring an image are skipped when the environment variable is unset.

## Scale tests

```sh
scale_dir=$(mktemp -d)
bash src/NtfsReader.Tests/Fixtures/generate-scale.sh "$scale_dir" 60000
NTFSREADER_SCALE_IMAGE="$scale_dir/volume.ntfs" dotnet test src/NtfsReader.slnx --configuration Release --filter "TestCategory=Scale" --logger "console;verbosity=detailed"
```

Use `1000000` instead of `60000` for the million-file corpus. The manually dispatched NTFS scale qualification workflow also supports both sizes.

Image tests do not establish native VSS reliability; validating VSS requires a Windows volume and externally managed snapshot.
