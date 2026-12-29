# Test fixtures

The fixture generators run on Linux with ntfs-3g, FUSE, Python 3 and sudo available. They create new regular image files; they do not format host volumes. Image tests run on Windows, Linux and macOS with the .NET 10 SDK. Run commands from the repository root.

## Generate fixtures on Linux

```sh
fixture_dir=$(mktemp -d)
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir"
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir/4kn" 4096 4096 64M
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir/small-clusters" 512 512 32M
bash src/NtfsReader.Tests/Fixtures/generate.sh "$fixture_dir/large-clusters" 512 131072 128M
bash src/NtfsReader.Tests/Fixtures/generate-links.sh "$fixture_dir/links"
NTFSREADER_TEST_IMAGE="$fixture_dir/volume.ntfs" dotnet test src/NtfsReader.slnx --configuration Release --filter "TestCategory!=Scale"
```

The images cover resident and non-resident files, sector and cluster sizes, hard links, case-distinct names and compression. CI generates the fixtures once on Ubuntu and uses the same images on Windows, Linux and macOS. Tests requiring an image are skipped when the environment variable is unset.

## Run with existing fixtures

Copy or extract the entire fixture directory, including its `4kn`, `small-clusters`, `large-clusters` and `links` subdirectories. Set `NTFSREADER_TEST_IMAGE` to the baseline `volume.ntfs` file.

Linux / macOS:

```sh
NTFSREADER_TEST_IMAGE=/path/to/fixtures/volume.ntfs dotnet test src/NtfsReader.slnx --configuration Release --filter "TestCategory!=Scale"
```

Windows (PowerShell):

```powershell
$env:NTFSREADER_TEST_IMAGE = 'C:\fixtures\volume.ntfs'
dotnet test src/NtfsReader.slnx --configuration Release --filter "TestCategory!=Scale"
```

Native volume interop tests run only on Windows; the non-Windows guard test runs only on Linux and macOS. Public image tests exercise `OpenImage`, including source closure and logical root handling.

## Scale tests

```sh
scale_dir=$(mktemp -d)
bash src/NtfsReader.Tests/Fixtures/generate-scale.sh "$scale_dir" 60000
NTFSREADER_SCALE_IMAGE="$scale_dir/volume.ntfs" dotnet test src/NtfsReader.slnx --configuration Release --filter "TestCategory=Scale" --logger "console;verbosity=detailed"
```

Use `1000000` instead of `60000` for the million-file corpus. The manually dispatched NTFS scale qualification workflow also supports both sizes.

Scale fixtures are generated on Linux; the scale suite uses the corresponding volume image and independent `manifest.tsv`. Image tests do not qualify native Linux or macOS block devices or native Windows VSS reliability. Validating VSS requires a Windows volume and externally managed snapshot.
