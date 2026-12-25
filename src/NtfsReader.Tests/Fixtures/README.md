# NTFS regression fixture

The CI fixture is a newly formatted 32 MiB NTFS image with 512-byte logical sectors and 4 KiB clusters. It contains two ordinary files written by ntfscp: resident.txt (12 bytes) and nonresident.bin (32,768 bytes). File paths and sizes are defined by the generator; ntfsls independently lists the files and sha256sum records the generated image's identity. The logical fixture contents are reproducible, but NTFS creation timestamps and volume identity may vary across runs.

CI generates the image once on Ubuntu and passes the same image to both platform test jobs. No host filesystems are mounted, no physical volumes are formatted, and the fixture is not committed to git.

To run locally, use bash generate.sh with a new output directory on Linux with ntfs-3g installed, then set NTFSREADER_TEST_IMAGE to the generated volume.ntfs and run the test project. The image tests are skipped if the variable is unset, but CI always provides it.

This baseline checks individual file lookups, file size, primary path, file type and stream size. Root enumeration and more complex NTFS layouts are separate regression cases to be added with their fixes.
