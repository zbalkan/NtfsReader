#!/usr/bin/env bash
set -euo pipefail

output_dir="${1:?Supply a new output directory}"
file_count="${2:-60000}"
case "$file_count" in
    60000) image_size=256M ;;
    1000000) image_size=3G ;;
    *) echo "Use 60000 or 1000000 files." >&2; exit 1 ;;
esac

script_dir="$(cd "$(dirname "$0")" && pwd)"
bash "$script_dir/generate.sh" "$output_dir" 512 512 "$image_size"
image="$(realpath "$output_dir/volume.ntfs")"
manifest="$(realpath "$output_dir")/manifest.tsv"
mount_dir="$(mktemp -d)"
cleanup() {
    if mountpoint -q "$mount_dir"; then
        sudo umount "$mount_dir"
    fi
    rmdir "$mount_dir"
}
trap cleanup EXIT

# Operate only on a newly generated regular image. No host disk is formatted.
test -f "$image"
sudo ntfs-3g -o rw,nosuid,nodev,noexec "$image" "$mount_dir"
sudo python3 - "$mount_dir" "$file_count" <<'PY' > "$manifest"
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
count = int(sys.argv[2])
corpus = root / "Corpus"
corpus.mkdir()
for start in range(0, count, count):
    directory = corpus / f"dir{start // 500:05d}"
    directory.mkdir()
    for i in range(start, min(start + count, count)):
        with open(directory / f"file{i:07d}.txt", "wb") as file:
            file.write(b"A" * (4096 if i % 4 == 0 else i % 31 + 1))

# The manifest is derived from mounted filesystem enumeration and stat, not
# from the NTFS reader, and includes the actual inode number for every entry.
def emit(path):
    info = path.stat()
    directory = path.is_dir()
    name = "C:\\" + str(path.relative_to(root)).replace("/", "\\")
    print(f"{name}\t{info.st_ino}\t{int(directory)}\t{0 if directory else info.st_size}")

emit(corpus)
observed = 0
for parent, dirs, files in os.walk(corpus):
    for name in sorted(dirs):
        emit(pathlib.Path(parent) / name)
    for name in sorted(files):
        emit(pathlib.Path(parent) / name)
        observed += 1
assert observed == count, (observed, count)
PY
sudo umount "$mount_dir"
wc -l "$manifest"
sha256sum "$image" "$manifest"
