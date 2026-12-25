#!/usr/bin/env bash
set -euo pipefail

output_dir="$1"
script_dir="$(cd "$(dirname "$0")" && pwd)"
bash "$script_dir/generate.sh" "$output_dir"
image="$(realpath "$output_dir/volume.ntfs")"
mount_dir="$(mktemp -d)"
cleanup() {
    if mountpoint -q "$mount_dir"; then
        sudo umount "$mount_dir"
    fi
    rmdir "$mount_dir"
}
trap cleanup EXIT

# Mount only the newly generated regular image, never a host disk.
test -f "$image"
sudo ntfs-3g -o rw,nosuid,nodev,noexec "$image" "$mount_dir"
sudo mkdir "$mount_dir/Other"
printf 'hardlink\n' | sudo tee "$mount_dir/a.txt" >/dev/null
sudo ln "$mount_dir/a.txt" "$mount_dir/b.txt"
sudo ln "$mount_dir/a.txt" "$mount_dir/Other/c.txt"
printf 'abcde' | sudo tee "$mount_dir/README" >/dev/null
printf 'abc' | sudo tee "$mount_dir/Readme" >/dev/null
sudo stat -c '%i %s %n' "$mount_dir/a.txt" "$mount_dir/b.txt" "$mount_dir/Other/c.txt" "$mount_dir/README" "$mount_dir/Readme"
test "$(sudo stat -c '%i' "$mount_dir/a.txt")" = "$(sudo stat -c '%i' "$mount_dir/b.txt")"
test "$(sudo stat -c '%i' "$mount_dir/a.txt")" = "$(sudo stat -c '%i' "$mount_dir/Other/c.txt")"
test "$(sudo stat -c '%i' "$mount_dir/README")" != "$(sudo stat -c '%i' "$mount_dir/Readme")"
# Mark a new directory compressed through the supported ntfs-3g xattr API,
# then verify the new file really uses compressed storage (not just the flag).
sudo python3 - "$mount_dir" <<'PY'
import os
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
directory = root / "Compressed"
directory.mkdir()
os.setxattr(directory, "system.ntfs_attrib_be", (0x800).to_bytes(4, "big"))
file = directory / "data.bin"
file.write_bytes(b"NTFS qualification" * 65536)
st = file.stat()
attributes = int.from_bytes(os.getxattr(file, "system.ntfs_attrib_be"), "big")
assert attributes & 0x800, attributes
assert st.st_blocks * 512 < st.st_size, (st.st_blocks, st.st_size)
print(f"Compressed file: logical={st.st_size}, allocated={st.st_blocks * 512}")
PY
sudo umount "$mount_dir"
sha256sum "$image"
