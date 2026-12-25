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
sudo umount "$mount_dir"
sha256sum "$image"
