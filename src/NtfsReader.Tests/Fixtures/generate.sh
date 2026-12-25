#!/usr/bin/env bash
set -euo pipefail

output_dir="${1:?Supply the fixture output directory}"
mkdir -p "$output_dir"
image="$output_dir/volume.ntfs"
work_dir="$(mktemp -d)"
trap 'rm -rf "$work_dir"' EXIT

# Format a regular image file, never a device. No mount is required.
if [ -e "$image" ]; then
    echo "Refusing to overwrite an existing image: $image" >&2
    exit 1
fi
truncate -s 32M "$image"
mkntfs -F -Q -s 512 -c 4096 -L NtfsReaderTest "$image"
printf 'ntfs-reader\n' > "$work_dir/resident.txt"
dd if=/dev/zero of="$work_dir/nonresident.bin" bs=4096 count=8 status=none
ntfscp "$image" "$work_dir/resident.txt" /resident.txt
ntfscp "$image" "$work_dir/nonresident.bin" /nonresident.bin
ntfsls -l "$image"
sha256sum "$image"
