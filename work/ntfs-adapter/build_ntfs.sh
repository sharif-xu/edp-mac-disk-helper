#!/bin/sh
set -eu
task_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src_dir="$task_dir/../ntfs-3g-2026.9.28"
if [ ! -f "$src_dir/libntfs-3g/.libs/libntfs-3g.a" ]; then
    build_dir="$task_dir/ntfs-build"
    mkdir -p "$build_dir"
    tar -xzf "$task_dir/ntfs-3g-2026.9.28.tar.gz" -C "$build_dir"
    src_dir="$build_dir/ntfs-3g-2026.9.28"
    cd "$src_dir"
    ./autogen.sh
    ./configure --disable-ntfs-3g --disable-ntfsprogs --disable-crypto --disable-ldconfig --disable-mount-helper --enable-static --disable-shared
    make -C libntfs-3g -j4
fi
cd "$src_dir"
clang -dynamiclib -Wl,-install_name,@rpath/libedp_ntfs_writer.dylib -O2 -DHAVE_CONFIG_H \
    -I. -Iinclude -Iinclude/ntfs-3g -Intfsprogs -I"$task_dir" \
    "$task_dir/ntfs_writer.c" "$task_dir/edp_recover.c" \
    ntfsprogs/playlog.c ntfsprogs/utils.c \
    libntfs-3g/.libs/libntfs-3g.a -framework CoreFoundation -o "$task_dir/libedp_ntfs_writer.dylib"
