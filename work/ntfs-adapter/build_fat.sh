#!/bin/sh
set -eu
edp_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
fat_src="$edp_dir/../fatfs/source"
clang -dynamiclib -O2 -Wl,-install_name,@rpath/libedp_fat.dylib -I"$fat_src" "$edp_dir/fat_bridge.c" "$fat_src/ff.c" "$fat_src/ffunicode.c" -o "$edp_dir/libedp_fat.dylib"
