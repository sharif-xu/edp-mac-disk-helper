"""Zero-compression, Windows-compatible streaming folder ZIP packer."""
from __future__ import annotations

import os
from pathlib import Path
import time
import unicodedata
import zipfile


_SKIP_NAMES = frozenset({'.DS_Store', '.localized', '.TemporaryItems', '.Trashes', '.fseventsd'})
_WIN_INVALID_CHARS = frozenset('<>:"/\\|?*')
_WIN_RESERVED_STEMS = frozenset({
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
})
_ZIP_UTF8_FLAG = 0x800
_ZIP64_THRESHOLD = 0xFFFFFFFF - (64 * 1024)
_CHUNK_SIZE = 1024 * 1024


def _should_skip_name(name: str) -> bool:
    return (
        name in _SKIP_NAMES
        or name.startswith('._')
        or name.startswith('.Spotlight-')
        or name.startswith('.trashes')
    )


def _validate_component(comp: str) -> str:
    nfc = unicodedata.normalize('NFC', comp)
    if not nfc or nfc in ('.', '..'):
        raise ValueError(f'非法文件名或路径穿越：{comp}')
    if any(ord(ch) < 32 or ch in _WIN_INVALID_CHARS for ch in nfc):
        raise ValueError(f'文件名包含 Windows 不支持的字符：{nfc}')
    if nfc.endswith((' ', '.')):
        raise ValueError(f'文件名不能以空格或点结尾（Windows 不兼容）：{nfc}')
    stem = nfc.split('.', 1)[0].upper()
    if stem in _WIN_RESERVED_STEMS:
        raise ValueError(f'文件名使用了 Windows 保留名称：{nfc}')
    return nfc


def _clamp_zip_time(ts: float) -> tuple[int, int, int, int, int, int]:
    lt = time.localtime(ts)
    if lt.tm_year < 1980:
        return (1980, 1, 1, 0, 0, 0)
    if lt.tm_year > 2107:
        return (2107, 12, 31, 23, 59, 58)
    return lt[:6]


def _set_utf8_flags_in_zip(archive_path: Path) -> None:
    """Ensure every local file header and central directory header has bit 11 (0x800) set."""
    import struct
    with archive_path.open('r+b') as f:
        data = f.read()
        # Scan central directory via End of Central Directory (EOCD)
        eocd_pos = data.rfind(b'PK\x05\x06')
        if eocd_pos < 0:
            return
        cd_offset = struct.unpack_from('<I', data, eocd_pos + 16)[0]
        cd_size = struct.unpack_from('<I', data, eocd_pos + 12)[0]
        pos = cd_offset
        end = min(len(data), cd_offset + cd_size)
        while pos + 46 <= end and data[pos:pos + 4] == b'PK\x01\x02':
            flags = struct.unpack_from('<H', data, pos + 8)[0]
            if not (flags & _ZIP_UTF8_FLAG):
                f.seek(pos + 8)
                f.write(struct.pack('<H', flags | _ZIP_UTF8_FLAG))
            lh_off = struct.unpack_from('<I', data, pos + 42)[0]
            if lh_off + 30 <= len(data) and data[lh_off:lh_off + 4] == b'PK\x03\x04':
                lflags = struct.unpack_from('<H', data, lh_off + 6)[0]
                if not (lflags & _ZIP_UTF8_FLAG):
                    f.seek(lh_off + 6)
                    f.write(struct.pack('<H', lflags | _ZIP_UTF8_FLAG))
            fn_len, ex_len, cm_len = struct.unpack_from('<HHH', data, pos + 28)
            pos += 46 + fn_len + ex_len + cm_len


def _check_cancel(cancel_event) -> None:
    if cancel_event is not None and cancel_event.is_set():
        from transactions import OperationCancelled
        raise OperationCancelled('操作已取消，U 盘未被修改。')


def pack_folder(source: Path, archive: Path, *, cancel_event=None, progress=None) -> dict:
    """Pack `source` directory into `archive` using ZIP_STORED with UTF-8 flags."""
    src_path = Path(source)
    if src_path.is_symlink() or not src_path.is_dir():
        raise ValueError('请选择普通文件夹，不支持符号链接。')
    src_resolved = src_path.resolve(strict=True)
    root_name = _validate_component(src_path.name)

    entries: list[tuple[str, Path | None, int]] = []  # (arcname, host_path_or_None_for_dir, size)
    seen_casefold: set[str] = set()
    skipped = 0
    total_raw_bytes = 0
    file_count = 0
    dir_count = 0

    def _register_arcname(arcname: str) -> None:
        key = arcname.rstrip('/').casefold()
        if key in seen_casefold:
            raise ValueError(f'压缩包内存在大小写或编码冲突的路径：{arcname}')
        seen_casefold.add(key)

    _register_arcname(root_name + '/')
    entries.append((root_name + '/', None, 0))
    dir_count += 1

    stack: list[tuple[Path, str]] = [(src_resolved, root_name)]
    while stack:
        _check_cancel(cancel_event)
        cur_dir, cur_rel = stack.pop()
        try:
            children = sorted(os.scandir(cur_dir), key=lambda e: e.name.casefold())
        except OSError as exc:
            raise OSError(f'无法读取文件夹 {cur_dir}：{exc}') from exc

        for de in children:
            _check_cancel(cancel_event)
            if _should_skip_name(de.name):
                skipped += 1
                continue
            try:
                if de.is_symlink():
                    skipped += 1
                    continue
                is_dir = de.is_dir(follow_symlinks=False)
                is_file = de.is_file(follow_symlinks=False)
            except OSError:
                skipped += 1
                continue

            comp = _validate_component(de.name)
            rel_path = f'{cur_rel}/{comp}'
            if is_dir:
                arc_dir = rel_path + '/'
                _register_arcname(arc_dir)
                entries.append((arc_dir, None, 0))
                dir_count += 1
                stack.append((Path(de.path), rel_path))
            elif is_file:
                _register_arcname(rel_path)
                sz = de.stat(follow_symlinks=False).st_size
                entries.append((rel_path, Path(de.path), sz))
                total_raw_bytes += sz
                file_count += 1

    archive_path = Path(archive)
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    written_bytes = 0
    last_emit = 0.0
    if progress is not None:
        progress({'phase': 'pack_zip', 'bytes': 0, 'total_bytes': max(1, total_raw_bytes), 'name': root_name})

    with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_STORED, allowZip64=True) as zf:
        for arcname, host_file, sz in entries:
            _check_cancel(cancel_event)
            if host_file is None:
                zi = zipfile.ZipInfo(arcname, date_time=time.localtime()[:6])
                zi.flag_bits |= _ZIP_UTF8_FLAG
                zi.external_attr = (0o755 << 16) | 0x10
                zf.writestr(zi, b'')
                continue

            st = host_file.stat()
            zi = zipfile.ZipInfo(arcname, date_time=_clamp_zip_time(st.st_mtime))
            zi.compress_type = zipfile.ZIP_STORED
            zi.flag_bits |= _ZIP_UTF8_FLAG
            zi.file_size = sz
            zi.external_attr = 0o644 << 16
            force_zip64 = sz >= _ZIP64_THRESHOLD
            o_flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
            fd = os.open(host_file, o_flags)
            try:
                import stat as _stat
                if not _stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError(f'仅支持普通文件，不支持符号链接或特殊文件：{host_file.name}')
                with os.fdopen(fd, 'rb') as src, zf.open(zi, 'w', force_zip64=force_zip64) as dst:
                    while True:
                        _check_cancel(cancel_event)
                        buf = src.read(_CHUNK_SIZE)
                        if not buf:
                            break
                        dst.write(buf)
                        written_bytes += len(buf)
                        if progress is not None:
                            now = time.monotonic()
                            if now - last_emit >= 0.1 or written_bytes >= total_raw_bytes:
                                last_emit = now
                                progress({
                                    'phase': 'pack_zip',
                                    'bytes': written_bytes,
                                    'total_bytes': max(1, total_raw_bytes),
                                    'name': root_name,
                                })
            except BaseException:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise

    _set_utf8_flags_in_zip(archive_path)
    final_size = archive_path.stat().st_size
    if progress is not None:
        progress({'phase': 'pack_zip', 'bytes': max(1, total_raw_bytes), 'total_bytes': max(1, total_raw_bytes), 'name': root_name})
    return {'size': final_size, 'files': file_count, 'dirs': dir_count, 'skipped': skipped}
