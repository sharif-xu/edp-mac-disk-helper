"""NTFS operations staged in a local copy-on-write device before disk commit."""
from __future__ import annotations

import ctypes
import errno
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import tempfile
import time
import unicodedata

from dissect.ntfs import NTFS


class Overlay(io.RawIOBase):
    """High-performance flat-file + in-memory block index copy-on-write overlay."""
    block_size = 4096

    def __init__(
        self,
        source,
        size: int,
        folder,
        *,
        skip_full_base_read: bool = False,
        on_write_progress=None,
        total_bytes: int = 0,
    ):
        self.source = source
        self.size = size
        self.position = 0
        self.skip_full_base_read = bool(skip_full_base_read)
        self.on_write_progress = on_write_progress
        self.total_bytes = int(total_bytes)
        self._staged_bytes = 0
        self._last_progress_bytes = 0
        self._last_progress_time = 0.0
        self.error = None

        folder_path = Path(folder)
        self._after_path = folder_path / 'after_blocks.bin'
        self._before_path = folder_path / 'before_blocks.bin'
        self._after_fd = os.open(str(self._after_path), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        self._before_fd: int | None = None

        self._after_slots: dict[int, int] = {}
        self._next_after_slot = 0
        self._before_slots: dict[int, int] = {}
        self._next_before_slot = 0

    def seekable(self):
        return True

    def readable(self):
        return True

    def writable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=io.SEEK_SET):
        new = (
            offset if whence == io.SEEK_SET
            else self.position + offset if whence == io.SEEK_CUR
            else self.size + offset if whence == io.SEEK_END
            else -1
        )
        if new < 0:
            raise ValueError('negative seek')
        self.position = new
        return new

    def _block_len(self, number: int) -> int:
        start = number * 4096
        if start >= self.size:
            return 0
        rem = self.size - start
        return 4096 if rem >= 4096 else rem

    def _get_before_fd(self) -> int:
        if self._before_fd is None:
            self._before_fd = os.open(str(self._before_path), os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o600)
        return self._before_fd

    @staticmethod
    def _pread_exact(fd: int, length: int, offset: int) -> bytes:
        chunks = []
        remaining = length
        pos = offset
        while remaining > 0:
            part = os.pread(fd, remaining, pos)
            if not part:
                raise OSError('short staged block read')
            chunks.append(part)
            pos += len(part)
            remaining -= len(part)
        return chunks[0] if len(chunks) == 1 else b''.join(chunks)

    @staticmethod
    def _pwrite_all(fd: int, data, offset: int) -> None:
        mv = memoryview(data)
        pos = offset
        while mv:
            written = os.pwrite(fd, mv, pos)
            if written <= 0:
                raise OSError('short staged block write')
            pos += written
            mv = mv[written:]

    def _read_source_exact(self, offset: int, length: int) -> bytes:
        self.source.seek(offset)
        chunks = []
        remaining = length
        while remaining > 0:
            part = self.source.read(remaining)
            if not part:
                raise OSError('short original read')
            chunks.append(part)
            remaining -= len(part)
        return chunks[0] if len(chunks) == 1 else b''.join(chunks)

    def _base(self, number: int) -> bytes:
        start = number * 4096
        blen = min(4096, self.size - start)
        if blen <= 0:
            raise OSError('short original read')
        return self._read_source_exact(start, blen)

    def _store_single_before(self, number: int, data: bytes) -> None:
        if number in self._before_slots:
            return
        fd = self._get_before_fd()
        slot = self._next_before_slot
        self._next_before_slot += 1
        buf = data if len(data) == 4096 else data + b'\x00' * (4096 - len(data))
        self._pwrite_all(fd, buf, slot * 4096)
        self._before_slots[number] = slot

    def _ensure_before_range(self, b0: int, b1: int) -> None:
        fd = self._get_before_fd()
        b = b0
        while b < b1:
            if b in self._before_slots:
                b += 1
                continue
            r_end = b + 1
            limit = min(b1, b + 512)
            while r_end < limit and r_end not in self._before_slots:
                r_end += 1
            run = r_end - b
            byte_start = b * 4096
            byte_end = min(self.size, r_end * 4096)
            base_data = self._read_source_exact(byte_start, byte_end - byte_start)
            if len(base_data) < run * 4096:
                base_data = base_data + b'\x00' * (run * 4096 - len(base_data))
            s0 = self._next_before_slot
            self._next_before_slot += run
            self._pwrite_all(fd, base_data, s0 * 4096)
            for k in range(run):
                self._before_slots[b + k] = s0 + k
            b = r_end

    def _write_full_blocks(self, number: int, n_blocks: int, mv: memoryview) -> None:
        i = 0
        while i < n_blocks:
            b = number + i
            if b in self._after_slots:
                s0 = self._after_slots[b]
                run = 1
                while i + run < n_blocks and self._after_slots.get(b + run) == s0 + run:
                    run += 1
                self._pwrite_all(self._after_fd, mv[i * 4096:(i + run) * 4096], s0 * 4096)
                i += run
            else:
                run = 1
                while i + run < n_blocks and (b + run) not in self._after_slots:
                    run += 1
                s0 = self._next_after_slot
                self._next_after_slot += run
                self._pwrite_all(self._after_fd, mv[i * 4096:(i + run) * 4096], s0 * 4096)
                for k in range(run):
                    self._after_slots[b + k] = s0 + k
                i += run

    def _store_single_after(self, number: int, block_bytes: bytes) -> None:
        buf = block_bytes if len(block_bytes) == 4096 else block_bytes + b'\x00' * (4096 - len(block_bytes))
        slot = self._after_slots.get(number)
        if slot is None:
            slot = self._next_after_slot
            self._next_after_slot += 1
            self._after_slots[number] = slot
        self._pwrite_all(self._after_fd, buf, slot * 4096)

    def _record_progress(self, count: int) -> None:
        self._staged_bytes += count
        cb = self.on_write_progress
        if cb is None:
            return
        if self._staged_bytes - self._last_progress_bytes >= 262144:
            now = time.monotonic()
            if now - self._last_progress_time >= 0.064:
                self._last_progress_time = now
                self._last_progress_bytes = self._staged_bytes
                reported = min(self._staged_bytes, self.total_bytes) if self.total_bytes > 0 else self._staged_bytes
                cb(reported, self.total_bytes)

    def read(self, size=-1):
        if size < 0:
            raise ValueError('unbounded reads disabled')
        size = min(size, max(0, self.size - self.position))
        if size == 0:
            return b''
        result = []
        while size > 0:
            number, within = divmod(self.position, 4096)
            if number in self._after_slots:
                first_slot = self._after_slots[number]
                max_blocks = (within + size + 4095) // 4096
                run_blocks = 1
                while run_blocks < max_blocks:
                    nxt = number + run_blocks
                    if nxt * 4096 >= self.size:
                        break
                    if self._after_slots.get(nxt) != first_slot + run_blocks:
                        break
                    run_blocks += 1
                raw_end = min(self.size, (number + run_blocks) * 4096)
                raw_len = raw_end - number * 4096
                chunk = self._pread_exact(self._after_fd, raw_len, first_slot * 4096)
                part = chunk[within:within + size]
            else:
                max_blocks = (within + size + 4095) // 4096
                run_blocks = 1
                while run_blocks < max_blocks:
                    nxt = number + run_blocks
                    if nxt * 4096 >= self.size or nxt in self._after_slots:
                        break
                    run_blocks += 1
                src_start = number * 4096 + within
                src_end = min(self.size, (number + run_blocks) * 4096)
                part = self._read_source_exact(src_start, min(size, src_end - src_start))
            if not part:
                raise OSError('short staged read')
            result.append(part)
            self.position += len(part)
            size -= len(part)
        return result[0] if len(result) == 1 else b''.join(result)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        n = len(data)
        buffer[:n] = data
        return n

    def write(self, data):
        mv = memoryview(data)
        count = len(mv)
        if self.position < 0 or self.position > self.size or count > self.size - self.position:
            raise OSError('write outside partition')
        if count == 0:
            return 0
        while mv:
            number, within = divmod(self.position, 4096)
            blen = self._block_len(number)
            if within == 0 and len(mv) >= 4096 and blen == 4096:
                max_full = (self.size - self.position) // 4096
                n_blocks = min(len(mv) // 4096, max_full)
                if n_blocks >= 1:
                    if not self.skip_full_base_read:
                        self._ensure_before_range(number, number + n_blocks)
                    n_bytes = n_blocks * 4096
                    self._write_full_blocks(number, n_blocks, mv[:n_bytes])
                    self.position += n_bytes
                    mv = mv[n_bytes:]
                    self._record_progress(n_bytes)
                    continue

            part = min(len(mv), blen - within)
            if within == 0 and part == blen:
                if not self.skip_full_base_read and number not in self._before_slots:
                    self._store_single_before(number, self._base(number))
                block_bytes = bytes(mv[:part])
            else:
                if number in self._after_slots:
                    current = self._pread_exact(self._after_fd, blen, self._after_slots[number] * 4096)
                    if not self.skip_full_base_read and number not in self._before_slots:
                        self._store_single_before(number, self._base(number))
                else:
                    current = self._base(number)
                    self._store_single_before(number, current)
                buf = bytearray(current)
                buf[within:within + part] = mv[:part]
                block_bytes = bytes(buf)
            self._store_single_after(number, block_bytes)
            self.position += part
            mv = mv[part:]
            self._record_progress(part)
        return count

    def flush(self):
        pass

    @property
    def after_path(self) -> str:
        return str(self._after_path)

    def iter_after_spans(self):
        """Yield (block_num, valid_len, after_slot) for changed blocks without copying payload bytes."""
        sorted_nums = sorted(self._after_slots)
        n_total = len(sorted_nums)
        idx = 0
        while idx < n_total:
            b0 = sorted_nums[idx]
            s0 = self._after_slots[b0]
            run = 1
            while idx + run < n_total and run < 512:
                b_next = sorted_nums[idx + run]
                if b_next != b0 + run or self._after_slots[b_next] != s0 + run:
                    break
                run += 1
            raw_end = min(self.size, (b0 + run) * 4096)
            has_before = any((b0 + k) in self._before_slots for k in range(run))
            buf = memoryview(self._pread_exact(self._after_fd, raw_end - b0 * 4096, s0 * 4096)) if has_before else None
            for k in range(run):
                b = b0 + k
                blen = self._block_len(b)
                if b in self._before_slots:
                    after_block = bytes(buf[k * 4096:k * 4096 + blen])
                    before_block = self._pread_exact(self._before_fd, blen, self._before_slots[b] * 4096)
                    if before_block == after_block:
                        continue
                yield b, blen, s0 + k
            idx += run

    def changes_after(self):
        sorted_nums = sorted(self._after_slots)
        n_total = len(sorted_nums)
        idx = 0
        while idx < n_total:
            b0 = sorted_nums[idx]
            s0 = self._after_slots[b0]
            run = 1
            while idx + run < n_total and run < 512:
                b_next = sorted_nums[idx + run]
                if b_next != b0 + run or self._after_slots[b_next] != s0 + run:
                    break
                run += 1
            raw_end = min(self.size, (b0 + run) * 4096)
            buf = memoryview(self._pread_exact(self._after_fd, raw_end - b0 * 4096, s0 * 4096))
            for k in range(run):
                b = b0 + k
                blen = self._block_len(b)
                after_block = bytes(buf[k * 4096:k * 4096 + blen])
                if b in self._before_slots:
                    before_block = self._pread_exact(self._before_fd, blen, self._before_slots[b] * 4096)
                    if before_block == after_block:
                        continue
                yield b, after_block
            idx += run

    def changes(self):
        sorted_nums = sorted(self._after_slots)
        n_total = len(sorted_nums)
        idx = 0
        while idx < n_total:
            b0 = sorted_nums[idx]
            s0 = self._after_slots[b0]
            run = 1
            while idx + run < n_total and run < 256:
                b_next = sorted_nums[idx + run]
                if b_next != b0 + run or self._after_slots[b_next] != s0 + run:
                    break
                run += 1
            raw_end = min(self.size, (b0 + run) * 4096)
            after_buf = memoryview(self._pread_exact(self._after_fd, raw_end - b0 * 4096, s0 * 4096))

            # Batch-read before slots if consecutive as well
            before_buf = None
            if b0 in self._before_slots and self._before_fd is not None:
                bs0 = self._before_slots[b0]
                if all(self._before_slots.get(b0 + k) == bs0 + k for k in range(run)):
                    before_buf = memoryview(self._pread_exact(self._before_fd, raw_end - b0 * 4096, bs0 * 4096))

            for k in range(run):
                b = b0 + k
                blen = self._block_len(b)
                after_block = bytes(after_buf[k * 4096:k * 4096 + blen])
                if before_buf is not None:
                    before_block = bytes(before_buf[k * 4096:k * 4096 + blen])
                    if before_block == after_block:
                        continue
                    yield b, before_block, after_block
                elif b in self._before_slots:
                    before_block = self._pread_exact(self._before_fd, blen, self._before_slots[b] * 4096)
                    if before_block == after_block:
                        continue
                    yield b, before_block, after_block
                else:
                    yield b, None, after_block
            idx += run

    def change_count(self) -> int:
        if self.skip_full_base_read and not self._before_slots:
            return len(self._after_slots)
        return sum(1 for _ in self.changes_after())

    def close(self):
        if not self.closed:
            super().close()
            if getattr(self, '_after_fd', None) is not None:
                try:
                    os.close(self._after_fd)
                except OSError:
                    pass
                self._after_fd = None
            if getattr(self, '_before_fd', None) is not None:
                try:
                    os.close(self._before_fd)
                except OSError:
                    pass
                self._before_fd = None
            if hasattr(self, '_after_path'):
                self._after_path.unlink(missing_ok=True)
            if hasattr(self, '_before_path'):
                self._before_path.unlink(missing_ok=True)


CALLBACK = ctypes.CFUNCTYPE(ctypes.c_int64, ctypes.c_int64, ctypes.c_int64, ctypes.c_void_p)
_NTFS_LIB_CACHE: dict[str, ctypes.CDLL] = {}


def _load_ntfs_lib(root=None) -> ctypes.CDLL:
    root_path = Path(root) if root else Path(__file__).resolve().parent
    lib_path = str(root_path / 'libedp_ntfs_writer.dylib')
    lib = _NTFS_LIB_CACHE.get(lib_path)
    if lib is None:
        lib = ctypes.CDLL(lib_path, use_errno=True)
        lib.edp_ntfs_open.argtypes = [CALLBACK, CALLBACK, ctypes.c_int64, ctypes.c_int]
        lib.edp_ntfs_open.restype = ctypes.c_void_p
        lib.edp_ntfs_close.argtypes = [ctypes.c_void_p]
        lib.edp_ntfs_close.restype = ctypes.c_int
        lib.edp_ntfs_inspect.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        lib.edp_ntfs_inspect.restype = ctypes.c_int
        lib.edp_ntfs_statfs.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int64), ctypes.POINTER(ctypes.c_int64)]
        lib.edp_ntfs_statfs.restype = ctypes.c_int
        lib.edp_ntfs_put_hash.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
        lib.edp_ntfs_put_hash.restype = ctypes.c_int
        for name, arguments in [
            ('put', [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]),
            ('mkdir', [ctypes.c_char_p]),
            ('remove', [ctypes.c_char_p]),
            ('rename', [ctypes.c_char_p, ctypes.c_char_p]),
        ]:
            function = getattr(lib, 'edp_ntfs_' + name)
            function.argtypes = [ctypes.c_void_p] + arguments
            function.restype = ctypes.c_int
        lib.edp_ntfs_recover_replay.argtypes = [
            CALLBACK, CALLBACK, ctypes.c_int64, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int,
        ]
        lib.edp_ntfs_recover_replay.restype = ctypes.c_int
        lib.edp_ntfs_recover_reset.argtypes = [
            CALLBACK, CALLBACK, ctypes.c_int64, ctypes.c_char_p, ctypes.c_int,
        ]
        lib.edp_ntfs_recover_reset.restype = ctypes.c_int
        _NTFS_LIB_CACHE[lib_path] = lib
    return lib


class NativeWriter:
    def __init__(self, overlay, root=None, readonly=False):
        self.overlay = overlay
        self.library = _load_ntfs_lib(root)
        lib = self.library

        @CALLBACK
        def reader(offset, count, destination):
            try:
                overlay.seek(offset)
                data = overlay.read(count)
                ctypes.memmove(destination, data, len(data))
                return len(data)
            except BaseException as exc:
                overlay.error = exc
                return -1

        @CALLBACK
        def writer(offset, count, source):
            try:
                overlay.seek(offset)
                return overlay.write(ctypes.string_at(source, count))
            except BaseException as exc:
                overlay.error = exc
                return -1

        self.callbacks = (reader, writer)
        self.handle = lib.edp_ntfs_open(reader, writer, overlay.size, int(readonly))
        if not self.handle:
            self._failure('无法安全打开 NTFS 写入会话')

    def _failure(self, action):
        if self.overlay.error:
            raise OSError(f'{action}：{self.overlay.error}')
        code = ctypes.get_errno()
        if code == errno.EEXIST:
            raise FileExistsError('目标名称已存在，请改用其他名称，或使用“替换所选文件”。')
        if code == errno.ENOTEMPTY:
            raise OSError('文件夹不为空，请先清空后再删除。')
        if code == errno.ENOSPC:
            raise OSError('U 盘可用空间不足，本次修改未写入。')
        if code in (errno.EOPNOTSUPP, errno.EPERM):
            raise OSError(f'{action}：文件系统未正常关闭、处于休眠状态或操作不受支持。请先在 Windows 安全弹出 U 盘。')
        raise OSError(code, f'{action}：{os.strerror(code)}')

    def call(self, operation, *arguments):
        converted = [os.fsencode(a) if isinstance(a, (str, Path)) else a for a in arguments]
        if getattr(self.library, 'edp_ntfs_' + operation)(self.handle, *converted):
            self._failure('NTFS ' + operation + ' 失败')

    def close(self):
        if self.handle:
            handle, self.handle = self.handle, None
            if self.library.edp_ntfs_close(handle):
                self._failure('NTFS 元数据保存失败')

    def inspect(self):
        values = (ctypes.c_int * 6)()
        if self.library.edp_ntfs_inspect(self.handle, values):
            self._failure('NTFS 状态检查失败')
        return {
            'volume_flags': values[0],
            'log_valid': bool(values[1]),
            'log_clean': bool(values[2]),
            'log_major': values[3],
            'log_minor': values[4],
            'hibernation_error': values[5],
        }

    def statfs(self):
        total = ctypes.c_int64(0)
        free = ctypes.c_int64(0)
        if self.library.edp_ntfs_statfs(self.handle, ctypes.byref(total), ctypes.byref(free)):
            self._failure('NTFS 容量查询失败')
        return {'total_bytes': int(total.value), 'free_bytes': int(free.value)}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def safe_path(path, allow_root=False):
    if not isinstance(path, str):
        raise ValueError('无效的 U 盘路径。')
    path = unicodedata.normalize('NFC', path)
    if not path.startswith('/') or '\\' in path or '\0' in path:
        raise ValueError('无效的 U 盘路径。')
    parts = path.split('/')[1:]
    if not parts or parts == ['']:
        if allow_root:
            return '/'
        raise ValueError('不能修改 U 盘根目录。')
    for name in parts:
        if not name or name in ('.', '..') or name.startswith('$') or name.casefold() == 'system volume information':
            raise ValueError('不能修改系统文件或特殊路径。')
        if any(c in name for c in '<>:"|?*') or any(ord(c) < 32 for c in name) or name.endswith((' ', '.')):
            raise ValueError('文件名包含 Windows 不支持的字符。')
        if len(name.encode('utf-16-le')) > 510:
            raise ValueError('文件名太长。')
        reserved = name.split('.')[0].upper()
        if reserved in {'CON', 'PRN', 'AUX', 'NUL', *[f'COM{i}' for i in range(1, 10)], *[f'LPT{i}' for i in range(1, 10)]}:
            raise ValueError('文件名是 Windows 保留名称。')
    return str(PurePosixPath(path))


def statfs(session):
    fs_type = getattr(session, 'filesystem', 'NTFS')
    with tempfile.TemporaryDirectory(dir=staging_root()) as folder:
        overlay = Overlay(session.volume, session.size, folder, skip_full_base_read=True)
        try:
            if fs_type == 'NTFS':
                with NativeWriter(overlay, readonly=True) as w:
                    return w.statfs()
            from fat import NativeFat
            with NativeFat(overlay, session.size, readonly=True) as f:
                return f.statfs()
        finally:
            overlay.close()


def load_ntfs_bitmap(session):
    """Load baseline NTFS $Bitmap and cluster_size for precision metadata-only backup."""
    if getattr(session, 'filesystem', 'NTFS') != 'NTFS':
        return None, 0
    try:
        ntfs = session.ntfs
        cluster_size = int(ntfs.cluster_size)
        bm_rec = ntfs.mft.get('$Bitmap')
        with bm_rec.open() as f:
            bm = f.read()
        if not bm or cluster_size <= 0:
            return None, 0
        return bm, cluster_size
    except Exception:
        return None, 0


def _put_with_hash(writer_obj, fs_type: str, path: str, source: Path, replace: bool) -> bytes:
    digest_buf = (ctypes.c_uint8 * 32)()
    path_b = os.fsencode(path)
    src_b = os.fsencode(source)
    rep_i = int(bool(replace))
    if fs_type == 'NTFS':
        rc = writer_obj.library.edp_ntfs_put_hash(writer_obj.handle, path_b, src_b, rep_i, digest_buf)
        if rc:
            writer_obj._failure('NTFS put 失败')
    else:
        writer_obj.check(writer_obj.lib.edp_fat_put_hash(path_b, src_b, rep_i, digest_buf))
    return bytes(digest_buf)


def staged_operation(session, operation, arguments, folder, event_progress=None, cancel_event=None):
    session.engine.call('check')
    fs_type = getattr(session, 'filesystem', 'NTFS')
    stream_v2 = bool(getattr(session, 'info', {}).get('stream_v2'))

    source = None
    source_size = 0
    path = None
    if operation == 'put':
        path = safe_path(arguments['path'])
        original_source = Path(arguments['source'])
        if original_source.is_symlink():
            raise ValueError('请选择普通文件，不支持符号链接。')
        source = original_source.resolve(strict=True)
        if not source.is_file():
            raise ValueError('请选择普通文件。')
        source_size = source.stat().st_size
        if fs_type in ('FAT12', 'FAT16', 'FAT32') and source_size > 0xffffffff:
            raise ValueError('FAT 单个文件最大为 4 GiB 减 1 字节，请使用 exFAT 或 NTFS。')

    def _on_stage_write(done_bytes, tot_bytes):
        if cancel_event is not None and cancel_event.is_set():
            from transactions import OperationCancelled
            raise OperationCancelled('操作已取消，U 盘未被修改。')
        if event_progress is not None:
            event_progress({'phase': 'stage', 'bytes': done_bytes, 'total_bytes': tot_bytes})

    overlay = Overlay(
        session.volume,
        session.size,
        folder,
        skip_full_base_read=stream_v2,
        on_write_progress=_on_stage_write if (operation == 'put' and event_progress is not None) else None,
        total_bytes=source_size,
    )
    try:
        if operation == 'put' and event_progress is not None:
            event_progress({'phase': 'stage', 'bytes': 0, 'total_bytes': source_size})
        with (NativeWriter(overlay) if fs_type == 'NTFS' else __import__('fat').NativeFat(overlay, session.size, readonly=False)) as writer:
            expected_sha = None
            if operation == 'put':
                expected_sha = _put_with_hash(writer, fs_type, path, source, bool(arguments.get('replace', False)))
            elif operation == 'mkdir':
                writer.call('mkdir', safe_path(arguments['path']))
            elif operation == 'remove':
                writer.call('remove', safe_path(arguments['path']))
            elif operation == 'rename':
                src_path = safe_path(arguments['path'])
                destination = safe_path(arguments['destination'])
                if destination.casefold().startswith(src_path.casefold() + '/'):
                    raise ValueError('不能将文件夹移到其自身内部。')
                writer.call('rename', src_path, destination)
            else:
                raise ValueError('不支持的写入操作。')

        overlay.on_write_progress = None
        if operation == 'put' and event_progress is not None:
            event_progress({'phase': 'stage', 'bytes': source_size, 'total_bytes': source_size})

        # Reopen independently after NTFS-3G / FatFs has flushed and closed the volume.
        overlay.seek(0)
        if fs_type == 'NTFS':
            verification = NTFS(overlay)

            def get_record(p):
                return verification.mft.get(p.replace('/', '\\'))
        else:
            from fat import FatVolume
            verification = FatVolume(overlay, session.size)
            get_record = verification.record

        if operation == 'put':
            if cancel_event is not None and cancel_event.is_set():
                from transactions import OperationCancelled
                raise OperationCancelled('操作已取消，U 盘未被修改。')
            record = get_record(path)
            if record.size() != source_size:
                raise OSError('写入前文件大小校验失败，U 盘未被修改。')
            if event_progress is not None:
                event_progress({'phase': 'verify_stage', 'bytes': source_size, 'total_bytes': source_size})
        elif operation == 'mkdir':
            if not get_record(arguments['path']).is_dir():
                raise OSError('目录校验失败。')
        elif operation == 'rename':
            get_record(arguments['destination'])
        elif operation == 'remove':
            try:
                get_record(arguments['path'])
            except FileNotFoundError:
                pass
            else:
                raise OSError('删除结果校验失败。')
        return overlay
    except BaseException:
        overlay.close()
        raise


def staging_root():
    root = Path.home() / 'Library' / 'Caches' / 'EDPNTFSReader' / 'Writes'
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    return root


def write_status(session, force: bool = False):
    if not force:
        cached = getattr(session, '_cached_write_status', None)
        if cached is not None:
            return dict(cached)
    if getattr(session, 'filesystem', 'NTFS') != 'NTFS':
        from fat import write_status as fat_status
        result = fat_status(session)
        try:
            session._cached_write_status = dict(result)
        except Exception:
            pass
        return result
    with tempfile.TemporaryDirectory(dir=staging_root()) as folder:
        overlay = Overlay(session.volume, session.size, folder, skip_full_base_read=True)
        try:
            with NativeWriter(overlay, readonly=True) as writer:
                health = writer.inspect()
            reason = ''
            can_recover = False
            if health['log_major'] == 2 and health['log_minor'] == 0:
                reason = 'NTFS 2.0 事务日志未刷新（Windows 快速启动或异常断电）。为防止元数据冲突保留只读，建议在 Windows 下安全弹出，或使用内置日志恢复。'
                can_recover = True
            elif not health['log_valid'] or not health['log_clean']:
                reason = 'NTFS 事务日志（$LogFile）包含未回放操作。为保护数据一致性保留只读访问，可使用内置日志恢复。'
                can_recover = True
            elif health['hibernation_error']:
                reason = 'NTFS 仍处于 Windows 休眠或快速启动状态，当前保留只读访问。'
            result = {
                'available': not bool(reason),
                'reason': reason,
                'health': health,
                'can_recover': can_recover,
            }
            try:
                session._cached_write_status = dict(result)
            except Exception:
                pass
            return result
        finally:
            overlay.close()


def native_recover_replay(overlay, root=None):
    lib = _load_ntfs_lib(root)

    @CALLBACK
    def reader(offset, count, destination):
        try:
            overlay.seek(offset)
            data = overlay.read(count)
            ctypes.memmove(destination, data, len(data))
            return len(data)
        except BaseException as exc:
            overlay.error = exc
            return -1

    @CALLBACK
    def writer(offset, count, source):
        try:
            overlay.seek(offset)
            return overlay.write(ctypes.string_at(source, count))
        except BaseException as exc:
            overlay.error = exc
            return -1

    actions = ctypes.c_int(0)
    err_buf = ctypes.create_string_buffer(512)
    res = lib.edp_ntfs_recover_replay(reader, writer, overlay.size, ctypes.byref(actions), err_buf, 512)
    if res != 0:
        err_msg = err_buf.value.decode('utf-8', errors='replace') or '未知日志回放错误'
        if overlay.error:
            raise OSError(f'日志回放 I/O 错误：{overlay.error}')
        raise OSError(f'NTFS 日志重放失败：{err_msg}')
    return actions.value


def native_recover_reset(overlay, root=None):
    lib = _load_ntfs_lib(root)

    @CALLBACK
    def reader(offset, count, destination):
        try:
            overlay.seek(offset)
            data = overlay.read(count)
            ctypes.memmove(destination, data, len(data))
            return len(data)
        except BaseException as exc:
            overlay.error = exc
            return -1

    @CALLBACK
    def writer(offset, count, source):
        try:
            overlay.seek(offset)
            return overlay.write(ctypes.string_at(source, count))
        except BaseException as exc:
            overlay.error = exc
            return -1

    err_buf = ctypes.create_string_buffer(512)
    res = lib.edp_ntfs_recover_reset(reader, writer, overlay.size, err_buf, 512)
    if res != 0:
        err_msg = err_buf.value.decode('utf-8', errors='replace') or '未知日志重置错误'
        if overlay.error:
            raise OSError(f'日志重置 I/O 错误：{overlay.error}')
        raise OSError(f'NTFS 日志重置失败：{err_msg}')
    return True


def recover_ntfs_journal(session, mode='replay', confirm_lossy=False, progress=None):
    from transactions import commit, disk_lock
    if getattr(session, 'filesystem', 'NTFS') != 'NTFS':
        raise OSError('仅 NTFS 文件系统支持日志恢复。')
    if mode == 'reset' and not confirm_lossy:
        raise ValueError('有损重置日志会丢弃未提交的事务，必须显式确认。')

    with session.lock:
        with disk_lock(session.info['fingerprint']):
            with tempfile.TemporaryDirectory(dir=staging_root()) as folder:
                overlay = Overlay(session.volume, session.size, folder, skip_full_base_read=False)
                try:
                    if mode == 'replay':
                        actions = native_recover_replay(overlay)
                    elif mode == 'reset':
                        native_recover_reset(overlay)
                        actions = 0
                    else:
                        raise ValueError(f'未知恢复模式：{mode}')

                    if overlay.change_count() == 0:
                        return {'actions': actions, 'changes': 0, 'committed': False, 'message': '日志已是干净状态，无须修改。'}

                    operation = 'journal_replay' if mode == 'replay' else 'journal_lossy_reset'
                    commit_result = commit(session.engine, session.info, overlay, operation, progress)
                    commit_result['actions'] = actions
                    commit_result['mode'] = mode
                    return commit_result
                finally:
                    try:
                        session._cached_write_status = None
                    except Exception:
                        pass
                    overlay.close()
                    session.reload()


def _is_reparse(record) -> bool:
    deref = getattr(record, 'dereference', None)
    target = record
    if callable(deref):
        try:
            target = deref()
        except Exception:
            return True
    fn = getattr(target, 'is_reparse_point', None)
    if callable(fn):
        try:
            return bool(fn())
        except Exception:
            return True
    return False


def _is_dir_record(record) -> bool:
    fn = getattr(record, 'is_dir', None)
    if callable(fn):
        return bool(fn())
    attr = getattr(record, 'attribute', None)
    if attr is not None and hasattr(attr, 'is_dir'):
        return bool(attr.is_dir())
    return False


def _expand_recursive_deletes(session, root_paths: list[str]) -> tuple[list[str], list[str]]:
    """Expand root_paths into post-order unlink list without descending into reparse points."""
    normalized_roots: list[str] = []
    seen_roots: set[str] = set()
    for raw_p in root_paths:
        p = safe_path(raw_p, allow_root=False)
        key = p.casefold()
        if key not in seen_roots:
            seen_roots.add(key)
            normalized_roots.append(p)

    # Prune child roots already covered by an ancestor root in the same selection.
    normalized_roots.sort(key=lambda x: (x.count('/'), x.casefold()))
    top_roots: list[str] = []
    for p in normalized_roots:
        p_cf = p.casefold()
        if any(p_cf == r.casefold() or p_cf.startswith(r.casefold() + '/') for r in top_roots):
            continue
        top_roots.append(p)

    delete_plan: list[str] = []
    seen_targets: set[str] = set()

    for root in top_roots:
        rec = session.record(root)
        stack: list[tuple[str, object, bool]] = [(root, rec, False)]
        while stack:
            cur_path, cur_rec, expanded = stack.pop()
            if not expanded and _is_dir_record(cur_rec) and not _is_reparse(cur_rec):
                stack.append((cur_path, cur_rec, True))
                children = session.listdir(cur_path)
                for name in sorted(children.keys(), key=lambda n: n.casefold(), reverse=True):
                    if name in ('.', '..'):
                        continue
                    child_path = safe_path(f'{cur_path}/{name}' if cur_path != '/' else f'/{name}', allow_root=False)
                    child_rec = children[name]
                    stack.append((child_path, child_rec, False))
            else:
                cf = cur_path.casefold()
                if cf not in seen_targets:
                    seen_targets.add(cf)
                    delete_plan.append(cur_path)

    return top_roots, delete_plan


def mutate(session, operation, arguments, progress=None, *, event_progress=None, cancel_event=None):
    from transactions import EventProgress, _resolve_progress, commit, disk_lock, recover
    ep, _ = _resolve_progress(progress, event_progress)
    commit_prog = EventProgress(ep) if (event_progress is not None and progress is None) else progress

    with session.lock:
        with disk_lock(session.info['fingerprint']):
            if hasattr(session.volume, 'cancel_prefetch'):
                session.volume.cancel_prefetch()
            if recover(session.engine, session.info, event_progress=ep):
                session.reload()
                status = write_status(session, force=True)
            else:
                status = write_status(session, force=False)
            if not status['available']:
                raise OSError(status['reason'])
            with tempfile.TemporaryDirectory(dir=staging_root()) as folder:
                try:
                    overlay = staged_operation(session, operation, arguments, folder, event_progress=ep, cancel_event=cancel_event)
                except (ValueError, FileExistsError, FileNotFoundError):
                    raise
                except BaseException:
                    try:
                        session._cached_write_status = None
                    except Exception:
                        pass
                    raise

                committed_ok = False
                modified_ranges = []
                try:
                    if session.info.get('stream_v2'):
                        bm, csize = load_ntfs_bitmap(session)
                        kw = {'base_bitmap': bm, 'cluster_size': csize}
                        if cancel_event is not None:
                            kw['cancel_event'] = cancel_event
                        res = commit(session.engine, session.info, overlay, operation, commit_prog, **kw)
                    else:
                        res = commit(session.engine, session.info, overlay, operation, commit_prog)
                    committed_ok = True
                    try:
                        session._cached_space = None
                    except Exception:
                        pass
                    return res
                except BaseException:
                    try:
                        session._cached_write_status = None
                    except Exception:
                        pass
                    raise
                finally:
                    overlay.close()
                    if committed_ok and hasattr(session, 'invalidate_ranges'):
                        session.invalidate_ranges(modified_ranges)
                    session.reload()


def mutate_batch(session, items, progress=None, *, event_progress=None, cancel_event=None, recursive_delete=False):
    """Stage and commit multiple write operations in a single atomic transaction."""
    from transactions import EventProgress, OperationCancelled, _resolve_progress, commit, disk_lock, recover
    if not items:
        return {'regions': 0, 'bytes': 0}
    ep, _ = _resolve_progress(progress, event_progress)
    commit_prog = EventProgress(ep) if (event_progress is not None and progress is None) else progress

    with session.lock:
        with disk_lock(session.info['fingerprint']):
            if hasattr(session.volume, 'cancel_prefetch'):
                session.volume.cancel_prefetch()
            if recover(session.engine, session.info, event_progress=ep):
                session.reload()
                status = write_status(session, force=True)
            else:
                status = write_status(session, force=False)
            if not status['available']:
                raise OSError(status['reason'])

            session.engine.call('check')
            fs_type = getattr(session, 'filesystem', 'NTFS')
            stream_v2 = bool(getattr(session, 'info', {}).get('stream_v2'))

            prepared = []
            total_put_bytes = 0
            delete_roots: list[str] = []
            want_recursive_delete = bool(recursive_delete) or any(
                item.get('op') == 'remove' and item.get('recursive') for item in items
            )
            if want_recursive_delete and all(item.get('op') == 'remove' for item in items):
                top_roots, delete_plan = _expand_recursive_deletes(session, [item['path'] for item in items])
                delete_roots = top_roots
                for dp in delete_plan:
                    prepared.append(('remove', dp, None, 0, False))
            else:
                for item in items:
                    op = item.get('op')
                    if op == 'put':
                        p = safe_path(item['path'])
                        orig = Path(item['source'])
                        if orig.is_symlink():
                            raise ValueError('请选择普通文件，不支持符号链接。')
                        src = orig.resolve(strict=True)
                        if not src.is_file():
                            raise ValueError('请选择普通文件。')
                        sz = src.stat().st_size
                        if fs_type in ('FAT12', 'FAT16', 'FAT32') and sz > 0xffffffff:
                            raise ValueError('FAT 单个文件最大为 4 GiB 减 1 字节，请使用 exFAT 或 NTFS。')
                        total_put_bytes += sz
                        prepared.append(('put', p, src, sz, bool(item.get('replace', False))))
                    elif op == 'mkdir':
                        prepared.append(('mkdir', safe_path(item['path']), None, 0, False))
                    elif op == 'remove':
                        if item.get('recursive'):
                            top_roots, delete_plan = _expand_recursive_deletes(session, [item['path']])
                            delete_roots.extend(top_roots)
                            for dp in delete_plan:
                                prepared.append(('remove', dp, None, 0, False))
                        else:
                            prepared.append(('remove', safe_path(item['path']), None, 0, False))
                    elif op == 'rename':
                        sp = safe_path(item['path'])
                        dp = safe_path(item['destination'])
                        if dp.casefold().startswith(sp.casefold() + '/'):
                            raise ValueError('不能将文件夹移到其自身内部。')
                        prepared.append(('rename', sp, dp, 0, False))
                    else:
                        raise ValueError('不支持的写入操作。')

            if total_put_bytes > 0:
                try:
                    sp_info = session.space_info(force=False) if hasattr(session, 'space_info') else statfs(session)
                    if total_put_bytes + 4 * 1024 * 1024 > sp_info['free_bytes']:
                        raise OSError('U 盘可用空间不足，本次修改未写入。')
                except OSError:
                    raise
                except Exception:
                    pass

            with tempfile.TemporaryDirectory(dir=staging_root()) as folder:
                staged_done = 0

                proto_kw = {'protocol': 'v3'} if session.info.get('commit_stream') else {}

                def _on_stage_write(done_bytes, tot_bytes):
                    if cancel_event is not None and cancel_event.is_set():
                        raise OperationCancelled('操作已取消，U 盘未被修改。')
                    if ep is not None and total_put_bytes > 0:
                        ep({'phase': 'stage', 'bytes': min(total_put_bytes, done_bytes), 'total_bytes': total_put_bytes, **proto_kw})

                overlay = Overlay(
                    session.volume,
                    session.size,
                    folder,
                    skip_full_base_read=stream_v2,
                    on_write_progress=_on_stage_write if (total_put_bytes > 0 and ep is not None) else None,
                    total_bytes=total_put_bytes,
                )
                committed_ok = False
                modified_ranges = []
                try:
                    if total_put_bytes > 0 and ep is not None:
                        ep({'phase': 'stage', 'bytes': 0, 'total_bytes': total_put_bytes, **proto_kw})
                    put_hashes = []
                    with (NativeWriter(overlay) if fs_type == 'NTFS' else __import__('fat').NativeFat(overlay, session.size, readonly=False)) as w:
                        mkdir_ops = sorted([x for x in prepared if x[0] == 'mkdir'], key=lambda x: x[1].count('/'))
                        other_ops = [x for x in prepared if x[0] != 'mkdir']
                        for op, p, arg2, sz, rep in mkdir_ops + other_ops:
                            if cancel_event is not None and cancel_event.is_set():
                                raise OperationCancelled('操作已取消，U 盘未被修改。')
                            if op == 'put':
                                sha = _put_with_hash(w, fs_type, p, arg2, rep)
                                put_hashes.append((p, sz, sha))
                                staged_done += sz
                            elif op == 'mkdir':
                                try:
                                    w.call('mkdir', p)
                                except FileExistsError:
                                    pass
                            elif op == 'remove':
                                w.call('remove', p)
                            elif op == 'rename':
                                w.call('rename', p, arg2)
                    overlay.on_write_progress = None
                    if total_put_bytes > 0 and ep is not None:
                        ep({'phase': 'stage', 'bytes': total_put_bytes, 'total_bytes': total_put_bytes, **proto_kw})

                    overlay.seek(0)
                    if fs_type == 'NTFS':
                        verification = NTFS(overlay)
                        def get_record(p):
                            return verification.mft.get(p.replace('/', '\\'))
                    else:
                        from fat import FatVolume
                        verification = FatVolume(overlay, session.size)
                        get_record = verification.record

                    if put_hashes:
                        for p, sz, _ in put_hashes:
                            if cancel_event is not None and cancel_event.is_set():
                                raise OperationCancelled('操作已取消，U 盘未被修改。')
                            if get_record(p).size() != sz:
                                raise OSError('写入前文件大小校验失败，U 盘未被修改。')
                        if ep is not None:
                            ep({'phase': 'verify_stage', 'bytes': total_put_bytes, 'total_bytes': total_put_bytes, **proto_kw})

                    for dr in delete_roots:
                        try:
                            get_record(dr)
                        except FileNotFoundError:
                            pass
                        else:
                            raise OSError('删除结果校验失败，U 盘未被修改。')

                    if session.info.get('stream_v2'):
                        bm, csize = load_ntfs_bitmap(session)
                        kw = {'base_bitmap': bm, 'cluster_size': csize}
                        if cancel_event is not None:
                            kw['cancel_event'] = cancel_event
                        res = commit(session.engine, session.info, overlay, 'batch', commit_prog, **kw)
                    else:
                        res = commit(session.engine, session.info, overlay, 'batch', commit_prog)
                    committed_ok = True
                    try:
                        session._cached_space = None
                    except Exception:
                        pass
                    return res
                except BaseException:
                    if not committed_ok:
                        try:
                            session._cached_write_status = None
                        except Exception:
                            pass
                    raise
                finally:
                    overlay.close()
                    if committed_ok and hasattr(session, 'invalidate_ranges'):
                        session.invalidate_ranges(modified_ranges)
                    session.reload()
