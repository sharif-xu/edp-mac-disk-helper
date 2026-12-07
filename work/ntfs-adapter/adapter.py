"""Read-only NTFS access through the authenticated EDP sector engine."""
from __future__ import annotations

import base64
from collections import OrderedDict
import io
import json
import os
from pathlib import Path
import selectors
import subprocess
import threading

from dissect.ntfs import NTFS


class Engine:
    def __init__(self, root: Path | None = None):
        root = Path(root) if root else Path(__file__).resolve().parent
        library = root / 'EdpEngine.dylib'
        if not library.exists():
            library = root.parent / 'reverse' / 'EdpEngine.dylib'
        self.process = subprocess.Popen(
            [str(root / 'edp-engine-server'), str(library)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        self.lock = threading.RLock()
        self.buffer = bytearray()
        self.closed = False

    def call(self, op: str, _progress=None, _timeout: float = 60, **payload):
        with self.lock:
            if self.closed:
                raise OSError('连接已关闭，请重新登录。')
            request_bytes = json.dumps({'op': op, **payload}, ensure_ascii=False).encode() + b'\n'
            self.process.stdin.write(request_bytes)
            self.process.stdin.flush()

            timed_out = threading.Event()
            timer_lock = threading.Lock()
            timer_ref: list[threading.Timer | None] = [None]

            def _on_timeout():
                timed_out.set()
                proc = self.process
                if proc is not None and proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass

            def _reset_watchdog():
                with timer_lock:
                    if timer_ref[0] is not None:
                        timer_ref[0].cancel()
                    t = threading.Timer(_timeout, _on_timeout)
                    t.daemon = True
                    t.start()
                    timer_ref[0] = t

            def _cancel_watchdog():
                with timer_lock:
                    if timer_ref[0] is not None:
                        timer_ref[0].cancel()
                        timer_ref[0] = None

            _reset_watchdog()
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(self.process.stdout, selectors.EVENT_READ)
                    poll_slice = min(0.5, max(0.05, float(_timeout)))
                    while True:
                        while b'\n' not in self.buffer:
                            if timed_out.is_set():
                                self.close()
                                raise TimeoutError('U 盘读取超时，请检查连接后重新登录。')
                            if not selector.select(poll_slice):
                                continue
                            chunk = os.read(self.process.stdout.fileno(), 1024 * 1024)
                            if not chunk:
                                self.close()
                                if timed_out.is_set():
                                    raise TimeoutError('U 盘读取超时，请检查连接后重新登录。')
                                raise OSError('U 盘连接已中断。')
                            self.buffer.extend(chunk)

                        line, _, remainder = self.buffer.partition(b'\n')
                        self.buffer = bytearray(remainder)
                        if not line.strip():
                            continue
                        # Reset idle watchdog on every line received so multi-GB streaming
                        # operations never time out while making progress.
                        _reset_watchdog()
                        response = json.loads(line)
                        if response.get('progress') is True:
                            if _progress is not None:
                                _progress(response)
                                _reset_watchdog()
                            continue
                        if 'ok' in response:
                            _cancel_watchdog()
                            blen = int(response.get('binary_length') or 0)
                            if blen > 0:
                                while len(self.buffer) < blen:
                                    if timed_out.is_set():
                                        self.close()
                                        raise TimeoutError('U 盘读取超时，请检查连接后重新登录。')
                                    if not selector.select(poll_slice):
                                        continue
                                    chunk = os.read(self.process.stdout.fileno(), min(1024 * 1024, blen - len(self.buffer) + 65536))
                                    if not chunk:
                                        self.close()
                                        if timed_out.is_set():
                                            raise TimeoutError('U 盘读取超时，请检查连接后重新登录。')
                                        raise OSError('U 盘连接已中断。')
                                    self.buffer.extend(chunk)
                                    _reset_watchdog()
                                response['raw_bytes'] = bytes(self.buffer[:blen])
                                del self.buffer[:blen]
                            if not response.get('ok'):
                                raise OSError(response.get('error', '无法读取 U 盘。'))
                            return response
            finally:
                _cancel_watchdog()

    def unlock(self, disk: str, password: str, kind: int = 2):
        return self.call('unlock', disk=disk, password=password, kind=kind)

    def read(self, offset: int, count: int):
        return base64.b64decode(self.call('read', offset=offset, count=count)['data'], validate=True)

    def read_bin(self, offset: int, count: int) -> bytes:
        res = self.call('read_bin', offset=offset, count=count)
        raw = res.get('raw_bytes')
        if raw is not None:
            return raw
        return base64.b64decode(res['data'], validate=True)

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            try:
                self.process.stdin.close()
            except OSError:
                pass
            try:
                self.process.wait(3)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(2)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
            try:
                self.process.stdout.close()
            except OSError:
                pass


class EncryptedVolume(io.RawIOBase):
    def __init__(self, engine: Engine, size: int, *, use_read_bin: bool = False):
        self.engine, self.size, self.position = engine, size, 0
        self.use_read_bin = bool(use_read_bin)
        # Adaptive block cache: 64 KiB for random metadata reads, 2 MiB + 1-slot prefetch for sequential reads.
        self.small_block_size = 64 * 1024
        self.max_small_blocks = 128
        self.seq_block_size = 2 * 1024 * 1024
        self.max_seq_blocks = 16
        self.block_size = self.seq_block_size
        self.cache: OrderedDict[int, bytes] = OrderedDict()
        self.small_cache: OrderedDict[int, bytes] = OrderedDict()
        self.lock = threading.RLock()
        self._last_small_block = -2
        self._seq_streak = 0
        self._seq_mode = False
        self._prefetch_lock = threading.Lock()
        self._prefetch_block: int | None = None
        self._prefetch_done = threading.Event()
        self._prefetch_done.set()
        self._prefetch_data: bytes | None = None
        self._prefetch_err: BaseException | None = None

    def readable(self):
        return True

    def seekable(self):
        return True

    def writable(self):
        return False

    def seek(self, offset, whence=io.SEEK_SET):
        with self.lock:
            position = (
                offset if whence == io.SEEK_SET
                else self.position + offset if whence == io.SEEK_CUR
                else self.size + offset if whence == io.SEEK_END
                else -1
            )
            if position < 0:
                raise ValueError('invalid seek')
            self.position = position
            return position

    def tell(self):
        return self.position

    def cancel_prefetch(self):
        with self._prefetch_lock:
            done_ev = self._prefetch_done
        done_ev.wait()
        with self._prefetch_lock:
            self._prefetch_block = None
            self._prefetch_data = None
            self._prefetch_err = None

    def _raw_read(self, start: int, length: int) -> bytes:
        if self.use_read_bin and hasattr(self.engine, 'read_bin'):
            return self.engine.read_bin(start, length)
        return self.engine.read(start, length)

    def _start_prefetch(self, seq_block: int):
        start = seq_block * self.seq_block_size
        if start >= self.size:
            return
        length = min(self.seq_block_size, self.size - start)
        with self._prefetch_lock:
            if not self._prefetch_done.is_set() or seq_block in self.cache:
                return
            self._prefetch_block = seq_block
            self._prefetch_data = None
            self._prefetch_err = None
            self._prefetch_done.clear()

        def _worker():
            try:
                data = self._raw_read(start, length)
                with self._prefetch_lock:
                    self._prefetch_data = data
            except BaseException as exc:
                with self._prefetch_lock:
                    self._prefetch_err = exc
            finally:
                self._prefetch_done.set()

        threading.Thread(target=_worker, daemon=True, name='edp-seq-prefetch').start()

    def invalidate_ranges(self, ranges):
        self.cancel_prefetch()
        with self.lock:
            if not self.cache and not self.small_cache:
                return
            for item in ranges:
                if isinstance(item, dict):
                    offset, count = item['offset'], item['count']
                else:
                    offset, count = item
                if count <= 0:
                    continue
                for bs, cdict in ((self.seq_block_size, self.cache), (self.small_block_size, self.small_cache)):
                    if not cdict:
                        continue
                    first_block = offset // bs
                    last_block = (offset + count - 1) // bs
                    for b in range(first_block, last_block + 1):
                        cdict.pop(b, None)

    def read(self, count=-1):
        with self.lock:
            if count < 0:
                raise ValueError('unbounded volume reads are disabled')
            count = min(count, max(0, self.size - self.position))
            chunks = []
            while count:
                if count >= 256 * 1024:
                    self._seq_mode = True
                if not self._seq_mode:
                    sblock = self.position // self.small_block_size
                    if sblock == self._last_small_block + 1:
                        self._seq_streak += 1
                        if self._seq_streak >= 2:
                            self._seq_mode = True
                    else:
                        self._seq_streak = 0
                    self._last_small_block = sblock

                if self._seq_mode:
                    block = self.position // self.seq_block_size
                    if block not in self.cache:
                        prefetched = None
                        with self._prefetch_lock:
                            is_match = (self._prefetch_block == block)
                            done_ev = self._prefetch_done
                        if is_match:
                            done_ev.wait()
                            with self._prefetch_lock:
                                if self._prefetch_block == block and self._prefetch_err is None and self._prefetch_data is not None:
                                    prefetched = self._prefetch_data
                                self._prefetch_block = None
                                self._prefetch_data = None
                                self._prefetch_err = None
                        if prefetched is not None:
                            data = prefetched
                        else:
                            start = block * self.seq_block_size
                            data = self._raw_read(start, min(self.seq_block_size, self.size - start))
                        self.cache[block] = data
                        if len(self.cache) > self.max_seq_blocks:
                            self.cache.popitem(last=False)
                    self.cache.move_to_end(block)
                    data = self.cache[block]
                    within = self.position % self.seq_block_size
                    chunk = data[within:within + count]
                    if not chunk:
                        raise OSError('short read')
                    chunks.append(chunk)
                    self.position += len(chunk)
                    count -= len(chunk)
                    if self.use_read_bin and (block + 1) * self.seq_block_size < self.size:
                        self._start_prefetch(block + 1)
                else:
                    sblock = self.position // self.small_block_size
                    if sblock not in self.small_cache:
                        start = sblock * self.small_block_size
                        data = self._raw_read(start, min(self.small_block_size, self.size - start))
                        self.small_cache[sblock] = data
                        if len(self.small_cache) > self.max_small_blocks:
                            self.small_cache.popitem(last=False)
                    self.small_cache.move_to_end(sblock)
                    data = self.small_cache[sblock]
                    within = self.position % self.small_block_size
                    chunk = data[within:within + count]
                    if not chunk:
                        raise OSError('short read')
                    chunks.append(chunk)
                    self.position += len(chunk)
                    count -= len(chunk)
            return chunks[0] if len(chunks) == 1 else b''.join(chunks)

    def readinto(self, buffer):
        data = self.read(len(buffer))
        buffer[:len(data)] = data
        return len(data)


class Session:
    def __init__(self, disk, password, kind=2, directory=None, progress=None, *, root=None):
        effective_root = directory if directory is not None else root
        self.engine = Engine(effective_root)
        self.lock = threading.RLock()
        self.cancel_event = threading.Event()
        self._cached_write_status = None
        self._cached_space = None
        try:
            info = self.engine.unlock(disk, password, kind)
            self.info = info
            from transactions import recover
            self.recovered_transactions = recover(self.engine, info, event_progress=progress)
            self.volume = EncryptedVolume(self.engine, info['size'], use_read_bin=bool(info.get('read_bin')))
            self.size = info['size']
            self.filesystem = info['filesystem']
            self.reload()
        except BaseException:
            self.engine.close()
            raise

    def space_info(self, force: bool = False):
        with self.lock:
            if not force and self._cached_space is not None:
                return dict(self._cached_space)
            from writer import statfs
            res = statfs(self)
            self._cached_space = dict(res)
            return res

    def record(self, path):
        if self.filesystem != 'NTFS':
            return self.fat.record(path)
        return self.ntfs.mft.get(path.replace('/', '\\'))

    def invalidate_ranges(self, ranges):
        with self.lock:
            if hasattr(self.volume, 'invalidate_ranges'):
                self.volume.invalidate_ranges(ranges)

    def reload(self, preserve_cache: bool = False):
        self.volume.cancel_prefetch()
        if not preserve_cache:
            self.volume.cache.clear()
            self.volume.small_cache.clear()
        self.volume.seek(0)
        if self.filesystem == 'NTFS':
            self.ntfs = NTFS(self.volume)
        else:
            from fat import FatVolume
            self.fat = FatVolume(self.volume, self.size)

    def listdir(self, path='/'):
        with self.lock:
            self.engine.call('check')
            return {
                name: entry
                for name, entry in self.record(path).listdir(dereference=False, ignore_dos=True).items()
                if name not in ('.', '..')
            }

    def close(self):
        self.volume.cancel_prefetch()
        with self.lock:
            self.engine.close()
            self.volume.cache.clear()
            self.volume.small_cache.clear()
