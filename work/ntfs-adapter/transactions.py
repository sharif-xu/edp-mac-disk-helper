"""Encrypted sector journal with compare-before-write and verified rollback."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import threading
import time
import uuid


RECOVERY = Path.home() / 'Library' / 'Application Support' / 'EDPNTFSReader' / 'Recovery'


class OperationCancelled(OSError):
    """Raised when a user cancels an in-progress operation before physical disk writes start."""


def prune_completed_recovery(root=None, *, max_age_days=7, max_bytes=512 * 1024 * 1024, keep_folder=None):
    """Safely prune ONLY completed/rolled-back recovery folders. Never touches active or unknown folders."""
    if root is None:
        root = RECOVERY
    if not root.exists():
        return
    keep_resolved = Path(keep_folder).resolve() if keep_folder else None
    completed = []
    now = time.time()
    max_age_sec = max(0, int(max_age_days)) * 86400
    for folder in root.iterdir():
        if not folder.is_dir():
            continue
        mf_path = folder / 'manifest.json'
        if not mf_path.is_file():
            continue
        try:
            manifest = json.loads(mf_path.read_text(encoding='utf-8'))
        except Exception:
            continue
        if manifest.get('state') not in ('committed', 'rolled_back', 'aborted_without_write'):
            continue
        # Remove redundant helper-backups/ on any completed folder first.
        hb = folder / 'helper-backups'
        if hb.exists():
            shutil.rmtree(hb, ignore_errors=True)
        try:
            mtime = mf_path.stat().st_mtime
            total_sz = sum(f.stat().st_size for f in folder.rglob('*') if f.is_file())
        except OSError:
            continue
        completed.append((mtime, total_sz, folder))

    # Delete oldest completed folders first if older than max_age_days or total exceeds max_bytes.
    completed.sort(key=lambda item: item[0])
    total_bytes = sum(item[1] for item in completed)
    for mtime, sz, folder in completed:
        is_kept = keep_resolved is not None and folder.resolve() == keep_resolved
        too_old = max_age_sec > 0 and (now - mtime) > max_age_sec
        over_budget = total_bytes > max_bytes
        if not is_kept and (too_old or over_budget):
            shutil.rmtree(folder, ignore_errors=True)
            total_bytes -= sz

    # If the single kept folder itself exceeds max_bytes, trim its before.bin while keeping manifest.json.
    if keep_resolved is not None and total_bytes > max_bytes:
        before_file = keep_resolved / 'before.bin'
        if before_file.is_file():
            before_file.unlink(missing_ok=True)


class EventProgress:
    """Progress adapter compatible with both 2-arg progress(done, total) and dict event_progress."""
    is_event_progress = True

    def __init__(self, emit):
        self.emit = emit

    def __call__(self, done, total=None):
        if isinstance(done, dict):
            self.emit(done)
        else:
            self.emit({'phase': 'write', 'done': done, 'total': total})


def _resolve_progress(progress, event_progress):
    ep = event_progress
    if ep is None and getattr(progress, 'is_event_progress', False):
        ep = progress.emit
    legacy = progress if (progress is not None and not getattr(progress, 'is_event_progress', False)) else None
    return ep, legacy


def durable_json(path, value):
    temporary = path.with_suffix('.pending')
    with temporary.open('w', encoding='utf-8') as f:
        json.dump(value, f, ensure_ascii=False, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    temporary.replace(path)
    descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


_LOCKS = threading.local()


@contextmanager
def disk_lock(fingerprint, root=None):
    if root is None:
        root = RECOVERY
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    held = getattr(_LOCKS, 'held', None)
    if held is None:
        _LOCKS.held = set()
        held = _LOCKS.held
    if fingerprint in held:
        yield
        return
    with (root / (fingerprint + '.lock')).open('a+b') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise OSError('另一个窗口正在写入这只 U 盘，请稍后重试。')
        held.add(fingerprint)
        try:
            yield
        finally:
            held.discard(fingerprint)
            try:
                fcntl.flock(lock, fcntl.LOCK_UN)
            except OSError:
                pass


def groups(overlay, maximum=256 * 1024):
    start = None
    old = bytearray()
    new = bytearray()
    for number, before, after in overlay.changes():
        if before is None:
            before = overlay._base(number)
        offset = number * overlay.block_size
        if start is not None and (offset != start + len(old) or len(old) + len(before) > maximum):
            yield start, bytes(old), bytes(new)
            start = None
            old.clear()
            new.clear()
        if start is None:
            start = offset
        old.extend(before)
        new.extend(after)
    if start is not None:
        yield start, bytes(old), bytes(new)


def groups_after(overlay, maximum=2 * 1024 * 1024):
    start = None
    new = bytearray()
    iterator = (
        overlay.changes_after()
        if hasattr(overlay, 'changes_after')
        else ((number, after) for number, _, after in overlay.changes())
    )
    for number, after in iterator:
        offset = number * overlay.block_size
        if start is not None and (offset != start + len(new) or len(new) + len(after) > maximum):
            yield start, bytes(new)
            start = None
            new.clear()
        if start is None:
            start = offset
        new.extend(after)
    if start is not None:
        yield start, bytes(new)


def groups_after_ordered(overlay, base_bitmap=None, cluster_size: int = 0, maximum: int = 2 * 1024 * 1024):
    """Partition modified regions into free_alloc data runs (written first) and metadata/overwrite runs (backed up & written last)."""
    def _is_free_block(block_num: int) -> bool:
        if base_bitmap is None or cluster_size <= 0:
            return False
        byte_start = block_num * overlay.block_size
        if byte_start < 16 * 1024 * 1024:
            return False
        byte_end = min(overlay.size, byte_start + overlay.block_size)
        c0 = byte_start // cluster_size
        c1 = (byte_end - 1) // cluster_size
        for c in range(c0, c1 + 1):
            bidx = c >> 3
            if bidx >= len(base_bitmap) or (base_bitmap[bidx] & (1 << (c & 7))):
                return False
        return True

    free_runs = []
    meta_runs = []
    # Group contiguous blocks of the same free_alloc class up to `maximum`.
    cur_free = None
    cur_start = None
    cur_bytes = bytearray()
    for number, after in (overlay.changes_after() if hasattr(overlay, 'changes_after') else ((n, a) for n, _, a in overlay.changes())):
        offset = number * overlay.block_size
        is_free = _is_free_block(number)
        if cur_start is not None and (is_free != cur_free or offset != cur_start + len(cur_bytes) or len(cur_bytes) + len(after) > maximum):
            (free_runs if cur_free else meta_runs).append((cur_start, bytes(cur_bytes), cur_free))
            cur_start = None
            cur_bytes.clear()
        if cur_start is None:
            cur_start = offset
            cur_free = is_free
        cur_bytes.extend(after)
    if cur_start is not None:
        (free_runs if cur_free else meta_runs).append((cur_start, bytes(cur_bytes), cur_free))
    return free_runs + meta_runs


def groups_after_ordered_refs(overlay, base_bitmap=None, cluster_size: int = 0, maximum: int = 2 * 1024 * 1024):
    """Build zero-copy file-span descriptors referencing overlay.after_path for commit_stream."""
    def _is_free_block(block_num: int) -> bool:
        if base_bitmap is None or cluster_size <= 0:
            return False
        byte_start = block_num * overlay.block_size
        if byte_start < 16 * 1024 * 1024:
            return False
        byte_end = min(overlay.size, byte_start + overlay.block_size)
        c0 = byte_start // cluster_size
        c1 = (byte_end - 1) // cluster_size
        for c in range(c0, c1 + 1):
            bidx = c >> 3
            if bidx >= len(base_bitmap) or (base_bitmap[bidx] & (1 << (c & 7))):
                return False
        return True

    free_runs = []
    meta_runs = []
    cur_free = None
    cur_start = None
    cur_src_off = None
    cur_len = 0
    cur_end_block = None
    cur_end_slot = None
    after_path = overlay.after_path
    bs = overlay.block_size

    for block_num, valid_len, slot in overlay.iter_after_spans():
        offset = block_num * bs
        src_off = slot * bs
        is_free = _is_free_block(block_num)
        can_extend = (
            cur_start is not None
            and is_free == cur_free
            and block_num == cur_end_block
            and slot == cur_end_slot
            and cur_len + valid_len <= maximum
        )
        if not can_extend:
            if cur_start is not None:
                entry = {
                    'offset': cur_start,
                    'count': cur_len,
                    'src_file': after_path,
                    'src_offset': cur_src_off,
                    'free_alloc': bool(cur_free),
                }
                (free_runs if cur_free else meta_runs).append(entry)
            cur_start = offset
            cur_src_off = src_off
            cur_len = valid_len
            cur_free = is_free
            cur_end_block = block_num + 1
            cur_end_slot = slot + 1
        else:
            cur_len += valid_len
            cur_end_block = block_num + 1
            cur_end_slot = slot + 1

    if cur_start is not None:
        entry = {
            'offset': cur_start,
            'count': cur_len,
            'src_file': after_path,
            'src_offset': cur_src_off,
            'free_alloc': bool(cur_free),
        }
        (free_runs if cur_free else meta_runs).append(entry)

    return free_runs + meta_runs


def payload(path, entry):
    with path.open('rb') as f:
        f.seek(entry['payload_offset'])
        data = f.read(entry['count'])
    if len(data) != entry['count']:
        raise OSError('写入恢复记录不完整，请保留备份。')
    return data


def raw(engine, entry):
    return base64.b64decode(engine.call('raw', offset=entry['offset'], count=entry['count'])['data'], validate=True)


def write(engine, entry, data, expected, folder):
    engine.call(
        'write',
        offset=entry['offset'],
        count=entry['count'],
        data=base64.b64encode(data).decode(),
        expected_sha256=hashlib.sha256(expected).hexdigest(),
        backup=str(folder / 'helper-backups'),
    )


def rollback(engine, folder, manifest, info=None, event_progress=None):
    manifest['state'] = 'rollback_required'
    durable_json(folder / 'manifest.json', manifest)
    target_chunks = list(reversed(manifest['chunks'][:manifest['attempted']]))
    total_chunks = len(target_chunks)
    total_bytes = sum(entry['count'] for entry in target_chunks)

    if info and info.get('stream_v2'):
        if target_chunks:
            def _on_rollback(p):
                if event_progress is not None:
                    ev = {
                        'phase': 'recover_tx',
                        'done': p.get('done', 0),
                        'total': p.get('total', total_chunks),
                        'bytes': p.get('bytes', 0),
                        'total_bytes': p.get('total_bytes', total_bytes),
                        'message': '检测到上次未完成的写入，正在安全恢复扇区…',
                    }
                    if p.get('subphase'):
                        ev['subphase'] = p['subphase']
                    event_progress(ev)

            engine.call(
                'rollback_stream',
                _progress=_on_rollback,
                _timeout=180,
                before_file=str(folder / 'before.bin'),
                after_file=str(folder / 'after.bin'),
                backup=str(folder / 'helper-backups'),
                chunks=target_chunks,
            )
            if event_progress is not None:
                event_progress({
                    'phase': 'recover_tx',
                    'done': total_chunks,
                    'total': total_chunks,
                    'bytes': total_bytes,
                    'total_bytes': total_bytes,
                    'message': '检测到上次未完成的写入，正在安全恢复扇区…',
                })
        manifest['state'] = 'rolled_back'
        durable_json(folder / 'manifest.json', manifest)
        return

    done_bytes = 0
    for idx, entry in enumerate(target_chunks, 1):
        before = payload(folder / 'before.bin', entry)
        after = payload(folder / 'after.bin', entry)
        current = raw(engine, entry)
        if current != before:
            for i in range(0, len(current), 512):
                if current[i:i + 512] not in (before[i:i + 512], after[i:i + 512]):
                    raise OSError('检测到恢复记录之外的扇区变化，已停止自动恢复，请保留 U 盘和本机备份。')
            write(engine, entry, before, current, folder)
        done_bytes += entry['count']
        if event_progress is not None:
            event_progress({
                'phase': 'recover_tx',
                'done': idx,
                'total': total_chunks,
                'bytes': done_bytes,
                'total_bytes': total_bytes,
                'message': '检测到上次未完成的写入，正在安全恢复扇区…',
            })
    manifest['state'] = 'rolled_back'
    durable_json(folder / 'manifest.json', manifest)


def recover(engine, info, root=None, event_progress=None):
    if root is None:
        root = RECOVERY
    if not root.exists():
        return 0
    recovered = 0
    with disk_lock(info['fingerprint'], root):
        pending = []
        for folder in root.iterdir():
            manifest_path = folder / 'manifest.json'
            if not folder.is_dir() or not manifest_path.is_file():
                continue
            manifest = json.loads(manifest_path.read_text())
            if manifest.get('fingerprint') != info['fingerprint'] or manifest.get('state') not in ('writing', 'rollback_required'):
                continue
            pending.append((folder, manifest))

        if not pending:
            return 0

        grand_chunks = sum(len(m['chunks'][:m['attempted']]) for _, m in pending)
        grand_bytes = sum(sum(c['count'] for c in m['chunks'][:m['attempted']]) for _, m in pending)
        if event_progress is not None:
            event_progress({
                'phase': 'recover_tx',
                'done': 0,
                'total': grand_chunks,
                'bytes': 0,
                'total_bytes': grand_bytes,
                'message': '检测到上次未完成的写入，正在安全恢复扇区…',
            })

        base_chunks = 0
        base_bytes = 0
        for folder, manifest in pending:
            this_chunks = len(manifest['chunks'][:manifest['attempted']])
            this_bytes = sum(c['count'] for c in manifest['chunks'][:manifest['attempted']])

            def _forward(ev, _bc=base_chunks, _bb=base_bytes):
                if event_progress is not None:
                    if ev.get('subphase') in ('rollback_write', 'rollback_verify'):
                        event_progress(dict(ev))
                    else:
                        event_progress({
                            **ev,
                            'done': _bc + ev.get('done', 0),
                            'total': grand_chunks,
                            'bytes': _bb + ev.get('bytes', 0),
                            'total_bytes': grand_bytes,
                        })

            rollback(engine, folder, manifest, info=info, event_progress=_forward if event_progress else None)
            base_chunks += this_chunks
            base_bytes += this_bytes
            recovered += 1
    return recovered


def _commit_stream_v3(engine, info, overlay, operation, ep, legacy_prog, root, cancel_event=None, base_bitmap=None, cluster_size=0):
    with disk_lock(info['fingerprint'], root):
        if cancel_event is not None and cancel_event.is_set():
            raise OperationCancelled('操作已取消，U 盘未被修改。')
        folder = root / str(uuid.uuid4())
        folder.mkdir(parents=True, mode=0o700)
        dir_fd = os.open(root, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

        manifest = {
            'version': 2,
            'state': 'sealing',
            'fingerprint': info['fingerprint'],
            'size': info['size'],
            'kind': info['kind'],
            'operation': operation,
            'attempted': 0,
            'chunks': [],
        }
        max_chunk = int(info.get('max_write_chunk') or 8 * 1024 * 1024)
        raw_chunks = groups_after_ordered_refs(
            overlay,
            base_bitmap=base_bitmap,
            cluster_size=cluster_size,
            maximum=max_chunk,
        )
        total_chunks = len(raw_chunks)
        total_bytes = sum(c['count'] for c in raw_chunks)
        if total_chunks == 0:
            manifest['state'] = 'committed'
            durable_json(folder / 'manifest.json', manifest)
            return {'regions': 0, 'bytes': 0, 'backup': str(folder)}

        if cancel_event is not None and cancel_event.is_set():
            shutil.rmtree(folder, ignore_errors=True)
            raise OperationCancelled('操作已取消，U 盘未被修改。')

        meta_chunks = [c for c in raw_chunks if not c['free_alloc']]
        if meta_chunks:
            def _on_seal_meta(p):
                if ep is not None:
                    ep({
                        'phase': 'seal',
                        'protocol': 'v3',
                        'done': p.get('done', 0),
                        'total': p.get('total', len(meta_chunks)),
                        'bytes': p.get('bytes', 0),
                        'total_bytes': p.get('total_bytes', sum(m['count'] for m in meta_chunks)),
                    })

            seal_res = engine.call(
                'seal_stream',
                _progress=_on_seal_meta,
                _timeout=180,
                compact_meta=True,
                before_file=str(folder / 'before.bin'),
                after_file=str(folder / 'after.bin'),
                chunks=meta_chunks,
            )
            returned_meta = seal_res.get('chunks')
            if not isinstance(returned_meta, list) or len(returned_meta) != len(meta_chunks):
                raise OSError('加密后的数据长度异常。')
        else:
            (folder / 'before.bin').write_bytes(b'')
            (folder / 'after.bin').write_bytes(b'')
            returned_meta = []

        if cancel_event is not None and cancel_event.is_set():
            shutil.rmtree(folder, ignore_errors=True)
            raise OperationCancelled('操作已取消，U 盘未被修改。')

        meta_idx = 0
        commit_chunks = []
        for c in raw_chunks:
            if c['free_alloc']:
                commit_chunks.append({
                    'offset': c['offset'],
                    'count': c['count'],
                    'src_file': c['src_file'],
                    'src_offset': c['src_offset'],
                    'free_alloc': True,
                })
            else:
                ret_m = returned_meta[meta_idx]
                meta_idx += 1
                meta_entry = {
                    'offset': c['offset'],
                    'count': c['count'],
                    'payload_offset': ret_m['after_offset'],
                    'before_offset': ret_m['before_offset'],
                    'after_offset': ret_m['after_offset'],
                    'free_alloc': False,
                    'before_sha256': ret_m['before_sha256'],
                    'after_sha256': ret_m['after_sha256'],
                }
                manifest['chunks'].append(meta_entry)
                commit_chunks.append(meta_entry)

        manifest['state'] = 'writing'
        manifest['attempted'] = len(manifest['chunks'])
        durable_json(folder / 'manifest.json', manifest)

        try:
            if ep is not None:
                ep({
                    'phase': 'write',
                    'protocol': 'v3',
                    'done': 0,
                    'total': total_chunks,
                    'bytes': 0,
                    'total_bytes': total_bytes,
                })

            def _on_commit(p):
                sub = p.get('subphase', 'write')
                if sub == 'precheck':
                    if ep is not None:
                        ep({
                            'phase': 'write',
                            'subphase': 'precheck',
                            'protocol': 'v3',
                            'done': p.get('done', 0),
                            'total': p.get('total', total_chunks),
                            'bytes': p.get('bytes', 0),
                            'total_bytes': p.get('total_bytes', total_bytes),
                            'message': '正在核对写入前扇区状态…',
                        })
                elif sub == 'flushing':
                    if ep is not None:
                        ep({
                            'phase': 'write',
                            'subphase': 'flushing',
                            'protocol': 'v3',
                            'done': total_chunks,
                            'total': total_chunks,
                            'bytes': total_bytes,
                            'total_bytes': total_bytes,
                            'message': p.get('message', '正在同步 U 盘闪存缓存…'),
                        })
                elif sub == 'verify_disk':
                    if ep is not None:
                        ep({
                            'phase': 'verify_disk',
                            'protocol': 'v3',
                            'done': p.get('done', 0),
                            'total': p.get('total', total_chunks),
                            'bytes': p.get('bytes', 0),
                            'total_bytes': p.get('total_bytes', total_bytes),
                        })
                else:
                    done_val = p.get('done', 0)
                    tot_val = p.get('total', total_chunks)
                    if ep is not None:
                        ep({
                            'phase': 'write',
                            'protocol': 'v3',
                            'done': done_val,
                            'total': tot_val,
                            'bytes': p.get('bytes', 0),
                            'total_bytes': p.get('total_bytes', total_bytes),
                        })
                    if legacy_prog is not None:
                        legacy_prog(done_val, tot_val)

            engine.call(
                'commit_stream',
                _progress=_on_commit,
                _timeout=180,
                after_file=str(folder / 'after.bin'),
                backup=str(folder / 'helper-backups'),
                chunks=commit_chunks,
            )
            if legacy_prog is not None:
                legacy_prog(total_chunks, total_chunks)
            manifest['state'] = 'committed'
            durable_json(folder / 'manifest.json', manifest)
        except BaseException as original:
            try:
                rollback(engine, folder, manifest, info=info, event_progress=ep)
            except BaseException as recovery_error:
                raise OSError(f'写入中断且未能完成恢复：{recovery_error}。重新连接时会检查本机恢复记录。') from original
            raise OSError('写入未完成，已恢复修改前的扇区。') from original

        try:
            (folder / 'after.bin').unlink(missing_ok=True)
            prune_completed_recovery(root, keep_folder=folder)
        except Exception:
            pass
        return {'regions': total_chunks, 'bytes': total_bytes, 'backup': str(folder)}


def _commit_stream_v2(engine, info, overlay, operation, ep, legacy_prog, root, cancel_event=None, base_bitmap=None, cluster_size=0):
    if info.get('commit_stream'):
        return _commit_stream_v3(engine, info, overlay, operation, ep, legacy_prog, root, cancel_event=cancel_event, base_bitmap=base_bitmap, cluster_size=cluster_size)
    with disk_lock(info['fingerprint'], root):
        if cancel_event is not None and cancel_event.is_set():
            raise OperationCancelled('操作已取消，U 盘未被修改。')
        folder = root / str(uuid.uuid4())
        folder.mkdir(parents=True, mode=0o700)
        manifest = {
            'version': 1,
            'state': 'sealing',
            'fingerprint': info['fingerprint'],
            'size': info['size'],
            'kind': info['kind'],
            'operation': operation,
            'attempted': 0,
            'chunks': [],
        }
        max_chunk = int(info.get('max_write_chunk') or 2 * 1024 * 1024)
        staged_tmp = folder / 'staged_after.tmp'
        raw_chunks = []
        offset_in_file = 0
        try:
            with staged_tmp.open('xb') as tmp_out:
                for offset, after_bytes, is_free in groups_after_ordered(overlay, base_bitmap=base_bitmap, cluster_size=cluster_size, maximum=max_chunk):
                    if cancel_event is not None and cancel_event.is_set():
                        raise OperationCancelled('操作已取消，U 盘未被修改。')
                    tmp_out.write(after_bytes)
                    raw_chunks.append({
                        'offset': offset,
                        'count': len(after_bytes),
                        'payload_offset': offset_in_file,
                        'free_alloc': bool(is_free),
                    })
                    offset_in_file += len(after_bytes)
                tmp_out.flush()

            total_chunks = len(raw_chunks)
            total_bytes = offset_in_file
            if total_chunks == 0:
                staged_tmp.unlink(missing_ok=True)
                manifest['state'] = 'committed'
                durable_json(folder / 'manifest.json', manifest)
                return {'regions': 0, 'bytes': 0, 'backup': str(folder)}

            if cancel_event is not None and cancel_event.is_set():
                raise OperationCancelled('操作已取消，U 盘未被修改。')

            if ep is not None:
                ep({'phase': 'seal', 'done': 0, 'total': total_chunks, 'bytes': 0, 'total_bytes': total_bytes})

            def _on_seal(p):
                if ep is not None and p.get('subphase') in ('seal', None):
                    ep({
                        'phase': 'seal',
                        'done': p.get('done', 0),
                        'total': p.get('total', total_chunks),
                        'bytes': p.get('bytes', 0),
                        'total_bytes': p.get('total_bytes', total_bytes),
                    })

            seal_res = engine.call(
                'seal_stream',
                _progress=_on_seal,
                _timeout=180,
                staged_file=str(staged_tmp),
                before_file=str(folder / 'before.bin'),
                after_file=str(folder / 'after.bin'),
                chunks=raw_chunks,
            )
        except OperationCancelled:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        finally:
            staged_tmp.unlink(missing_ok=True)

        if cancel_event is not None and cancel_event.is_set():
            shutil.rmtree(folder, ignore_errors=True)
            raise OperationCancelled('操作已取消，U 盘未被修改。')

        returned_chunks = seal_res.get('chunks')
        if not isinstance(returned_chunks, list) or len(returned_chunks) != len(raw_chunks):
            raise OSError('加密后的数据长度异常。')
        for raw_c, ret_c in zip(raw_chunks, returned_chunks):
            manifest['chunks'].append({
                'offset': raw_c['offset'],
                'count': raw_c['count'],
                'payload_offset': raw_c['payload_offset'],
                'before_offset': ret_c.get('before_offset', raw_c['payload_offset']),
                'free_alloc': bool(ret_c.get('free_alloc', raw_c.get('free_alloc', False))),
                'before_sha256': ret_c['before_sha256'],
                'after_sha256': ret_c['after_sha256'],
            })
        if ep is not None:
            ep({'phase': 'seal', 'done': total_chunks, 'total': total_chunks, 'bytes': total_bytes, 'total_bytes': total_bytes})

        manifest['state'] = 'prepared'
        durable_json(folder / 'manifest.json', manifest)

        try:
            manifest['state'] = 'writing'
            manifest['attempted'] = len(manifest['chunks'])
            durable_json(folder / 'manifest.json', manifest)

            if ep is not None:
                ep({
                    'phase': 'write',
                    'subphase': 'precheck',
                    'done': 0,
                    'total': total_chunks,
                    'bytes': 0,
                    'total_bytes': total_bytes,
                    'message': '正在核对写入前扇区状态…',
                })

            def _on_write(p):
                sub = p.get('subphase', 'write')
                if sub == 'precheck':
                    if ep is not None:
                        ep({
                            'phase': 'write',
                            'subphase': 'precheck',
                            'done': p.get('done', 0),
                            'total': p.get('total', total_chunks),
                            'bytes': p.get('bytes', 0),
                            'total_bytes': p.get('total_bytes', total_bytes),
                            'message': '正在核对写入前扇区状态…',
                        })
                elif sub == 'verify_disk':
                    if ep is not None:
                        ep({
                            'phase': 'verify_disk',
                            'done': p.get('done', 0),
                            'total': p.get('total', total_chunks),
                            'bytes': p.get('bytes', 0),
                            'total_bytes': p.get('total_bytes', total_bytes),
                        })
                else:
                    done_val = p.get('done', 0)
                    tot_val = p.get('total', total_chunks)
                    if ep is not None:
                        ep({
                            'phase': 'write',
                            'done': done_val,
                            'total': tot_val,
                            'bytes': p.get('bytes', 0),
                            'total_bytes': p.get('total_bytes', total_bytes),
                        })
                    if legacy_prog is not None:
                        legacy_prog(done_val, tot_val)

            engine.call(
                'write_stream',
                _progress=_on_write,
                _timeout=180,
                after_file=str(folder / 'after.bin'),
                backup=str(folder / 'helper-backups'),
                skip_precheck=False,
                precheck_mode='fast' if info.get('fast_precheck') else 'full',
                chunks=manifest['chunks'],
            )
            if legacy_prog is not None:
                legacy_prog(total_chunks, total_chunks)
            manifest['state'] = 'committed'
            durable_json(folder / 'manifest.json', manifest)
            (folder / 'after.bin').unlink(missing_ok=True)
            prune_completed_recovery(root, keep_folder=folder)
            return {'regions': len(manifest['chunks']), 'bytes': offset_in_file, 'backup': str(folder)}
        except BaseException as original:
            try:
                rollback(engine, folder, manifest, info=info, event_progress=ep)
            except BaseException as recovery_error:
                raise OSError(f'写入中断且未能完成恢复：{recovery_error}。重新连接时会检查本机恢复记录。') from original
            raise OSError('写入未完成，已恢复修改前的扇区。') from original


def commit(engine, info, overlay, operation, progress=None, root=None, *, event_progress=None, cancel_event=None, base_bitmap=None, cluster_size=0):
    if root is None:
        root = RECOVERY
    ep, legacy_prog = _resolve_progress(progress, event_progress)
    if info.get('stream_v2'):
        return _commit_stream_v2(engine, info, overlay, operation, ep, legacy_prog, root, cancel_event=cancel_event, base_bitmap=base_bitmap, cluster_size=cluster_size)

    with disk_lock(info['fingerprint'], root):
        folder = root / str(uuid.uuid4())
        folder.mkdir(parents=True, mode=0o700)
        manifest = {
            'version': 1,
            'state': 'sealing',
            'fingerprint': info['fingerprint'],
            'size': info['size'],
            'kind': info['kind'],
            'operation': operation,
            'attempted': 0,
            'chunks': [],
        }
        offset_in_file = 0
        with (folder / 'before.bin').open('xb') as old, (folder / 'after.bin').open('xb') as new:
            for offset, before, after in groups(overlay):
                sealed = engine.call(
                    'seal',
                    offset=offset,
                    count=len(before),
                    before=base64.b64encode(before).decode(),
                    after=base64.b64encode(after).decode(),
                )
                before_cipher = base64.b64decode(sealed['before'], validate=True)
                after_cipher = base64.b64decode(sealed['after'], validate=True)
                if len(before_cipher) != len(before) or len(after_cipher) != len(after):
                    raise OSError('加密后的数据长度异常。')
                old.write(before_cipher)
                new.write(after_cipher)
                manifest['chunks'].append({
                    'offset': offset,
                    'count': len(before),
                    'payload_offset': offset_in_file,
                    'before_sha256': hashlib.sha256(before_cipher).hexdigest(),
                    'after_sha256': hashlib.sha256(after_cipher).hexdigest(),
                })
                offset_in_file += len(before)
                if ep is not None:
                    ep({
                        'phase': 'seal',
                        'done': len(manifest['chunks']),
                        'total': len(manifest['chunks']),
                        'bytes': offset_in_file,
                        'total_bytes': offset_in_file,
                    })
            for f in (old, new):
                f.flush()
                os.fsync(f.fileno())
        manifest['state'] = 'prepared'
        durable_json(folder / 'manifest.json', manifest)
        if not info.get('batch_write'):
            for entry in manifest['chunks']:
                if hashlib.sha256(raw(engine, entry)).hexdigest() != entry['before_sha256']:
                    manifest['state'] = 'aborted_without_write'
                    durable_json(folder / 'manifest.json', manifest)
                    raise OSError('U 盘内容在暂存期间发生变化，本次未写入，请刷新后重试。')
        try:
            batch_size = 16 if info.get('batch_write') else 1
            total_chunks = len(manifest['chunks'])
            written_bytes = 0
            for start in range(0, total_chunks, batch_size):
                entries = manifest['chunks'][start:start + batch_size]
                # Record the entire batch as potentially written before calling
                # the helper; rollback checks each sector before restoring it.
                manifest['state'] = 'writing'
                manifest['attempted'] = start + len(entries)
                durable_json(folder / 'manifest.json', manifest)
                if batch_size == 1:
                    entry = entries[0]
                    write(engine, entry, payload(folder / 'after.bin', entry), payload(folder / 'before.bin', entry), folder)
                else:
                    items = []
                    for entry in entries:
                        before = payload(folder / 'before.bin', entry)
                        after = payload(folder / 'after.bin', entry)
                        items.append({
                            'offset': entry['offset'],
                            'count': entry['count'],
                            'data': base64.b64encode(after).decode(),
                            'expected_sha256': hashlib.sha256(before).hexdigest(),
                        })
                    engine.call('write_batch', items=items, backup=str(folder / 'helper-backups'))
                written_bytes += sum(e['count'] for e in entries)
                done_chunks = start + len(entries)
                if ep is not None:
                    ep({
                        'phase': 'write',
                        'done': done_chunks,
                        'total': total_chunks,
                        'bytes': written_bytes,
                        'total_bytes': offset_in_file,
                    })
                if legacy_prog is not None:
                    legacy_prog(done_chunks, total_chunks)
            if not info.get('batch_write'):
                verified_bytes = 0
                for idx, entry in enumerate(manifest['chunks'], 1):
                    if hashlib.sha256(raw(engine, entry)).hexdigest() != entry['after_sha256']:
                        raise OSError('写入后完整校验失败。')
                    verified_bytes += entry['count']
                    if ep is not None:
                        ep({
                            'phase': 'verify_disk',
                            'done': idx,
                            'total': total_chunks,
                            'bytes': verified_bytes,
                            'total_bytes': offset_in_file,
                        })
            elif ep is not None and total_chunks > 0:
                ep({
                    'phase': 'verify_disk',
                    'done': total_chunks,
                    'total': total_chunks,
                    'bytes': offset_in_file,
                    'total_bytes': offset_in_file,
                })
            manifest['state'] = 'committed'
            durable_json(folder / 'manifest.json', manifest)
            (folder / 'after.bin').unlink(missing_ok=True)
            return {'regions': len(manifest['chunks']), 'bytes': offset_in_file, 'backup': str(folder)}
        except BaseException as original:
            try:
                rollback(engine, folder, manifest, info=info, event_progress=ep)
            except BaseException as recovery_error:
                raise OSError(f'写入中断且未能完成恢复：{recovery_error}。重新连接时会检查本机恢复记录。') from original
            raise OSError('写入未完成，已恢复修改前的扇区。') from original
