"""Private pipe protocol for the native multi-format browser."""
from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import queue
import signal
import sys
import tempfile
import threading
import unicodedata
import time

from adapter import Session
from transactions import EventProgress, OperationCancelled
from writer import mutate, mutate_batch, recover_ntfs_journal, statfs, write_status


SEND_LOCK = threading.Lock()


def send(value):
    line = json.dumps(value, ensure_ascii=False)
    with SEND_LOCK:
        print(line, flush=True)


def visible(name):
    if name.startswith('$') or name == 'System Volume Information':
        return False
    if name.startswith('._') or name in ('.DS_Store', '.localized', '.TemporaryItems', '.Trashes'):
        return False
    if name.startswith(('.Spotlight-', '.fseventsd', '.trashes')):
        return False
    return True


def list_entries(session, path):
    result = []
    for name, entry in session.listdir(path).items():
        if not visible(name):
            continue
        directory = entry.attribute.is_dir()
        sz = 0
        if not directory:
            try:
                sz = entry.dereference().size()
            except Exception:
                sz = 0
        result.append({
            'name': name,
            'path': str(PurePosixPath(path) / name),
            'directory': directory,
            'size': sz,
            'modified': entry.attribute.last_modification_time.timestamp(),
        })
    return sorted(result, key=lambda item: (not item['directory'], item['name'].casefold()))


def unique(path):
    candidate, index = path, 2
    while candidate.exists():
        candidate = path.with_name(f'{path.stem} ({index}){path.suffix}')
        index += 1
    return candidate


def export(session, source, destination, progress=None, *, event_progress=None):
    count, total = 0, 0
    grand_total_bytes = 0
    total_files = 0
    scan_visited = set()
    copy_visited = set()
    last_check = [0.0]
    last_emit = [0.0]

    def maybe_check(force=False):
        now = time.monotonic()
        if force or now - last_check[0] >= 1.0:
            session.engine.call('check')
            last_check[0] = now

    def emit_progress(current_name: str, *, force: bool = False):
        now = time.monotonic()
        if not force and now - last_emit[0] < 0.08:
            return
        last_emit[0] = now
        if event_progress is not None:
            event_progress({
                'phase': 'export',
                'files': count,
                'total_files': total_files,
                'bytes': total,
                'total_bytes': grand_total_bytes,
                'name': current_name,
            })
        if progress is not None:
            progress(count, total)

    def prescan(record, depth=0):
        nonlocal grand_total_bytes, total_files
        maybe_check()
        if depth > 128 or record.is_reparse_point():
            raise OSError('暂不支持复制符号链接或特殊目录。')
        if record.is_dir():
            if record.segment in scan_visited:
                raise OSError('目录结构存在循环，已停止复制。')
            scan_visited.add(record.segment)
            for name, entry in record.listdir(dereference=False, ignore_dos=True).items():
                if name in ('.', '..'):
                    continue
                if '/' in name or '\\' in name:
                    raise OSError('文件名称无法安全保存到 Mac。')
                prescan(entry.dereference(), depth + 1)
            scan_visited.remove(record.segment)
        else:
            grand_total_bytes += record.size()
            total_files += 1

    def copy(record, target, current_name: str, depth=0):
        nonlocal count, total
        maybe_check()
        if depth > 128 or record.is_reparse_point():
            raise OSError('暂不支持复制符号链接或特殊目录。')
        if record.is_dir():
            if record.segment in copy_visited:
                raise OSError('目录结构存在循环，已停止复制。')
            copy_visited.add(record.segment)
            target.mkdir(mode=0o700, parents=False, exist_ok=False)
            for name, entry in record.listdir(dereference=False, ignore_dos=True).items():
                if name in ('.', '..'):
                    continue
                if '/' in name or '\\' in name:
                    raise OSError('文件名称无法安全保存到 Mac。')
                copy(entry.dereference(), unique(target / name), name, depth + 1)
            copy_visited.remove(record.segment)
        else:
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(prefix='.edp-copy-', dir=target.parent, delete=False) as out:
                    temporary = Path(out.name)
                    remaining = record.size()
                    if remaining == 0:
                        emit_progress(current_name)
                    else:
                        with record.open() as stream:
                            while remaining:
                                if getattr(session, 'cancel_event', None) is not None and session.cancel_event.is_set():
                                    raise OperationCancelled('导出已取消。')
                                maybe_check()
                                data = stream.read(min(1024 * 1024, remaining))
                                if not data:
                                    raise OSError('U 盘文件读取不完整，已停止复制。')
                                out.write(data)
                                remaining -= len(data)
                                total += len(data)
                                emit_progress(current_name, force=(total == grand_total_bytes))
                    out.flush()
                    os.fsync(out.fileno())
                # Hard-link commits without overwriting an existing Mac file.
                os.link(temporary, target)
                temporary.unlink()
                temporary = None
                count += 1
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)

    destination = unique(Path(destination))
    root_name = PurePosixPath(source).name or destination.name
    with session.lock:
        maybe_check(force=True)
        root_record = session.record(source)
        prescan(root_record)
        emit_progress(root_name, force=True)
        copy(root_record, destination, root_name)
        emit_progress(root_name, force=True)
    return {'destination': str(destination), 'files': count, 'bytes': total}


def batch(session, request, progress=send):
    """Commit items individually or in coalesced write batches; stop on failure/cancel."""
    items = request.get('items')
    if not isinstance(items, list) or not items or len(items) > 10000:
        raise ValueError('请选择 1 至 10000 个项目。')
    if any(not isinstance(item, dict) or item.get('op') not in ('copy', 'put', 'put_zip', 'remove', 'mkdir', 'rename') for item in items):
        raise ValueError('不支持的批量操作。')
    cancel_ev = getattr(session, 'cancel_event', None)
    coalesce = bool(request.get('coalesce', False))
    atomic_delete = bool(request.get('atomic_delete', False))
    result = {'completed': 0, 'total': len(items), 'destinations': []}

    if atomic_delete:
        if any(item.get('op') != 'remove' for item in items):
            raise ValueError('原子删除仅支持 remove 操作。')
        first_name = PurePosixPath(items[0].get('path', '/')).name
        progress({'progress': True, 'phase': 'batch', 'index': 1, 'total_items': len(items), 'name': first_name})

        def report_del(value, _name=first_name):
            payload = dict(value)
            payload.setdefault('name', _name)
            progress({'progress': True, **payload, 'index': 1, 'total_items': len(items)})

        try:
            mutate_batch(session, items, EventProgress(report_del), cancel_event=cancel_ev, recursive_delete=True)
            result['completed'] = len(items)
        except Exception as exc:
            result.update(batch_error=str(exc), failed_name=first_name)
    else:
        has_zip = any(item.get('op') == 'put_zip' for item in items)
        from writer import staging_root
        zip_tmp_ctx = tempfile.TemporaryDirectory(dir=staging_root(), prefix='zip-') if has_zip else None
        try:
            effective_items = items
            if has_zip:
                from import_zip import pack_folder
                zip_dir = Path(zip_tmp_ctx.name)
                fs_type = getattr(session, 'filesystem', 'NTFS')
                # Fast pre-check using raw folder + file sizes before packing.
                raw_est = 0
                for item in items:
                    if item['op'] == 'put':
                        orig_p = Path(item['source'])
                        if orig_p.is_symlink():
                            raise ValueError('请选择普通文件，不支持符号链接。')
                        res_p = orig_p.resolve(strict=True)
                        if not res_p.is_file():
                            raise ValueError('请选择普通文件。')
                        sz_p = res_p.stat().st_size
                        if fs_type in ('FAT12', 'FAT16', 'FAT32') and sz_p > 0xffffffff:
                            raise ValueError('FAT 单个文件最大为 4 GiB 减 1 字节，请使用 exFAT 或 NTFS。')
                        raw_est += sz_p
                    elif item['op'] == 'put_zip':
                        src_p = Path(item['source'])
                        if src_p.is_symlink() or not src_p.is_dir():
                            raise ValueError('请选择普通文件夹，不支持符号链接。')
                if raw_est > 0:
                    try:
                        sp_info = session.space_info(force=False) if hasattr(session, 'space_info') else statfs(session)
                        if raw_est + 4 * 1024 * 1024 > sp_info['free_bytes']:
                            raise OSError('U 盘可用空间不足，本次修改未写入。')
                    except OSError:
                        raise
                    except Exception:
                        pass

                packed_items = []
                seen_targets: set[str] = set()
                total_packed_bytes = 0
                for idx_z, item in enumerate(items):
                    if cancel_ev is not None and cancel_ev.is_set():
                        raise ValueError('操作已取消。')
                    if item['op'] != 'put_zip':
                        if item['op'] == 'put':
                            tkey = unicodedata.normalize('NFC', item['path']).casefold()
                            if tkey in seen_targets:
                                raise ValueError(f'存在重名导入目标：{item["path"]}')
                            seen_targets.add(tkey)
                            try:
                                total_packed_bytes += Path(item['source']).stat().st_size
                            except OSError:
                                pass
                        packed_items.append(item)
                        continue

                    src_folder = Path(item['source'])
                    archive_path = zip_dir / f'{idx_z}_{src_folder.name}.zip'
                    tpath = unicodedata.normalize('NFC', item['path'])
                    tkey = tpath.casefold()
                    if tkey in seen_targets:
                        raise ValueError(f'存在重名导入目标：{tpath}')
                    seen_targets.add(tkey)
                    pack_res = pack_folder(
                        src_folder,
                        archive_path,
                        cancel_event=cancel_ev,
                        progress=lambda ev: progress({'progress': True, **ev}),
                    )
                    if fs_type in ('FAT12', 'FAT16', 'FAT32') and pack_res['size'] > 0xffffffff:
                        raise ValueError('FAT 单个文件最大为 4 GiB 减 1 字节，请使用 exFAT 或 NTFS。')
                    total_packed_bytes += pack_res['size']
                    packed_items.append({
                        'op': 'put',
                        'path': tpath,
                        'source': str(archive_path),
                        'replace': bool(item.get('replace', False)),
                    })

                if total_packed_bytes > 0:
                    try:
                        sp_info = session.space_info(force=False) if hasattr(session, 'space_info') else statfs(session)
                        if total_packed_bytes + 4 * 1024 * 1024 > sp_info['free_bytes']:
                            raise OSError('U 盘可用空间不足，本次修改未写入。')
                    except OSError:
                        raise
                    except Exception:
                        pass
                effective_items = packed_items

            idx = 0
            while idx < len(effective_items):
                if cancel_ev is not None and cancel_ev.is_set():
                    result.update(batch_error='操作已取消。', failed_name='')
                    break
                item = effective_items[idx]
                if item['op'] == 'copy' or not coalesce:
                    name = PurePosixPath(item.get('path', '/')).name
                    progress({'progress': True, 'phase': 'batch', 'index': idx + 1, 'total_items': len(effective_items), 'name': name})

                    def report_single(value, _idx=idx + 1, _name=name):
                        payload = dict(value)
                        payload.setdefault('name', _name)
                        progress({'progress': True, **payload, 'index': _idx, 'total_items': len(effective_items)})

                    try:
                        if item['op'] == 'copy':
                            outcome = export(session, item['path'], item['destination'], event_progress=report_single)
                            result['destinations'].append(outcome['destination'])
                        else:
                            mutate(session, item['op'], item, EventProgress(report_single), cancel_event=cancel_ev)
                        result['completed'] += 1
                    except Exception as exc:
                        result.update(batch_error=str(exc), failed_name=name)
                        break
                    idx += 1
                    continue

                # Coalesce contiguous write items (<= 50 items and <= 256 MiB) into one atomic transaction.
                group = []
                group_bytes = 0
                while idx < len(effective_items) and effective_items[idx]['op'] != 'copy' and len(group) < 50:
                    cur = effective_items[idx]
                    sz = 0
                    if cur['op'] == 'put':
                        try:
                            sz = Path(cur['source']).stat().st_size
                        except OSError:
                            sz = 0
                    if group and (group_bytes + sz > 256 * 1024 * 1024):
                        break
                    group.append(cur)
                    group_bytes += sz
                    idx += 1

                first_name = PurePosixPath(group[0].get('path', '/')).name
                start_num = result['completed'] + 1
                progress({'progress': True, 'phase': 'batch', 'index': start_num, 'total_items': len(effective_items), 'name': first_name})

                def report_group(value, _idx=start_num, _name=first_name):
                    payload = dict(value)
                    payload.setdefault('name', _name)
                    progress({'progress': True, **payload, 'index': _idx, 'total_items': len(effective_items)})

                try:
                    if len(group) == 1:
                        mutate(session, group[0]['op'], group[0], EventProgress(report_group), cancel_event=cancel_ev)
                    else:
                        mutate_batch(session, group, EventProgress(report_group), cancel_event=cancel_ev)
                    result['completed'] += len(group)
                except Exception as exc:
                    result.update(batch_error=str(exc), failed_name=first_name)
                    break
        except Exception as exc:
            result.update(batch_error=str(exc), failed_name='')
        finally:
            if zip_tmp_ctx is not None:
                zip_tmp_ctx.cleanup()

    # A disconnected device must not hide earlier, successfully completed items.
    try:
        if 'batch_error' in result:
            session.engine.call('check')
        directory = request.get('directory', '/')
        try:
            entries = list_entries(session, directory)
        except FileNotFoundError:
            session.engine.call('check')
            directory = '/'
            entries = list_entries(session, directory)
        result.update(path=directory, entries=entries)
        state = write_status(session, force=False)
        result.update(write_available=state['available'], write_reason=state['reason'])
        try:
            sp = session.space_info(force=False) if hasattr(session, 'space_info') else statfs(session)
            result.update(free_bytes=sp['free_bytes'], total_bytes=sp['total_bytes'])
        except Exception:
            pass
    except Exception as exc:
        result.setdefault('batch_error', str(exc))
        result.update(write_available=False, write_reason='连接已中断，请重新登录。')
    return result


def main():
    session = None
    server = None
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        config = json.loads(sys.stdin.readline())
        send({'progress': True, 'phase': 'connect', 'done': 1, 'total': 3, 'message': '正在校验分区密码与设备身份…'})
        session = Session(
            config['disk'],
            config.pop('password'),
            config.get('kind', 2),
            Path(__file__).resolve().parent,
            progress=lambda ev: send({'progress': True, **ev}),
        )
        send({'progress': True, 'phase': 'check_write', 'done': 2, 'total': 3, 'message': '正在检查分区文件系统与读写状态…'})
        write_state = write_status(session, force=True)
        send({'progress': True, 'phase': 'connect', 'done': 3, 'total': 3, 'message': '正在加载分区目录列表…'})
        session_password = config.pop('session_password', '')
        webdav_port = None

        def start_webdav() -> int:
            nonlocal server, webdav_port
            if server is not None and webdav_port is not None:
                return webdav_port
            from cheroot.wsgi import Server
            from service import make_application
            srv = Server(
                ('127.0.0.1', 0),
                make_application(session, session_password, event_sink=send),
                numthreads=4,
                timeout=900,
            )
            srv.prepare()
            threading.Thread(target=srv.serve, daemon=True).start()
            server = srv
            webdav_port = srv.socket.getsockname()[1]
            return webdav_port

        mount_finder = bool(config.get('mount_finder', config.get('enable_webdav', False)))
        webdav_error = None
        if mount_finder:
            try:
                start_webdav()
            except Exception as exc:
                webdav_error = str(exc)

        sp = {}
        try:
            sp = session.space_info(force=True)
        except Exception:
            sp = {}
        ready_payload = {
            'ok': True,
            'ready': True,
            'filesystem': session.filesystem,
            'device_id': session.info['device_id'],
            'size': session.size,
            'path': '/',
            'entries': list_entries(session, '/'),
            'write_available': write_state['available'],
            'write_reason': write_state['reason'],
            'can_recover': write_state.get('can_recover', False),
            'free_bytes': sp.get('free_bytes', 0),
            'total_bytes': sp.get('total_bytes', session.size),
        }
        if webdav_port is not None:
            ready_payload['port'] = webdav_port
        if webdav_error:
            ready_payload['webdav_error'] = webdav_error
        send(ready_payload)
        req_queue: queue.Queue[dict | None] = queue.Queue()

        def _worker_loop():
            while True:
                request = req_queue.get()
                if request is None:
                    break
                try:
                    session.cancel_event.clear()
                    operation = request.get('op')
                    path = request.get('path', '/')
                    if operation == 'batch':
                        result = batch(session, request)
                    elif operation == 'list':
                        result = {'path': path, 'entries': list_entries(session, path)}
                        try:
                            sp_cur = session.space_info(force=False)
                            result.update(free_bytes=sp_cur['free_bytes'], total_bytes=sp_cur['total_bytes'])
                        except Exception:
                            pass
                    elif operation in ('put', 'mkdir', 'rename', 'remove'):
                        target_name = PurePosixPath(request.get('destination', path) if operation == 'rename' else path).name
                        outcome = mutate(
                            session,
                            operation,
                            request,
                            EventProgress(lambda ev, _n=target_name: send({'progress': True, 'name': _n, **ev})),
                            cancel_event=session.cancel_event,
                        )
                        directory = request.get('directory', '/')
                        state = write_status(session, force=False)
                        result = {
                            'path': directory,
                            'entries': list_entries(session, directory),
                            'write_available': state['available'],
                            'write_reason': state['reason'],
                            'can_recover': state.get('can_recover', False),
                            'written_bytes': outcome['bytes'],
                        }
                        try:
                            sp_cur = session.space_info(force=False)
                            result.update(free_bytes=sp_cur['free_bytes'], total_bytes=sp_cur['total_bytes'])
                        except Exception:
                            pass
                    elif operation == 'check_write':
                        session.reload()
                        state = write_status(session, force=True)
                        result = {
                            'write_available': state['available'],
                            'write_reason': state['reason'],
                            'can_recover': state.get('can_recover', False),
                        }
                        try:
                            sp_cur = session.space_info(force=True)
                            result.update(free_bytes=sp_cur['free_bytes'], total_bytes=sp_cur['total_bytes'])
                        except Exception:
                            pass
                    elif operation == 'recover_journal':
                        device_id = request.get('device_id')
                        if not device_id or device_id != session.info.get('device_id'):
                            raise OSError('目标设备身份缺失或与当前登录不一致，已拒绝修复。')
                        session.engine.call('check')
                        mode = request.get('mode', 'replay')
                        confirm_lossy = bool(request.get('confirm_lossy', False))
                        outcome = recover_ntfs_journal(
                            session,
                            mode=mode,
                            confirm_lossy=confirm_lossy,
                            progress=EventProgress(
                                lambda ev: send({
                                    'progress': True,
                                    **ev,
                                    'phase': 'recover' if ev.get('phase') == 'write' else ev.get('phase', 'recover'),
                                })
                            ),
                        )
                        session.reload()
                        state = write_status(session, force=True)
                        directory = request.get('directory', '/')
                        result = {
                            'actions': outcome.get('actions', 0),
                            'mode': mode,
                            'backup': outcome.get('backup', ''),
                            'write_available': state['available'],
                            'write_reason': state['reason'],
                            'can_recover': state.get('can_recover', False),
                            'path': directory,
                            'entries': list_entries(session, directory),
                        }
                    elif operation in ('copy', 'preview'):
                        if operation == 'preview':
                            cache = Path.home() / 'Library' / 'Caches' / 'EDPNTFSReader' / 'OpenedFiles'
                            cache.mkdir(parents=True, exist_ok=True, mode=0o700)
                            folder = Path(tempfile.mkdtemp(prefix='open-', dir=cache))
                            destination = folder / PurePosixPath(path).name
                        else:
                            destination = request['destination']
                        result = export(
                            session,
                            path,
                            destination,
                            event_progress=lambda ev: send({'progress': True, **ev}),
                        )
                    elif operation == 'start_webdav':
                        result = {'port': start_webdav()}
                    elif operation == 'close':
                        send({'ok': True})
                        break
                    else:
                        raise OSError('不支持的操作。')
                    send({'ok': True, **result})
                except Exception as exc:
                    send({'ok': False, 'error': str(exc)})

        worker = threading.Thread(target=_worker_loop, daemon=True, name='edp-backend-worker')
        worker.start()
        for line in sys.stdin:
            try:
                request = json.loads(line)
            except Exception as exc:
                send({'ok': False, 'error': str(exc)})
                continue
            if request.get('op') == 'cancel':
                session.cancel_event.set()
                continue
            req_queue.put(request)
        req_queue.put(None)
        worker.join(timeout=2)
    except Exception as exc:
        message = str(exc)
        if 'Password incorrect' in message:
            message = '密码与所选分区不符，请重新输入。'
        send({'ok': False, 'error': message})
    finally:
        if server is not None:
            server.stop()
        if session is not None:
            session.close()


if __name__ == '__main__':
    main()
