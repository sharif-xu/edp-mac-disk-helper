"""Authenticated, loopback-only Finder access to an EDP session."""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import io
import json
import mimetypes
import os
from pathlib import Path, PurePosixPath
import posixpath
import shutil
import sys
import tempfile
import threading
import time
import unicodedata

from cheroot.wsgi import Server
from wsgidav.dav_error import DAVError
from wsgidav.dav_provider import DAVCollection, DAVNonCollection, DAVProvider
from wsgidav.wsgidav_app import WsgiDAVApp

from adapter import Session
from transactions import EventProgress
from writer import mutate, write_status


def is_metadata_file(path_or_name: str) -> bool:
    name = PurePosixPath(path_or_name).name
    if name.startswith('._'):
        return True
    if name in ('.DS_Store', '.localized', '.TemporaryItems', '.Trashes'):
        return True
    if name.startswith(('.Spotlight-', '.fseventsd', '.trashes')):
        return True
    return False


class VirtualBuffer:
    def __init__(self):
        self.data = bytearray()

    def write(self, b):
        self.data.extend(b)
        return len(b)

    def close(self):
        pass


class VirtualMetadataFile(DAVNonCollection):
    _fallback_storage: OrderedDict[str, bytes] = OrderedDict()

    def __init__(self, path, environ, provider):
        if "wsgidav.provider" not in environ:
            environ = dict(environ, **{"wsgidav.provider": provider})
        super().__init__(path, environ)
        self.provider = provider
        self._buffer = None

    def _store(self):
        return getattr(self.provider, '_meta_storage', VirtualMetadataFile._fallback_storage)

    def begin_write(self, *, content_type=None):
        self._buffer = VirtualBuffer()
        return self._buffer

    def end_write(self, *, with_errors):
        buf, self._buffer = self._buffer, None
        if buf is not None and not with_errors:
            data = bytes(buf.data)
            if hasattr(self.provider, 'put_meta'):
                self.provider.put_meta(self.path, data)
            else:
                self._store()[self.path] = data

    def get_content_length(self):
        return len(self._store().get(self.path, b''))

    def get_content_type(self):
        return 'application/octet-stream'

    def get_etag(self):
        data = self._store().get(self.path, b'')
        return hashlib.sha256(data).hexdigest()

    def support_ranges(self):
        return True

    def support_etag(self):
        return True

    def get_content(self):
        return io.BytesIO(self._store().get(self.path, b''))

    def delete(self):
        self._store().pop(self.path, None)

    def get_creation_date(self):
        return time.time()

    def get_last_modified(self):
        return time.time()


class LockedReader(io.RawIOBase):
    def __init__(self, session, stream):
        self.session, self.stream = session, stream

    def read(self, size=-1):
        with self.session.lock:
            return self.stream.read(size)

    def seek(self, offset, whence=io.SEEK_SET):
        with self.session.lock:
            return self.stream.seek(offset, whence)

    def tell(self):
        return self.stream.tell()

    def readable(self):
        return True

    def seekable(self):
        return True

    def close(self):
        if not self.closed:
            try:
                with self.session.lock:
                    self.stream.close()
            finally:
                super().close()


class _UploadStreamWrapper:
    """Wraps a temporary file during Finder WebDAV PUT to stream live staging progress."""

    def __init__(self, raw_file, display_name: str, expected_bytes: int, event_sink):
        self._file = raw_file
        self.name = raw_file.name
        self._display_name = display_name
        self._expected_bytes = max(0, int(expected_bytes))
        self._event_sink = event_sink
        self.written = 0
        self._last_emit = 0.0
        if self._event_sink is not None and self._expected_bytes > 0:
            self._emit(force=True)

    def _emit(self, *, force: bool = False):
        if self._event_sink is None:
            return
        now = time.monotonic()
        if not force and now - self._last_emit < 0.1:
            return
        self._last_emit = now
        total = max(self._expected_bytes, self.written) if self._expected_bytes > 0 else 0
        try:
            self._event_sink({
                'progress': True,
                'source': 'finder',
                'phase': 'stage',
                'name': self._display_name,
                'bytes': self.written,
                'total_bytes': total,
                'message': '访达拷入：正在接收文件数据…',
            })
        except Exception:
            pass

    def write(self, b):
        n = self._file.write(b)
        self.written += n
        self._emit(force=False)
        return n

    def flush(self):
        return self._file.flush()

    def close(self):
        if self._expected_bytes > 0 or self.written > 0:
            self._emit(force=True)
        return self._file.close()


class Provider(DAVProvider):
    def __init__(self, session, event_sink=None):
        super().__init__()
        self.session = session
        self.session.provider = self
        self.event_sink = event_sink
        self._cached_write_status = None
        self._meta_storage: OrderedDict[str, bytes] = OrderedDict()
        self._meta_bytes = 0
        self._pending_empty: dict[str, float] = {}

    def put_meta(self, path: str, data: bytes) -> None:
        old = self._meta_storage.pop(path, None)
        if old is not None:
            self._meta_bytes -= len(old)
        if len(data) > 2 * 1024 * 1024:
            return
        self._meta_storage[path] = data
        self._meta_bytes += len(data)
        while len(self._meta_storage) > 256 or self._meta_bytes > 8 * 1024 * 1024:
            _, evicted = self._meta_storage.popitem(last=False)
            self._meta_bytes -= len(evicted)

    def emit_event(self, payload: dict) -> None:
        if self.event_sink is not None:
            try:
                self.event_sink(payload)
            except Exception:
                pass

    def is_readonly(self):
        with self.session.lock:
            available = write_status(self.session, force=False)['available']
            self._cached_write_status = available
            return not available

    def change(self, operation, progress=None, **arguments):
        try:
            return mutate(self.session, operation, arguments, progress=progress)
        except Exception as exc:
            self._cached_write_status = None
            try:
                self.session._cached_write_status = None
            except Exception:
                pass
            raise DAVError(403, str(exc)) from exc

    @staticmethod
    def visible(name):
        return not (name.startswith('$') or name == 'System Volume Information' or is_metadata_file(name))

    def get_resource_inst(self, path, environ):
        path = unicodedata.normalize('NFC', posixpath.normpath('/' + path.lstrip('/')))
        if is_metadata_file(path):
            return VirtualMetadataFile(path, environ, self)
        if path != '/' and not self.visible(path.strip('/').split('/')[0]):
            return None
        with self.session.lock:
            if path in self._pending_empty:
                return File(path, environ, None, pending_empty=True)
            try:
                record = self.session.record(path)
                if record.is_dir():
                    return Folder(path, environ, record)
                return File(path, environ, record)
            except FileNotFoundError:
                return None
            except Exception as exc:
                raise DAVError(503) from exc


class Metadata:
    def _notify_finder_done(self, name: str, ok: bool, error: str = '') -> None:
        ev = {
            'progress': True,
            'source': 'finder',
            'phase': 'finder_done',
            'name': name,
            'ok': ok,
        }
        if error:
            ev['error'] = error
        self.provider.emit_event(ev)

    def delete(self):
        name = PurePosixPath(self.path).name
        ok = False
        err = ''
        try:
            self.provider.change('remove', path=self.path)
            ok = True
        except BaseException as exc:
            err = str(exc)
            raise
        finally:
            self._notify_finder_done(name, ok, err)

    def support_recursive_move(self, dest_path):
        return True

    def move_recursive(self, dest_path):
        name = PurePosixPath(dest_path).name
        ok = False
        err = ''
        try:
            self.provider.change('rename', path=self.path, destination=dest_path)
            ok = True
        except BaseException as exc:
            err = str(exc)
            raise
        finally:
            self._notify_finder_done(name, ok, err)

    def copy_move_single(self, dest_path, *, is_move):
        name = PurePosixPath(dest_path).name
        if self.is_collection:
            if self.provider.get_resource_inst(dest_path, self.environ) is None:
                ok = False
                err = ''
                try:
                    self.provider.change('mkdir', path=dest_path)
                    ok = True
                except BaseException as exc:
                    err = str(exc)
                    raise
                finally:
                    self._notify_finder_done(name, ok, err)
            return
        if self.record.is_reparse_point():
            raise DAVError(403, '不支持复制特殊文件。')
        ok = False
        err = ''
        try:
            with tempfile.NamedTemporaryFile(prefix='edp-copy-') as temp:
                with self.provider.session.lock, self.record.open() as source:
                    shutil.copyfileobj(source, temp, 1024 * 1024)
                temp.flush()
                existing = self.provider.get_resource_inst(dest_path, self.environ)
                ep = None
                if self.provider.event_sink is not None:
                    ep = EventProgress(lambda ev: self.provider.emit_event({
                        'progress': True,
                        'source': 'finder',
                        'name': name,
                        **ev,
                    }))
                self.provider.change(
                    'put',
                    progress=ep,
                    path=dest_path,
                    source=temp.name,
                    replace=existing is not None,
                )
                ok = True
        except BaseException as exc:
            err = str(exc)
            raise
        finally:
            self._notify_finder_done(name, ok, err)

    def get_etag(self):
        value = f'{self.record.segment}-{int(self.get_last_modified())}'
        return hashlib.sha256(value.encode()).hexdigest()

    def support_etag(self):
        return True

    def get_creation_date(self):
        try:
            return self.record.attributes.STANDARD_INFORMATION[0].creation_time.timestamp()
        except Exception:
            return 0

    def get_last_modified(self):
        try:
            return self.record.attributes.STANDARD_INFORMATION[0].last_modification_time.timestamp()
        except Exception:
            try:
                return self.record.attribute.last_modification_time.timestamp()
            except Exception:
                return 0


class Folder(Metadata, DAVCollection):
    def __init__(self, path, environ, record):
        super().__init__(path, environ)
        self.rel = path
        self.record = record

    def get_member_names(self):
        try:
            names = self.provider.session.listdir(self.path)
            return [n for n in names if self.provider.visible(n)]
        except Exception as exc:
            raise DAVError(503) from exc

    def get_member(self, name):
        return self.provider.get_resource_inst(posixpath.join(self.path, name), self.environ)

    def create_collection(self, name):
        ok = False
        err = ''
        try:
            self.provider.change('mkdir', path=posixpath.join(self.path, name))
            ok = True
        except BaseException as exc:
            err = str(exc)
            raise
        finally:
            self._notify_finder_done(name, ok, err)

    def create_empty_resource(self, name):
        path = posixpath.join(self.path, name)
        if is_metadata_file(name):
            return VirtualMetadataFile(path, self.environ, self.provider)
        return File(path, self.environ, None)


class File(Metadata, DAVNonCollection):
    def __init__(self, path, environ, record, pending_empty: bool = False):
        super().__init__(path, environ)
        self.rel = unicodedata.normalize('NFC', path)
        self.record = record
        self.pending_empty = pending_empty
        self.upload = None

    def begin_write(self, *, content_type=None):
        if self.provider.is_readonly():
            raise DAVError(403, '此分区当前只读。')
        raw_len = self.environ.get('CONTENT_LENGTH')
        try:
            expected_bytes = int(raw_len) if raw_len and int(raw_len) > 0 else 0
        except (ValueError, TypeError):
            expected_bytes = 0
        raw_temp = tempfile.NamedTemporaryFile(prefix='edp-upload-', delete=False)
        self.upload = _UploadStreamWrapper(
            raw_temp,
            PurePosixPath(self.rel).name,
            expected_bytes,
            self.provider.event_sink,
        )
        return self.upload

    def end_write(self, *, with_errors):
        upload, self.upload = self.upload, None
        if upload is None:
            return
        display_name = PurePosixPath(self.rel).name
        succeeded = False
        error_msg = ''
        try:
            upload.close()
            if not with_errors:
                # Absorb 0-byte Finder placeholder PUTs without hitting physical USB flash!
                if self.record is None and upload.written == 0 and not self.pending_empty:
                    with self.provider.session.lock:
                        self.provider._pending_empty[self.rel] = time.monotonic()
                    self.pending_empty = True
                    succeeded = True
                    return
                with self.provider.session.lock:
                    self.provider._pending_empty.pop(self.rel, None)
                ep = None
                if self.provider.event_sink is not None:
                    ep = EventProgress(lambda ev: self.provider.emit_event({
                        'progress': True,
                        'source': 'finder',
                        'name': display_name,
                        **ev,
                    }))
                self.provider.change(
                    'put',
                    progress=ep,
                    path=self.rel,
                    source=upload.name,
                    replace=self.record is not None,
                )
                with self.provider.session.lock:
                    self.record = self.provider.session.record(self.rel)
                self.pending_empty = False
                succeeded = True
        except BaseException as exc:
            error_msg = str(exc)
            raise
        finally:
            Path(upload.name).unlink(missing_ok=True)
            if not (self.pending_empty and succeeded):
                self._notify_finder_done(display_name, succeeded, error_msg)

    def get_content_length(self):
        if self.record is None:
            return 0
        with self.provider.session.lock:
            return self.record.size()

    def get_content_type(self):
        return mimetypes.guess_type(self.path)[0] or 'application/octet-stream'

    def get_etag(self):
        if self.record is None:
            return None
        value = f'{self.record.segment}-{self.get_content_length()}-{int(self.get_last_modified())}'
        return hashlib.sha256(value.encode()).hexdigest()

    def support_ranges(self):
        return True

    def support_etag(self):
        return True

    def get_content(self):
        if self.record is None:
            return io.BytesIO(b'')
        with self.provider.session.lock:
            if self.record.is_reparse_point():
                raise DAVError(403, '不支持打开特殊文件。')
            return LockedReader(self.provider.session, self.record.open())


DavFile = File


def make_application(session, password, event_sink=None):
    return WsgiDAVApp({
        'provider_mapping': {'/ntfs': Provider(session, event_sink=event_sink)},
        'simple_dc': {'user_mapping': {'*': {'edp': {'password': password}}}},
        'http_authenticator': {'accept_basic': True, 'accept_digest': True, 'default_to_digest': True},
        'verbose': 0,
        'logging': {'enable': False},
        'dir_browser': {'enable': False},
        'property_manager': True,
        'lock_storage': True,
        'suppress_version_info': True,
        'block_size': 1024 * 1024,
    })


def main():
    parent = os.getppid()
    config = json.loads(sys.stdin.readline())
    try:
        session = Session(config['disk'], config.pop('password'), config.get('kind', 2), Path(__file__).resolve().parent)
        # Check that directory metadata can actually be decoded before declaring readiness.
        entries = session.listdir('/')
        visible = sum(Provider.visible(name) for name in entries)
        application = make_application(session, config.pop('session_password'))
        if config.get('trace'):
            wrapped = application

            def application(environ, start_response):
                def traced(status, headers, exc_info=None):
                    print(json.dumps({
                        'method': environ.get('REQUEST_METHOD'),
                        'depth': environ.get('HTTP_DEPTH'),
                        'path': environ.get('PATH_INFO'),
                        'status': status,
                    }), file=sys.stderr, flush=True)
                    return start_response(status, headers, exc_info)
                return wrapped(environ, traced)

        server = Server(('127.0.0.1', 0), application, numthreads=4, timeout=900)
        server.prepare()
        print(json.dumps({'ready': True, 'port': server.socket.getsockname()[1], 'size': session.size, 'entries': visible}), flush=True)
    except Exception as exc:
        message = str(exc)
        if 'Password incorrect' in message:
            message = '密码与所选分区不符，请重新输入。'
        print(json.dumps({'ready': False, 'error': message}, ensure_ascii=False), flush=True)
        return

    def watch_control():
        sys.stdin.read()
        server.stop()

    def watch_parent():
        while os.getppid() == parent:
            time.sleep(1)
        server.stop()

    threading.Thread(target=watch_control, daemon=True).start()
    threading.Thread(target=watch_parent, daemon=True).start()
    try:
        server.serve()
    finally:
        session.close()


if __name__ == '__main__':
    main()
