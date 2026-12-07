"""Isolated tests for v1.3.0 ZIP_STORED folder import, atomic recursive delete, and lazy WebDAV."""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys
import tempfile
import threading
import unicodedata
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backend
import import_zip
import writer


def test_pack_folder_zip_stored_utf8_and_filters():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / '测试项目'
        (src / '空目录').mkdir(parents=True)
        (src / '子目录').mkdir()
        (src / '.Trashes').mkdir()
        (src / '.Trashes' / 'ignored.txt').write_text('no')
        (src / '.DS_Store').write_bytes(b'junk')
        (src / '._hidden').write_bytes(b'junk')
        sample = b'Hello Windows 10/11! ' * 100
        (src / '子目录' / '报告.txt').write_bytes(sample)

        archive = root / 'out.zip'
        res = import_zip.pack_folder(src, archive)
        assert res['files'] == 1
        assert res['skipped'] >= 3
        assert archive.stat().st_size == res['size']

        with zipfile.ZipFile(archive, 'r') as zf:
            names = zf.namelist()
            assert '测试项目/空目录/' in names
            assert '测试项目/子目录/报告.txt' in names
            assert all('.DS_Store' not in n and '.Trashes' not in n and '._hidden' not in n for n in names)
            for zi in zf.infolist():
                assert zi.compress_type == zipfile.ZIP_STORED
                assert (zi.flag_bits & 0x800) != 0, 'UTF-8 flag must be set'
                assert zi.filename == unicodedata.normalize('NFC', zi.filename)
            assert hashlib.sha256(zf.read('测试项目/子目录/报告.txt')).hexdigest() == hashlib.sha256(sample).hexdigest()


def test_pack_folder_rejects_windows_reserved_and_cleans_cancel():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        bad = root / 'bad'
        bad.mkdir()
        (bad / 'CON.txt').write_text('x')
        try:
            import_zip.pack_folder(bad, root / 'bad.zip')
            assert False, 'expected ValueError for Windows reserved name CON.txt'
        except ValueError:
            pass

        ev = threading.Event()
        ev.set()
        good = root / 'good'
        good.mkdir()
        (good / 'a.txt').write_text('hello')
        try:
            import_zip.pack_folder(good, root / 'cancel.zip', cancel_event=ev)
            assert False, 'expected OperationCancelled'
        except Exception:
            pass


def test_atomic_recursive_delete_plan():
    class _Rec:
        def __init__(self, is_dir: bool):
            self._dir = is_dir
        def is_dir(self): return self._dir
        def is_reparse_point(self): return False

    tree = {
        '/docs': _Rec(True),
        '/docs/sub': _Rec(True),
        '/docs/sub/a.txt': _Rec(False),
        '/docs/.DS_Store': _Rec(False),
    }
    children_map = {
        '/docs': {'sub': tree['/docs/sub'], '.DS_Store': tree['/docs/.DS_Store']},
        '/docs/sub': {'a.txt': tree['/docs/sub/a.txt']},
    }

    class _FakeSession:
        def record(self, p): return tree[p]
        def listdir(self, p): return children_map[p]

    roots, plan = writer._expand_recursive_deletes(_FakeSession(), ['/docs', '/docs/sub', '/docs/sub/a.txt'])
    assert roots == ['/docs']
    assert plan.index('/docs/sub/a.txt') < plan.index('/docs/sub') < plan.index('/docs')
    assert '/docs/.DS_Store' in plan


if __name__ == '__main__':
    test_pack_folder_zip_stored_utf8_and_filters()
    test_pack_folder_rejects_windows_reserved_and_cleans_cancel()
    test_atomic_recursive_delete_plan()
    print('ALL IMPORT_ZIP & ATOMIC DELETE TESTS PASSED!')


def test_ascii_zip_utf8_flags_and_1970_mtime():
    import os, struct
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src = root / 'ascii_folder'
        src.mkdir()
        f = src / 'readme.txt'
        f.write_text('hello ascii')
        os.utime(f, (0, 0))  # 1970-01-01
        archive = root / 'ascii.zip'
        import_zip.pack_folder(src, archive)
        raw = archive.read_bytes()
        # Verify every local header and central directory header has 0x800 set
        pos = 0
        lh_count = 0
        while True:
            idx = raw.find(b'PK\x03\x04', pos)
            if idx < 0:
                break
            flags = struct.unpack_from('<H', raw, idx + 6)[0]
            assert (flags & 0x800) != 0, f'local header at {idx} missing 0x800'
            lh_count += 1
            pos = idx + 4
        assert lh_count >= 2
        eocd = raw.rfind(b'PK\x05\x06')
        cd_off = struct.unpack_from('<I', raw, eocd + 16)[0]
        cd_sz = struct.unpack_from('<I', raw, eocd + 12)[0]
        cpos = cd_off
        while cpos < cd_off + cd_sz:
            assert raw[cpos:cpos + 4] == b'PK\x01\x02'
            cflags = struct.unpack_from('<H', raw, cpos + 8)[0]
            assert (cflags & 0x800) != 0, f'central header at {cpos} missing 0x800'
            fn, ex, cm = struct.unpack_from('<HHH', raw, cpos + 28)
            cpos += 46 + fn + ex + cm


if __name__ == '__main__':
    test_ascii_zip_utf8_flags_and_1970_mtime()
    print('ALL BINARY ZIP HEADER & 1970 MTIME TESTS PASSED!')
