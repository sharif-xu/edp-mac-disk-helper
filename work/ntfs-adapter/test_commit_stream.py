"""Isolated tests for v1.3.0 commit_stream pipeline, compact metadata seal, and fault-injection rollback."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import transactions
from writer import Overlay


class MockV3Engine:
    def __init__(self, disk_buf: bytearray, *, fail_on_call: str | None = None, fail_flush: bool = False):
        self.disk = disk_buf
        self.fail_on_call = fail_on_call
        self.fail_flush = fail_flush
        self.calls: list[str] = []
        self.seal_after_size = 0
        self.commit_events: list[dict] = []

    def call(self, op, _progress=None, _timeout=None, **kwargs):
        self.calls.append(op)
        if self.fail_on_call == op:
            raise OSError(f'injected failure on {op}')
        if op == 'seal_stream':
            before_p = Path(kwargs['before_file'])
            after_p = Path(kwargs['after_file'])
            chunks = kwargs['chunks']
            compact = bool(kwargs.get('compact_meta', False))
            before_out = bytearray()
            after_out = bytearray()
            res_chunks = []
            for c in chunks:
                if c.get('free_alloc') and compact:
                    res_chunks.append({
                        'before_sha256': '',
                        'after_sha256': '',
                        'before_offset': 0,
                        'after_offset': 0,
                        'free_alloc': True,
                    })
                    continue
                off = c['offset']
                cnt = c['count']
                with open(c['src_file'], 'rb') as sf:
                    sf.seek(c['src_offset'])
                    after_plain = sf.read(cnt)
                before_plain = bytes(self.disk[off:off + cnt])
                b_off = len(before_out)
                a_off = len(after_out)
                before_out.extend(before_plain)
                after_out.extend(after_plain)
                res_chunks.append({
                    'before_sha256': hashlib.sha256(before_plain).hexdigest(),
                    'after_sha256': hashlib.sha256(after_plain).hexdigest(),
                    'before_offset': b_off,
                    'after_offset': a_off,
                    'free_alloc': False,
                })
            before_p.write_bytes(bytes(before_out))
            after_p.write_bytes(bytes(after_out))
            self.seal_after_size = len(after_out)
            return {'chunks': res_chunks}

        if op == 'commit_stream':
            chunks = kwargs['chunks']
            after_p = Path(kwargs['after_file'])
            total = len(chunks)
            total_bytes = sum(c['count'] for c in chunks)
            done_bytes = 0
            expected = []
            for idx, c in enumerate(chunks, 1):
                off = c['offset']
                cnt = c['count']
                if c.get('free_alloc'):
                    with open(c['src_file'], 'rb') as sf:
                        sf.seek(c['src_offset'])
                        data = sf.read(cnt)
                else:
                    with after_p.open('rb') as af:
                        af.seek(c['after_offset'])
                        data = af.read(cnt)
                    assert hashlib.sha256(data).hexdigest() == c['after_sha256']
                self.disk[off:off + cnt] = data
                expected.append(hashlib.sha256(data).hexdigest())
                done_bytes += cnt
                ev = {'subphase': 'write', 'protocol': 'v3', 'done': idx, 'total': total, 'bytes': done_bytes, 'total_bytes': total_bytes}
                self.commit_events.append(ev)
                if _progress:
                    _progress(ev)

            flush_ev = {'subphase': 'flushing', 'protocol': 'v3', 'done': total, 'total': total, 'bytes': total_bytes, 'total_bytes': total_bytes, 'message': '正在同步 U 盘闪存缓存…'}
            self.commit_events.append(flush_ev)
            if _progress:
                _progress(flush_ev)
            if self.fail_flush:
                raise OSError('injected F_FULLFSYNC + fsync failure')

            vbytes = 0
            for idx, c in enumerate(chunks, 1):
                off = c['offset']
                cnt = c['count']
                actual = bytes(self.disk[off:off + cnt])
                assert hashlib.sha256(actual).hexdigest() == expected[idx - 1]
                vbytes += cnt
                vev = {'subphase': 'verify_disk', 'protocol': 'v3', 'done': idx, 'total': total, 'bytes': vbytes, 'total_bytes': total_bytes}
                self.commit_events.append(vev)
                if _progress:
                    _progress(vev)
            return {'bytes': total_bytes, 'regions': total}

        if op == 'rollback_stream':
            before_p = Path(kwargs['before_file'])
            after_p = Path(kwargs['after_file'])
            for c in kwargs['chunks']:
                if c.get('free_alloc'):
                    continue
                off = c['offset']
                cnt = c['count']
                b_off = c.get('before_offset', c.get('payload_offset', 0))
                a_off = c.get('after_offset', c.get('payload_offset', 0))
                with before_p.open('rb') as bf, after_p.open('rb') as af:
                    bf.seek(b_off)
                    bdata = bf.read(cnt)
                    af.seek(a_off)
                    adata = af.read(cnt)
                cur = bytes(self.disk[off:off + cnt])
                if cur != bdata:
                    for s in range(0, cnt, 512):
                        if cur[s:s + 512] not in (bdata[s:s + 512], adata[s:s + 512]):
                            raise OSError('未知扇区变化')
                    self.disk[off:off + cnt] = bdata
            return {'restored_regions': len(kwargs['chunks'])}

        raise ValueError(f'unexpected op {op}')


def test_commit_stream_v3_and_compact_meta():
    disk_size = 24 * 1024 * 1024
    disk_buf = bytearray(disk_size)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'rec'
        stage = Path(tmp) / 'stage'
        stage.mkdir()

        class _MemVol:
            def seek(self, o): self.p = o
            def read(self, n): return bytes(disk_buf[self.p:self.p + n])

        ov = Overlay(_MemVol(), disk_size, stage, skip_full_base_read=True)
        # Write 4 KiB metadata at 1 MiB (!free_alloc) and 64 KiB data at 17 MiB (free_alloc)
        ov.seek(1024 * 1024)
        ov.write(b'META' * 1024)
        ov.seek(17 * 1024 * 1024)
        ov.write(b'DATA' * 16384)

        # Bitmap: all zeros (free)
        bm = bytearray(1024)
        eng = MockV3Engine(disk_buf)
        info = {'fingerprint': 'fp1', 'size': disk_size, 'kind': 2, 'stream_v2': True, 'commit_stream': True, 'max_write_chunk': 8 * 1024 * 1024}
        events = []
        res = transactions.commit(eng, info, ov, 'put', event_progress=events.append, root=root, base_bitmap=bytes(bm), cluster_size=4096)
        ov.close()

        assert res['regions'] == 2
        assert not (Path(res['backup']) / 'staged_after.tmp').exists()
        assert eng.seal_after_size == 4096, f'compact after.bin must only hold !free_alloc (4096B), got {eng.seal_after_size}'
        subphases = [e.get('subphase') for e in eng.commit_events]
        assert 'flushing' in subphases and subphases.index('flushing') < subphases.index('verify_disk')
        assert all(e.get('protocol') == 'v3' for e in events)
        assert disk_buf[17 * 1024 * 1024:17 * 1024 * 1024 + 8] == b'DATADATA'


def test_commit_stream_flush_failure_rollback_and_legacy_manifest():
    disk_size = 24 * 1024 * 1024
    disk_buf = bytearray(disk_size)
    disk_buf[1024 * 1024:1024 * 1024 + 4096] = b'ORIG' * 1024
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'rec'
        stage = Path(tmp) / 'stage'
        stage.mkdir()

        class _MemVol:
            def seek(self, o): self.p = o
            def read(self, n): return bytes(disk_buf[self.p:self.p + n])

        ov = Overlay(_MemVol(), disk_size, stage, skip_full_base_read=True)
        ov.seek(1024 * 1024)
        ov.write(b'NEWM' * 1024)
        ov.seek(17 * 1024 * 1024)
        ov.write(b'NEWD' * 1024)
        eng = MockV3Engine(disk_buf, fail_flush=True)
        info = {'fingerprint': 'fp2', 'size': disk_size, 'kind': 2, 'stream_v2': True, 'commit_stream': True}
        try:
            transactions.commit(eng, info, ov, 'put', root=root, base_bitmap=bytearray(1024), cluster_size=4096)
            assert False, 'expected OSError on flush failure'
        except OSError:
            pass
        finally:
            ov.close()

        assert disk_buf[1024 * 1024:1024 * 1024 + 4096] == b'ORIG' * 1024, 'metadata must roll back'
        manifests = list(root.glob('*/manifest.json'))
        assert len(manifests) == 1
        m = json.loads(manifests[0].read_text())
        assert m['state'] == 'rolled_back'


def test_uncommitted_manifest_preserved_during_pruning():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for state in ('sealing', 'prepared', 'writing', 'rollback_required'):
            d = root / f'tx-{state}'
            d.mkdir()
            (d / 'manifest.json').write_text(json.dumps({'state': state}))
            (d / 'before.bin').write_bytes(b'x' * 1024)
        transactions.prune_completed_recovery(root, max_age_days=0, max_bytes=0)
        for state in ('sealing', 'prepared', 'writing', 'rollback_required'):
            assert (root / f'tx-{state}' / 'manifest.json').exists()


if __name__ == '__main__':
    test_commit_stream_v3_and_compact_meta()
    test_commit_stream_flush_failure_rollback_and_legacy_manifest()
    test_uncommitted_manifest_preserved_during_pruning()
    print('ALL COMMIT_STREAM & RECOVERY TESTS PASSED!')
