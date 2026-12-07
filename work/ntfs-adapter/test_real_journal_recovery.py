#!/usr/bin/env python3
"""Rigorous verification of True Journal Replay, Data Integrity, Rollback, and Lossy Reset on Isolated NTFS 2.0 Image."""
import os
import sys
import shutil
import hashlib
import json
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

# Ensure vendor dependencies are in path
adapter_dir = Path(__file__).resolve().parent
vendor = adapter_dir / '.venv/lib/python3.12/site-packages'
if str(vendor) not in sys.path:
    sys.path.insert(0, str(vendor))
if str(adapter_dir) not in sys.path:
    sys.path.insert(0, str(adapter_dir))

from dissect.ntfs import NTFS
import writer
import transactions

tests_dir = adapter_dir.parent / 'ntfs-tests'
source_image = tests_dir / 'test-partition-2.0.raw'
baseline_path = tests_dir / 'recovery-baseline.json'

translation = bytes.maketrans(bytes(range(256)), bytes(x ^ 0x59 for x in range(256)))
def enc(data): return data.translate(translation)

class MockEngine:
    def __init__(self, f, size, fail_once=None):
        self.file = f
        self.size = size
        self.fail_once = fail_once
        self.calls = 0

    def call(self, op, **req):
        if op == 'check': return {'ok': True}
        offset = req.get('offset', 0)
        count = req.get('count', 0)
        if op == 'seal':
            import base64
            b = enc(base64.b64decode(req['before']))
            a = enc(base64.b64decode(req['after']))
            return {'before': base64.b64encode(b).decode(), 'after': base64.b64encode(a).decode()}
        if op == 'raw':
            import base64
            self.file.seek(offset)
            before = enc(self.file.read(count))
            return {'data': base64.b64encode(before).decode(), 'sha256': hashlib.sha256(before).hexdigest()}
        if op == 'write':
            self.calls += 1
            if self.fail_once is not None and self.calls == self.fail_once:
                raise OSError('Simulated transient hardware write error')
            import base64
            data = base64.b64decode(req['data'])
            self.file.seek(offset)
            self.file.write(enc(data))
            self.file.flush()
            os.fsync(self.file.fileno())
            return {'ok': True}
        raise ValueError(op)


def test_true_journal_replay_and_integrity():
    print("\n=======================================================")
    print("TEST 1: 真正重放 NTFS 2.0 事务日志与全量数据完整性校验")
    print("=======================================================")

    test_raw = tests_dir / 'test-replay-run.raw'
    if test_raw.exists(): test_raw.unlink()
    # Fast APFS clone
    ret = os.system(f"cp -c '{source_image}' '{test_raw}'")
    assert ret == 0, "Failed to clone isolated image"

    size = test_raw.stat().st_size
    f = test_raw.open('r+b', buffering=0)
    engine = MockEngine(f, size)

    sess = SimpleNamespace(
        engine=engine, volume=f, size=size, filesystem='NTFS',
        lock=threading.RLock(),
        info={'size': size, 'kind': 2, 'fingerprint': 'test-replay-fingerprint', 'device_id': 'test-dev-1', 'batch_write': False},
        reload=lambda: None
    )

    # 1. 验证回放前的只读状态
    pre_status = writer.write_status(sess)
    print("1. 回放前状态检查:")
    print(f"   - write_available: {pre_status['available']}")
    print(f"   - reason: {pre_status['reason']}")
    print(f"   - can_recover: {pre_status['can_recover']}")
    print(f"   - health: {pre_status['health']}")
    assert pre_status['available'] is False, "回放前必须为只读状态"
    assert pre_status['can_recover'] is True, "必须识别为可恢复日志状态"
    assert pre_status['health']['log_major'] == 2 and pre_status['health']['log_minor'] == 0, "必须是真实 NTFS 2.0 日志"
    assert pre_status['health']['log_clean'] is False, "日志必须包含未清状态"

    # 2. 执行真正的日志重放
    print("\n2. 执行真正日志重放 (True Journal Replay)...")
    outcome = writer.recover_ntfs_journal(sess, mode='replay')
    print("   - 重放完成，返回结果:", outcome)
    assert outcome['actions'] > 0, f"必须真正重放了未提交动作，实际: {outcome['actions']}"
    assert outcome['mode'] == 'replay'
    assert Path(outcome['backup']).exists(), "必须生成了事务恢复备份目录"
    assert (Path(outcome['backup']) / 'before.bin').exists(), "必须保留修改前的扇区备份 before.bin"
    assert (Path(outcome['backup']) / 'manifest.json').exists(), "必须保留事务清单 manifest.json"

    # 3. 验证回放后的读写状态
    f.seek(0)
    post_status = writer.write_status(sess)
    print("\n3. 回放后状态检查:")
    print(f"   - write_available: {post_status['available']}")
    print(f"   - health: {post_status['health']}")
    print(f"   - can_recover: {post_status['can_recover']}")
    assert post_status['available'] is True, "日志回放后必须变为可读写状态"
    assert post_status['can_recover'] is False, "日志回放后不应再显示需要修复"
    assert post_status['health']['log_clean'] is True, "日志头必须已标记为干净"
    assert post_status['health']['log_major'] == 1 and post_status['health']['log_minor'] == 1, "日志版本必须已安全切换为 1.1"

    # 4. 数据完整性比对（与 Windows 离线基准 SHA256 逐一吻合）
    print("\n4. 检验文件系统数据完整性 (SHA256 基准比对):")
    baseline = json.loads(baseline_path.read_text(encoding='utf-8'))
    f.seek(0)
    ntfs = NTFS(f)
    for expected_file in baseline['files']:
        path_str = expected_file['path']
        ntfs_path = path_str.replace('/', '\\')
        record = ntfs.mft.get(ntfs_path)
        with record.open() as stream:
            content = stream.read()
        actual_sha256 = hashlib.sha256(content).hexdigest()
        assert actual_sha256 == expected_file['sha256'], f"文件 {path_str} SHA256 不匹配!"
        assert len(content) == expected_file['size'], f"文件 {path_str} 大小不匹配!"
        print(f"   [PASS] {path_str}: 大小 {len(content)} 字节, SHA256: {actual_sha256[:16]}... 吻合")

    # 5. 在回放恢复后的卷上执行真实写入与校验
    print("\n5. 在已恢复卷上执行真实写入测试 (Put & Mkdir):")
    with tempfile.NamedTemporaryFile('wb', delete=False) as tmp_write:
        test_data = b"Hello True Journal Replay! Verification on isolated NTFS 2.0 image.\n" * 100
        tmp_write.write(test_data)
        tmp_write_path = Path(tmp_write.name)

    try:
        mutate_result = writer.mutate(sess, 'put', {'path': '/replay_success.txt', 'source': str(tmp_write_path)})
        print("   - 写入文件 /replay_success.txt 成功:", mutate_result)
        # 读取校验
        f.seek(0)
        ntfs_after = NTFS(f)
        written_rec = ntfs_after.mft.get('\\replay_success.txt')
        with written_rec.open() as stream:
            written_bytes = stream.read()
        assert written_bytes == test_data, "写入的内容读取不一致"
        print("   [PASS] 读取写入内容与原始数据 100% 吻合")

        mkdir_result = writer.mutate(sess, 'mkdir', {'path': '/ReplayVerifiedDir'})
        print("   - 创建目录 /ReplayVerifiedDir 成功:", mkdir_result)
        f.seek(0)
        dir_rec = NTFS(f).mft.get('\\ReplayVerifiedDir')
        assert dir_rec.is_dir(), "新建项目不是目录"
        print("   [PASS] 目录结构正确")
    finally:
        tmp_write_path.unlink(missing_ok=True)
        f.close()
        test_raw.unlink(missing_ok=True)

    print("\n>>> TEST 1 PASS: 真正日志重放、数据完整性及读写全流程验证通过！\n")


def test_failure_interruption_and_rollback():
    print("\n=======================================================")
    print("TEST 2: 模拟中途写入故障与事务回滚验证")
    print("=======================================================")

    test_raw = tests_dir / 'test-rollback-run.raw'
    if test_raw.exists(): test_raw.unlink()
    ret = os.system(f"cp -c '{source_image}' '{test_raw}'")
    assert ret == 0

    size = test_raw.stat().st_size
    # 记录原始扇区 SHA256 哈希
    with test_raw.open('rb') as f_init:
        init_sample = f_init.read(1024 * 1024) # 前 1MB
        init_sha = hashlib.sha256(init_sample).hexdigest()

    f = test_raw.open('r+b', buffering=0)
    # 模拟在第 2 个扇区写入时突发 I/O 故障
    engine = MockEngine(f, size, fail_once=2)

    sess = SimpleNamespace(
        engine=engine, volume=f, size=size, filesystem='NTFS',
        lock=threading.RLock(),
        info={'size': size, 'kind': 2, 'fingerprint': 'test-rollback-fingerprint', 'device_id': 'test-dev-2', 'batch_write': False},
        reload=lambda: None
    )

    try:
        writer.recover_ntfs_journal(sess, mode='replay')
        assert False, "应当发生注入的写入异常"
    except OSError as exc:
        print(f"1. 捕获到预期的写入中断异常: {exc}")
        assert "写入未完成，已恢复修改前的扇区" in str(exc)

    # 验证回滚后的扇区完全恢复
    f.seek(0)
    post_sample = f.read(1024 * 1024)
    post_sha = hashlib.sha256(post_sample).hexdigest()
    assert post_sha == init_sha, "回滚后数据必须与修改前 100% 保持一致"
    print("2. [PASS] 回滚完成，扇区数据与初始状态完全一致")

    f.close()
    test_raw.unlink(missing_ok=True)
    print("\n>>> TEST 2 PASS: 故障中断自动回滚机制验证通过！\n")


def test_lossy_reset_and_explicit_gate():
    print("\n=======================================================")
    print("TEST 3: 有损重置日志门禁与显式确认验证")
    print("=======================================================")

    test_raw = tests_dir / 'test-reset-run.raw'
    if test_raw.exists(): test_raw.unlink()
    ret = os.system(f"cp -c '{source_image}' '{test_raw}'")
    assert ret == 0

    size = test_raw.stat().st_size
    f = test_raw.open('r+b', buffering=0)
    engine = MockEngine(f, size)

    sess = SimpleNamespace(
        engine=engine, volume=f, size=size, filesystem='NTFS',
        lock=threading.RLock(),
        info={'size': size, 'kind': 2, 'fingerprint': 'test-reset-fingerprint', 'device_id': 'test-dev-3', 'batch_write': False},
        reload=lambda: None
    )

    # 1. 验证未勾选显式确认时拒绝执行
    print("1. 测试未确认显式同意门禁:")
    try:
        writer.recover_ntfs_journal(sess, mode='reset', confirm_lossy=False)
        assert False, "未显式确认必须抛出异常"
    except ValueError as exc:
        print(f"   [PASS] 成功拦截未授权重置: {exc}")
        assert "必须显式确认" in str(exc)

    # 2. 显式确认后执行重置
    print("\n2. 显式确认后执行有损重置...")
    outcome = writer.recover_ntfs_journal(sess, mode='reset', confirm_lossy=True)
    print("   - 重置完成，返回结果:", outcome)
    assert outcome['mode'] == 'reset'
    assert Path(outcome['backup']).exists(), "有损重置也必须保留 before.bin 恢复备份"
    assert (Path(outcome['backup']) / 'before.bin').exists()

    # 3. 验证重置后卷状态
    f.seek(0)
    status = writer.write_status(sess)
    print("\n3. 重置后状态检查:")
    print(f"   - write_available: {status['available']}")
    print(f"   - health: {status['health']}")
    assert status['available'] is True
    assert status['health']['log_clean'] is True

    f.close()
    test_raw.unlink(missing_ok=True)
    print("\n>>> TEST 3 PASS: 有损重置日志门禁、备份与状态切换验证通过！\n")


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='edp-test-rec-') as _tmp_rec:
        transactions.RECOVERY = Path(_tmp_rec)
        test_true_journal_replay_and_integrity()
        test_failure_interruption_and_rollback()
        test_lossy_reset_and_explicit_gate()
    print("\n=======================================================")
    print("ALL RECOVERY TESTS PASSED (100% SUCCESS)!")
    print("=======================================================")
