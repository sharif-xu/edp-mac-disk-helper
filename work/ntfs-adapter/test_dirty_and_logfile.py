import os, sys, shutil, tempfile, hashlib, json
from pathlib import Path
from types import SimpleNamespace

# Ensure vendor dependencies are in path
vendor = Path(__file__).resolve().parent / '.venv/lib/python3.12/site-packages'
if str(vendor) not in sys.path:
    sys.path.insert(0, str(vendor))

from dissect.ntfs import NTFS
import writer
import transactions

root = Path(__file__).resolve().parents[1] / 'ntfs-tests'
base_image = root / 'synthetic.ntfs'

translation = bytes.maketrans(bytes(range(256)), bytes(x ^ 0x59 for x in range(256)))
def enc(data): return data.translate(translation)

class Engine:
    def __init__(self, f, size):
        self.file = f
        self.size = size
        self.calls = 0
    def call(self, op, **req):
        if op == 'check': return {'ok': True}
        if op == 'write_batch':
            import base64
            for item in req['items']:
                data = base64.b64decode(item['data'])
                self.calls += 1
                self.file.seek(item['offset'])
                self.file.write(enc(data))
            self.file.flush(); os.fsync(self.file.fileno())
            return {'ok': True}
        offset = req['offset']; count = req['count']
        if op == 'seal':
            import base64
            b = enc(base64.b64decode(req['before']))
            a = enc(base64.b64decode(req['after']))
            return {'before': base64.b64encode(b).decode(), 'after': base64.b64encode(a).decode()}
        self.file.seek(offset)
        before = enc(self.file.read(count))
        if op == 'raw':
            import base64
            return {'data': base64.b64encode(before).decode(), 'sha256': hashlib.sha256(before).hexdigest()}
        if op == 'write':
            import base64
            data = base64.b64decode(req['data'])
            self.calls += 1
            self.file.seek(offset)
            self.file.write(enc(data))
            self.file.flush(); os.fsync(self.file.fileno())
            return {'ok': True}
        raise ValueError(op)

print("=== 隔离镜像脏卷与未清日志安全测试 ===")

# --- TEST 1: 脏卷（VOLUME_IS_DIRTY）可读写且不抹除脏位测试 ---
print("\n--- 1. 脏卷测试 (VOLUME_IS_DIRTY=1) ---")
dirty_image = root / 'test-dirty-volume.ntfs'
shutil.copyfile(base_image, dirty_image)

# 在镜像上设置 VOLUME_IS_DIRTY (MFT 记录 $Volume 的 $VOLUME_INFORMATION 标志位，主 MFT 偏移 19890，镜像 67108274)
with dirty_image.open('r+b') as f:
    for flags_offset in (19890, 67108274):
        f.seek(flags_offset)
        orig_flags = int.from_bytes(f.read(2), 'little')
        dirty_flags = orig_flags | 0x0001 # 设置 VOLUME_IS_DIRTY
        f.seek(flags_offset)
        f.write(dirty_flags.to_bytes(2, 'little'))
    f.flush()

# 现在打开这个已标记为脏卷的镜像
f_dirty = dirty_image.open('r+b', buffering=0)
eng_dirty = Engine(f_dirty, dirty_image.stat().st_size)
sess_dirty = SimpleNamespace(
    engine=eng_dirty, volume=f_dirty, size=dirty_image.stat().st_size,
    info={'size': dirty_image.stat().st_size, 'kind': 2, 'fingerprint': 'test-dirty', 'batch_write': True}
)
recovery_dirty = root / 'journal-test-dirty'
recovery_dirty.mkdir(exist_ok=True)

try:
    # 检查状态
    st = writer.write_status(sess_dirty)
    print(f"脏卷检查状态: available={st['available']}, volume_flags={st['health']['volume_flags']}")
    assert st['available'] == True, "脏卷未能开放可写！"
    assert (st['health']['volume_flags'] & 1) == 1, "脏卷标志未被正确识别为 1"
    print("PASS: 脏卷成功开放读写，未被强制拦截为只读")

    # 执行写入测试
    test_data = b"Hello from dirty NTFS volume test! " * 500
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        src = Path(tmp) / 'dirty_input.txt'
        src.write_bytes(test_data)
        overlay = writer.staged_operation(sess_dirty, 'put', {'path': '/dirty_test.txt', 'source': str(src)}, tmp)
        commit_res = transactions.commit(eng_dirty, sess_dirty.info, overlay, 'put', root=recovery_dirty)
        overlay.close()
    
    print(f"写入事务提交成功: {commit_res}")
    
    # 验证读取
    f_dirty.seek(0)
    nt_check = NTFS(f_dirty)
    read_back = nt_check.mft.get('dirty_test.txt').open().read()
    assert read_back == test_data, "写入数据读取不一致！"
    print("PASS: 脏卷写入数据完整读出且 SHA256 校验一致")

    # 验证脏卷标志是否未被清除（不静默抹除脏位）
    st_after = writer.write_status(sess_dirty)
    assert (st_after['health']['volume_flags'] & 1) == 1, "脏卷标志被静默清除了！"
    print("PASS: 写入后 VOLUME_IS_DIRTY 标志完好保留在磁盘上，未被静默清除")

    # 验证恢复记录保留
    rec_dirs = list(recovery_dirty.iterdir())
    assert any((d / 'before.bin').exists() for d in rec_dirs), "before.bin 恢复记录缺失！"
    print("PASS: 脏卷写入事务恢复记录 before.bin 完好保留")
finally:
    f_dirty.close()
    if dirty_image.exists(): dirty_image.unlink()
    if recovery_dirty.exists(): shutil.rmtree(recovery_dirty, ignore_errors=True)

# --- TEST 2: 未清日志（Unclean $LogFile）保护测试 ---
print("\n--- 2. 未清日志测试 (Unclean LogFile) ---")
unclean_image = root / 'test-unclean-log.ntfs'
shutil.copyfile(base_image, unclean_image)

# 将 $LogFile 首个页面置为非空但非干净 restart page，模拟存在未提交/未清日志操作
with unclean_image.open('r+b') as f:
    f.seek(67108864) # $LogFile 数据起始位置 (LCN 16384 * 4096)
    f.write(b'RCRD\x00\x00\x00\x00' + b'\x12' * 504)
    f.flush()

f_unclean = unclean_image.open('r+b', buffering=0)
eng_unclean = Engine(f_unclean, unclean_image.stat().st_size)
sess_unclean = SimpleNamespace(
    engine=eng_unclean, volume=f_unclean, size=unclean_image.stat().st_size,
    info={'size': unclean_image.stat().st_size, 'kind': 2, 'fingerprint': 'test-unclean', 'batch_write': True}
)

try:
    st_log = writer.write_status(sess_unclean)
    print(f"未清日志检查状态: available={st_log['available']}, reason={st_log['reason']}")
    assert st_log['available'] == False, "未清日志卷被错误开放写入！"
    assert "日志" in st_log['reason'], f"未清日志原因不准确: {st_log['reason']}"
    print("PASS: 未清日志卷被严格保持只读保护，未静默重置日志，并向用户提示原因")
finally:
    f_unclean.close()
    if unclean_image.exists(): unclean_image.unlink()

print("\n==========================================")
print("ALL DIRTY VOLUME & UNCLEAN LOGFILE TESTS PASSED!")
