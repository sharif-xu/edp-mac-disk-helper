import os, sys, time, shutil, tempfile, hashlib, json, argparse
from pathlib import Path
from types import SimpleNamespace

parser = argparse.ArgumentParser()
parser.add_argument('--target-dir', required=True, help="Directory containing target version modules")
parser.add_argument('--tag', required=True, help="Tag for this benchmark run")
args = parser.parse_args()

target_dir = Path(args.target_dir).resolve()
assert target_dir.exists(), f"Target dir does not exist: {target_dir}"

# Force isolated sys.path: only target_dir/vendor, target_dir, and python standard lib
stdlib_paths = [p for p in sys.path if 'site-packages' not in p and 'ntfs-adapter' not in p and 'benchmarks' not in p]
sys.path = [str(target_dir / 'vendor'), str(target_dir)] + stdlib_paths

# Clear any cached imports
for mod in ['writer', 'transactions', 'service', 'adapter', 'fat']:
    sys.modules.pop(mod, None)

import writer
import transactions
import service
from dissect.ntfs import NTFS

# Verify modules are strictly loaded from target_dir
loaded_modules = {}
for mod_name, mod in [('writer', writer), ('transactions', transactions), ('service', service)]:
    mod_file = Path(mod.__file__).resolve()
    assert str(mod_file).startswith(str(target_dir)), f"Isolation breach! {mod_name} loaded from {mod_file}, not {target_dir}"
    sha = hashlib.sha256(mod_file.read_bytes()).hexdigest()
    loaded_modules[mod_name] = {'path': str(mod_file), 'sha256': sha}

# Verify dylib path
dylib_path = target_dir / 'libedp_ntfs_writer.dylib'
assert dylib_path.exists(), f"Missing dylib in {target_dir}"
dylib_sha = hashlib.sha256(dylib_path.read_bytes()).hexdigest()
loaded_modules['libedp_ntfs_writer'] = {'path': str(dylib_path), 'sha256': dylib_sha}

root = Path(__file__).resolve().parents[1] / 'ntfs-tests'
base_image = root / 'synthetic.ntfs'
bench_image = root / f'bench-{args.tag}.ntfs'
shutil.copyfile(base_image, bench_image)

translation = bytes.maketrans(bytes(range(256)), bytes(x ^ 0x59 for x in range(256)))
def enc(data): return data.translate(translation)

class MockEngine:
    def __init__(self, f):
        self.f = f
        self.calls = 0
    def call(self, op, **req):
        if op == 'check': return {'ok': True}
        if op == 'write_batch':
            import base64
            for item in req['items']:
                data = base64.b64decode(item['data'])
                self.calls += 1
                self.f.seek(item['offset'])
                self.f.write(enc(data))
            self.f.flush(); os.fsync(self.f.fileno())
            return {'ok': True}
        offset = req['offset']; count = req['count']
        if op == 'seal':
            import base64
            b = enc(base64.b64decode(req['before']))
            a = enc(base64.b64decode(req['after']))
            return {'before': base64.b64encode(b).decode(), 'after': base64.b64encode(a).decode()}
        self.f.seek(offset)
        before = enc(self.f.read(count))
        if op == 'raw':
            import base64
            return {'data': base64.b64encode(before).decode(), 'sha256': hashlib.sha256(before).hexdigest()}
        if op == 'write':
            import base64
            data = base64.b64decode(req['data'])
            self.calls += 1
            self.f.seek(offset)
            self.f.write(enc(data))
            self.f.flush(); os.fsync(self.f.fileno())
            return {'ok': True}
        raise ValueError(op)

file_handle = bench_image.open('r+b', buffering=0)
engine = MockEngine(file_handle)
session = SimpleNamespace(
    engine=engine,
    volume=file_handle,
    size=bench_image.stat().st_size,
    lock=service.threading.RLock(),
    info={'size': bench_image.stat().st_size, 'kind': 2, 'fingerprint': f'bench-{args.tag}', 'batch_write': True}
)
recovery_dir = root / f'journal-bench-{args.tag}'
recovery_dir.mkdir(exist_ok=True)

def write_file(dest_path, data):
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        src = Path(tmp) / 'upload.bin'
        src.write_bytes(data)
        overlay = writer.staged_operation(session, 'put', {'path': dest_path, 'source': str(src), 'replace': True}, tmp)
        try:
            transactions.commit(engine, session.info, overlay, 'put', root=recovery_dir)
        finally:
            overlay.close()

def read_file(path):
    file_handle.seek(0)
    nt = NTFS(file_handle)
    return nt.mft.get(path.replace('/', '\\')).open().read()

results = {
    'tag': args.tag,
    'target_dir': str(target_dir),
    'loaded_modules': loaded_modules,
    'small_files_write_sec': 0,
    'small_files_write_kb_s': 0,
    'small_files_read_sec': 0,
    'small_files_read_kb_s': 0,
    'large_file_write_sec': 0,
    'large_file_write_mb_s': 0,
    'large_file_read_sec': 0,
    'large_file_read_mb_s': 0,
    'service_readonly_checks_sec': 0,
    'integrity_verified': True
}

try:
    # 1. Small files (30 files x 16 KB)
    small_count = 30
    small_size = 16 * 1024
    small_payloads = [os.urandom(small_size) for _ in range(small_count)]
    
    t0 = time.perf_counter()
    for i in range(small_count):
        write_file(f'/small_{i}.bin', small_payloads[i])
    t_small_write = time.perf_counter() - t0
    results['small_files_write_sec'] = round(t_small_write, 4)
    results['small_files_write_kb_s'] = round((small_count * small_size / 1024) / t_small_write, 2)

    # 2. Small files read
    t0 = time.perf_counter()
    for i in range(small_count):
        data = read_file(f'/small_{i}.bin')
        if hashlib.sha256(data).digest() != hashlib.sha256(small_payloads[i]).digest():
            results['integrity_verified'] = False
    t_small_read = time.perf_counter() - t0
    results['small_files_read_sec'] = round(t_small_read, 4)
    results['small_files_read_kb_s'] = round((small_count * small_size / 1024) / t_small_read, 2)

    # 3. Large file (4 MB)
    large_size = 4 * 1024 * 1024
    large_payload = os.urandom(large_size)
    t0 = time.perf_counter()
    write_file('/large_bench.bin', large_payload)
    t_large_write = time.perf_counter() - t0
    results['large_file_write_sec'] = round(t_large_write, 4)
    results['large_file_write_mb_s'] = round((large_size / (1024 * 1024)) / t_large_write, 2)

    # 4. Large file read
    t0 = time.perf_counter()
    read_back = read_file('/large_bench.bin')
    t_large_read = time.perf_counter() - t0
    if hashlib.sha256(read_back).digest() != hashlib.sha256(large_payload).digest():
        results['integrity_verified'] = False
    results['large_file_read_sec'] = round(t_large_read, 4)
    results['large_file_read_mb_s'] = round((large_size / (1024 * 1024)) / t_large_read, 2)

    # 5. Service readonly status checks (100 times)
    prov = service.Provider(session)
    t0 = time.perf_counter()
    for _ in range(100):
        _ = prov.is_readonly()
    t_service = time.perf_counter() - t0
    results['service_readonly_checks_sec'] = round(t_service, 4)

    print(json.dumps(results))
finally:
    file_handle.close()
    if bench_image.exists():
        bench_image.unlink()
    if recovery_dir.exists():
        shutil.rmtree(recovery_dir, ignore_errors=True)
