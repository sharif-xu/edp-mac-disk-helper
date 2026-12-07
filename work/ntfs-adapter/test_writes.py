"""Integration checks against a real, disposable NTFS image (never /dev/disk)."""
from pathlib import Path
from types import SimpleNamespace
import base64,hashlib,json,os,shutil,tempfile
from dissect.ntfs import NTFS
from writer import staged_operation,safe_path,write_status
from transactions import commit,recover

root=Path('../ntfs-tests').resolve()
image=root/'write-suite.ntfs';shutil.copyfile(root/'synthetic.ntfs',image)
translation=bytes.maketrans(bytes(range(256)),bytes(x^0x59 for x in range(256)))
def enc(data):return data.translate(translation)
def encoded(data):return base64.b64encode(data).decode()

class Engine:
    def __init__(self,file):self.file=file;self.calls=0;self.fail_at=None
    def call(self,op,**request):
        if op=='check':return {'ok':True}
        offset=request['offset'];count=request['count']
        assert 0<=offset<=session.size and 0<count<=session.size-offset
        if op=='seal':return {'before':encoded(enc(base64.b64decode(request['before']))),'after':encoded(enc(base64.b64decode(request['after'])))}
        self.file.seek(offset);before=enc(self.file.read(count))
        if op=='raw':return {'data':encoded(before),'sha256':hashlib.sha256(before).hexdigest()}
        if op=='write':
            assert hashlib.sha256(before).hexdigest()==request['expected_sha256']
            data=base64.b64decode(request['data']);self.calls+=1
            self.file.seek(offset)
            if self.fail_at==self.calls:
                self.fail_at=None;self.file.write(enc(data[:512]));self.file.flush();os.fsync(self.file.fileno());raise OSError('Injected interrupted write')
            self.file.write(enc(data));self.file.flush();os.fsync(self.file.fileno());return {'ok':True}
        raise ValueError(op)

file=image.open('r+b',buffering=0)
engine=Engine(file)
session=SimpleNamespace(engine=engine,volume=file,size=image.stat().st_size,
                        info={'size':image.stat().st_size,'kind':2,'fingerprint':'synthetic-write-test'})
recovery=root/'journal-tests';recovery.mkdir(exist_ok=True)
checks=[]

def run(operation,arguments):
    with tempfile.TemporaryDirectory(dir=root) as temp:
        overlay=staged_operation(session,operation,arguments,temp)
        try:result=commit(engine,session.info,overlay,operation,root=recovery)
        finally:overlay.close()
    checks.append(operation);return result

def read(path):
    file.seek(0);return NTFS(file).mft.get(path.replace('/','\\')).open().read()

try:
    source=root/'import-source.bin';source.write_bytes(bytes(range(256))*1800)
    run('mkdir',{'path':'/中文目录'})
    run('put',{'path':'/中文目录/文件📝.bin','source':str(source)})
    assert read('/中文目录/文件📝.bin')==source.read_bytes()
    source.write_bytes(b'grow-data'*250000)
    run('put',{'path':'/中文目录/文件📝.bin','source':str(source),'replace':True})
    assert read('/中文目录/文件📝.bin')==source.read_bytes()
    source.write_bytes(b'shrunk')
    run('put',{'path':'/中文目录/文件📝.bin','source':str(source),'replace':True})
    assert read('/中文目录/文件📝.bin')==b'shrunk'
    run('rename',{'path':'/中文目录/文件📝.bin','destination':'/中文目录/改名.bin'})
    run('rename',{'path':'/中文目录','destination':'/目录已改名'})
    assert read('/目录已改名/改名.bin')==b'shrunk'
    run('mkdir',{'path':'/另一目录'})
    run('rename',{'path':'/目录已改名/改名.bin','destination':'/另一目录/移动.bin'})
    run('remove',{'path':'/目录已改名'})
    try:run('remove',{'path':'/另一目录'})
    except OSError:checks.append('nonempty-folder-deletion-rejected')
    else:raise AssertionError('Nonempty directory was deleted')
    source.write_bytes(b'')
    run('put',{'path':'/空文件.txt','source':str(source)})
    assert read('/空文件.txt')==b''
    for invalid in ('/$MFT','/../escape','/System Volume Information/x','/NUL.txt','/bad:name'):
        try:safe_path(invalid)
        except ValueError:pass
        else:raise AssertionError(invalid)
    checks.append('system-and-invalid-paths-rejected')
    file.seek(0);before=hashlib.file_digest(file,'sha256').digest()
    source.write_bytes(bytes(range(256))*4096)
    engine.fail_at=engine.calls+2
    try:run('put',{'path':'/interrupt.bin','source':str(source)})
    except OSError as error:assert '已恢复' in str(error)
    else:raise AssertionError('Failure injection did not trigger')
    file.seek(0);assert hashlib.file_digest(file,'sha256').digest()==before
    checks.append('partial-sector-write-rollback-identical')
    # Simulate a process death after a recorded, partial first write.
    folder=next(p for p in recovery.iterdir() if p.is_dir() and (p/'manifest.json').exists()
                and json.loads((p/'manifest.json').read_text())['state']=='rolled_back')
    manifest=json.loads((folder/'manifest.json').read_text());entry=manifest['chunks'][0]
    with (folder/'after.bin').open('rb') as f:f.seek(entry['payload_offset']);data=f.read(entry['count'])
    file.seek(entry['offset']);file.write(enc(data[:512]));file.flush();os.fsync(file.fileno())
    manifest['state']='writing';manifest['attempted']=1;(folder/'manifest.json').write_text(json.dumps(manifest))
    assert recover(engine,session.info,root=recovery)==1
    file.seek(0);assert hashlib.file_digest(file,'sha256').digest()==before
    checks.append('restart-recovery-identical')
    result={'passed':len(checks),'checks':checks,'image_bytes':session.size,'physical_USB_written':False}
    (root/'write-verification.json').write_text(json.dumps(result,ensure_ascii=False,indent=2));print(json.dumps(result,ensure_ascii=False,indent=2))
finally:file.close()
