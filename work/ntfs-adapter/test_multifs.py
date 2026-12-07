"""Real FAT images, transactional writes and partial-sector failure injection."""
import base64,hashlib,json,os,shutil,tempfile
from pathlib import Path
from types import SimpleNamespace
from fat import FatVolume,NativeFat
from writer import staged_operation,write_status
from transactions import commit,recover

root=Path('../multifs-tests').resolve()
translation=bytes.maketrans(bytes(range(256)),bytes(i^0x59 for i in range(256)))
def enc(data):return data.translate(translation)
def encoded(data):return base64.b64encode(data).decode()
class Engine:
    def __init__(self,file,size):self.file,self.size,self.calls,self.fail_at=file,size,0,None
    def call(self,op,**r):
        if op=='check':return {'ok':True}
        offset,count=r['offset'],r['count'];assert 0<=offset<self.size and 0<count<=self.size-offset
        if op=='seal':return {k:encoded(enc(base64.b64decode(r[k]))) for k in ('before','after')}
        self.file.seek(offset);old=enc(self.file.read(count))
        if op=='raw':return {'data':encoded(old),'sha256':hashlib.sha256(old).hexdigest()}
        if op=='write':
            assert hashlib.sha256(old).hexdigest()==r['expected_sha256'];self.calls+=1;data=base64.b64decode(r['data'])
            self.file.seek(offset)
            if self.calls==self.fail_at:
                self.fail_at=None;self.file.write(enc(data[:512]));self.file.flush();os.fsync(self.file.fileno());raise OSError('Injected partial write')
            self.file.write(enc(data));self.file.flush();os.fsync(self.file.fileno());return {'ok':True}
        raise ValueError(op)

results={}
for filesystem,name in [('FAT12','fat12'),('FAT16','fat16'),('FAT32','fat32'),('exFAT','exfat')]:
    image=root/(name+'-writes.img');shutil.copyfile(root/(name+'.img'),image)
    file=image.open('r+b',buffering=0);size=image.stat().st_size;engine=Engine(file,size)
    session=SimpleNamespace(volume=file,size=size,engine=engine,filesystem=filesystem,
                            info={'size':size,'kind':2,'fingerprint':'image-test-'+name})
    journal=root/('journal-'+name);shutil.rmtree(journal,ignore_errors=True);checks=[]
    source=root/(name+'-source.bin')
    def run(operation,**arguments):
        with tempfile.TemporaryDirectory(dir=root) as temp:
            overlay=staged_operation(session,operation,arguments,temp)
            try:result=commit(engine,session.info,overlay,operation,root=journal)
            finally:overlay.close()
        checks.append(operation);return result
    def read(path):
        with FatVolume(file,size).record(path).open() as stream:return stream.read()
    def digest():file.seek(0);return hashlib.file_digest(file,'sha256').hexdigest()
    def expect_failure(action,phrase=None):
        before=digest()
        try:action()
        except (OSError,ValueError) as error:
            if phrase:assert phrase in str(error),str(error)
        else:raise AssertionError('Expected rejection')
        assert digest()==before
    try:
        assert write_status(session)['available']
        with NativeFat(file,size) as native:assert native.filesystem==filesystem
        run('mkdir',path='/中文目录')
        source.write_bytes(bytes(range(256))*1800)
        run('put',path='/中文目录/文件📝.bin',source=str(source));assert read('/中文目录/文件📝.bin')==source.read_bytes()
        expect_failure(lambda:run('put',path='/中文目录/文件📝.bin',source=str(source)));checks.append('duplicate-rejected-without-write')
        source.write_bytes(b'growth-test'*190000)
        run('put',path='/中文目录/文件📝.bin',source=str(source),replace=True);assert read('/中文目录/文件📝.bin')==source.read_bytes()
        source.write_bytes(b'small')
        run('put',path='/中文目录/文件📝.bin',source=str(source),replace=True);assert read('/中文目录/文件📝.bin')==b'small'
        run('rename',path='/中文目录',destination='/已改名')
        run('mkdir',path='/另一目录')
        run('rename',path='/已改名/文件📝.bin',destination='/另一目录/移动.bin');assert read('/另一目录/移动.bin')==b'small'
        expect_failure(lambda:run('remove',path='/另一目录'));checks.append('nonempty-directory-rejected')
        source.write_bytes(b'');run('put',path='/空文件.txt',source=str(source));assert read('/空文件.txt')==b''
        long_name='多语言é文件'*25+'📝.txt';source.write_bytes(b'long-unicode')
        run('put',path='/'+long_name,source=str(source));assert read('/'+long_name)==source.read_bytes()
        assert long_name in FatVolume(file,size).record('/').listdir()
        run('remove',path='/已改名');run('remove',path='/另一目录/移动.bin');run('remove',path='/另一目录')
        run('mkdir',path='/独立校验');source.write_bytes(bytes(range(256))*300)
        run('put',path='/独立校验/保留📝.bin',source=str(source));assert read('/独立校验/保留📝.bin')==source.read_bytes()
        before=digest();source.write_bytes(b'interrupted'*190000);engine.fail_at=engine.calls+2
        expect_failure(lambda:run('put',path='/中断测试.bin',source=str(source)),'已恢复');checks.append('partial-sector-rollback-identical')
        folder=next(p for p in journal.iterdir() if p.is_dir() and json.loads((p/'manifest.json').read_text())['state']=='rolled_back')
        manifest=json.loads((folder/'manifest.json').read_text());entry=manifest['chunks'][0]
        with (folder/'after.bin').open('rb') as payload:payload.seek(entry['payload_offset']);after=payload.read(entry['count'])
        file.seek(entry['offset']);file.write(enc(after[:512]));file.flush();os.fsync(file.fileno())
        manifest.update(state='writing',attempted=1);(folder/'manifest.json').write_text(json.dumps(manifest))
        assert recover(engine,session.info,root=journal)==1;assert digest()==before;checks.append('restart-recovery-identical')
        if filesystem in ('FAT12','FAT16','FAT32'):
            with source.open('wb') as f:f.truncate(0x100000000)
            expect_failure(lambda:run('put',path='/too-large.bin',source=str(source)),'4 GiB');checks.append('fat-4gib-limit-before-write')
        assert write_status(session)['available']
        # Dirty volume protection, without writing a disk image.
        with tempfile.TemporaryDirectory() as temp:
            from writer import Overlay
            dirty=Overlay(file,size,temp)
            if filesystem=='exFAT':dirty.seek(106);dirty.write(b'\x02\x00')
            elif filesystem in ('FAT16','FAT32'):
                file.seek(14);reserved=int.from_bytes(file.read(2),'little');dirty.seek(reserved*512+(3 if filesystem=='FAT16' else 7));dirty.write(b'\x00')
            else:
                dirty.close();dirty=None
            if dirty is not None:
                assert not write_status(SimpleNamespace(volume=dirty,size=size,filesystem=filesystem))['available'];dirty.close()
        if filesystem!='FAT12':checks.append('dirty-volume-write-protected')
        results[filesystem]={'passed':len(checks),'checks':checks,'physical_USB_written':False,
                             'image':str(image),'retained_file_sha256':hashlib.sha256(bytes(range(256))*300).hexdigest()}
        print(filesystem,len(checks),'checks passed',flush=True)
    finally:file.close()
(root/'verification.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
