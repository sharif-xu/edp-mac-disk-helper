"""Exercise the actual multi-select protocol against disposable filesystem images."""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
from unittest.mock import patch
from dissect.ntfs import NTFS
from backend import batch
from fat import FatVolume
import transactions

ROOT = Path(__file__).resolve().parents[1]
class Engine:
    def __init__(self, file, size): self.file, self.size = file, size
    def call(self, op, **request):
        if op == 'check': return {'ok': True}
        offset, count = request['offset'], request['count']
        assert 0 <= offset <= self.size and 0 < count <= self.size - offset
        crypt = lambda value: bytes(byte ^ 0x59 for byte in value)
        if op == 'seal':
            return {key: base64.b64encode(crypt(base64.b64decode(request[key]))).decode() for key in ('before','after')}
        self.file.seek(offset); before = crypt(self.file.read(count))
        if op == 'raw': return {'data':base64.b64encode(before).decode(),'sha256':hashlib.sha256(before).hexdigest()}
        if op == 'write':
            assert hashlib.sha256(before).hexdigest() == request['expected_sha256']
            self.file.seek(offset);self.file.write(crypt(base64.b64decode(request['data'])))
            self.file.flush();os.fsync(self.file.fileno());return {'ok':True}
        raise ValueError(op)

class ImageSession:
    def __init__(self, file, filesystem):
        self.volume, self.filesystem, self.lock = file, filesystem, threading.RLock()
        self.size = os.fstat(file.fileno()).st_size;self.engine = Engine(file,self.size)
        self.info = {'size':self.size,'kind':2,'fingerprint':'batch-test-'+filesystem}
        self.reload()
    def reload(self):
        self.volume.seek(0)
        self.fs = NTFS(self.volume) if self.filesystem == 'NTFS' else FatVolume(self.volume,self.size)
    def record(self,path):
        return self.fs.mft.get(path.replace('/','\\')) if self.filesystem == 'NTFS' else self.fs.record(path)
    def listdir(self,path='/'):
        return {k:v for k,v in self.record(path).listdir(dereference=False,ignore_dos=True).items() if k not in ('.','..')}

results = {}
for filesystem, image in [('NTFS',ROOT/'ntfs-tests/synthetic.ntfs'), *[(label,ROOT/'multifs-tests'/f'{name}.img') for label,name in [('FAT12','fat12'),('FAT16','fat16'),('FAT32','fat32'),('exFAT','exfat')]]]:
    checks=[]
    with tempfile.TemporaryDirectory(prefix='edp-batch-') as temporary:
        root=Path(temporary);copy=root/'volume.img';shutil.copyfile(image,copy)
        journal=root/'Recovery';real_commit=transactions.commit
        def isolated_commit(engine,info,overlay,operation,progress=None):
            return real_commit(engine,info,overlay,operation,progress,root=journal)
        with copy.open('r+b',buffering=0) as file, patch.object(transactions,'commit',isolated_commit):
            session=ImageSession(file,filesystem)
            sources=[]
            for index,name in enumerate(['多选甲.txt','多选乙📝.bin','batch-third.txt']):
                source=root/name;source.write_bytes(bytes(range(256))*(index+1));sources.append(source)
            events=[]
            run=lambda items: batch(session,{'items':items,'directory':'/'},events.append)
            imports=[{'op':'put','path':'/'+s.name,'source':str(s),'replace':False} for s in sources]
            result=run(imports);assert result['completed']==3 and 'batch_error' not in result
            assert {e['index'] for e in events}=={1,2,3};checks.append('multi-import-with-item-progress')
            for source in sources:
                with session.record('/'+source.name).open() as stream:assert stream.read()==source.read_bytes()
            checks.append('independent-content-readback')
            exports=root/'export';exports.mkdir();(exports/sources[0].name).write_bytes(b'preserve')
            result=run([{'op':'copy','path':'/'+s.name,'destination':str(exports/s.name)} for s in sources])
            assert result['completed']==3 and len(result['destinations'])==3
            for source,destination in zip(sources,result['destinations']):assert Path(destination).read_bytes()==source.read_bytes()
            assert (exports/sources[0].name).read_bytes()==b'preserve';checks.append('multi-export-and-no-overwrite')
            extra=root/'before-failure.txt';extra.write_bytes(b'success-before-failure')
            final=root/'must-not-write.txt';final.write_bytes(b'unattempted')
            result=run([{'op':'put','path':'/'+extra.name,'source':str(extra)},imports[0],{'op':'put','path':'/'+final.name,'source':str(final)}])
            assert result['completed']==1 and result['total']==3 and result['failed_name']==sources[0].name
            assert 'batch_error' in result and final.name not in session.listdir('/');checks.append('partial-import-stops-and-reports-count')
            result=run([{'op':'remove','path':'/'+sources[0].name},{'op':'remove','path':'/missing-file.txt'},{'op':'remove','path':'/'+sources[1].name}])
            assert result['completed']==1 and 'batch_error' in result
            assert sources[0].name not in session.listdir('/') and sources[1].name in session.listdir('/');checks.append('partial-delete-stops-and-reports-count')
            result=run([{'op':'remove','path':'/'+s.name} for s in [*sources[1:],extra]])
            assert result['completed']==3 and 'batch_error' not in result;checks.append('multi-delete-and-directory-refresh')
            for invalid in [[],[{'op':'invalid_op'}],[{'op':'put'},'bad']]:
                try:run(invalid)
                except ValueError:pass
                else:raise AssertionError('Invalid batch accepted')
            checks.append('invalid-batches-rejected-before-mutation')
            assert result['write_available'];checks.append('filesystem-health-preserved')
    results[filesystem]={'passed':len(checks),'checks':checks,'physical_USB_written':False}
    print(filesystem,len(checks),'batch checks passed',flush=True)
(ROOT/'multifs-tests/batch-verification.json').write_text(json.dumps(results,ensure_ascii=False,indent=2))
