"""FAT12/16/32 and exFAT access through patched FatFs and bounded callbacks."""
from __future__ import annotations
import ctypes,datetime,io,os,struct,threading
from pathlib import Path,PurePosixPath
from types import SimpleNamespace

IO=ctypes.CFUNCTYPE(ctypes.c_int64,ctypes.c_int64,ctypes.c_int64,ctypes.c_void_p)
ENTRY=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_char_p,ctypes.c_uint64,ctypes.c_uint32,ctypes.c_uint32,ctypes.c_uint32)
LOCK=threading.RLock()
TYPES={1:'FAT12',2:'FAT16',3:'FAT32',4:'exFAT'}

def check_name(path):
    if not isinstance(path,str) or not path.startswith('/') or '\0' in path or '\\' in path or any(p in ('.','..') for p in path.split('/')):
        raise ValueError('无效的分区路径。')
    return path.encode('utf-8')

class NativeFat:
    def __init__(self,source,size,readonly=True,root=None):
        LOCK.acquire();self.mounted=False;self.error=None;self.source=source;self.size=size
        try:
            self.lib=ctypes.CDLL(str(Path(root or Path(__file__).parent)/'libedp_fat.dylib'))
            lib=self.lib
            lib.edp_fat_mount.argtypes=[IO,IO,ctypes.c_uint64,ctypes.c_int]
            lib.edp_fat_stat.argtypes=[ctypes.c_char_p,ENTRY];lib.edp_fat_list.argtypes=[ctypes.c_char_p,ENTRY]
            lib.edp_fat_open.argtypes=[ctypes.c_char_p,ctypes.POINTER(ctypes.c_void_p)]
            lib.edp_fat_read.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint32,ctypes.POINTER(ctypes.c_uint32)]
            lib.edp_fat_seek.argtypes=[ctypes.c_void_p,ctypes.c_uint64];lib.edp_fat_close.argtypes=[ctypes.c_void_p]
            lib.edp_fat_put.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_int]
            lib.edp_fat_put_hash.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_int,ctypes.c_void_p]
            lib.edp_fat_statfs.argtypes=[ctypes.POINTER(ctypes.c_uint64),ctypes.POINTER(ctypes.c_uint64)]
            lib.edp_fat_mkdir.argtypes=lib.edp_fat_remove.argtypes=[ctypes.c_char_p]
            lib.edp_fat_rename.argtypes=[ctypes.c_char_p,ctypes.c_char_p]
            @IO
            def read(offset,count,destination):
                try:
                    if offset<0 or count<0 or offset+count>size:raise OSError('读取超出分区范围。')
                    source.seek(offset);remaining=count;address=destination
                    while remaining:
                        part=source.read(min(remaining,1024*1024))
                        if not part:raise OSError('分区数据读取不完整。')
                        ctypes.memmove(address,part,len(part));address+=len(part);remaining-=len(part)
                    return count
                except BaseException as exc:self.error=exc;return -1
            @IO
            def write(offset,count,data):
                try:
                    if readonly:raise OSError('当前会话只读。')
                    if offset<0 or count<0 or offset+count>size:raise OSError('写入超出分区范围。')
                    source.seek(offset);return source.write(ctypes.string_at(data,count))
                except BaseException as exc:self.error=exc;return -1
            self.callbacks=read,write
            self.check(lib.edp_fat_mount(read,write,size,int(readonly)))
            self.mounted=True;self.filesystem=TYPES[lib.edp_fat_type()]
        except BaseException:LOCK.release();raise

    def check(self,result):
        if not result:return
        if self.error:raise OSError(f'FAT/exFAT 访问失败：{self.error}') from self.error
        if result in (4,5):raise FileNotFoundError('找不到指定文件或目录。')
        if result==8:raise FileExistsError('目标名称已存在，请改名或使用“替换所选文件”。')
        reasons={1:'磁盘读取或写入失败',2:'文件系统结构异常',6:'文件名称无效',7:'空间不足、文件只读或文件夹不为空',10:'分区处于只读状态',13:'文件系统不受支持或结构损坏',16:'文件正在使用',17:'文件路径过深或内存不足'}
        raise OSError('FAT/exFAT 操作失败：'+reasons.get(result,f'错误 {result}')+'。')

    def entries(self,path,listing=False):
        values=[]
        @ENTRY
        def entry(name,size,attr,date,time):
            try:
                values.append({'name':name.decode('utf-8'),'size':size,'attr':attr,'date':date,'time':time});return 0
            except BaseException as exc:self.error=exc;return 1
        self.check((self.lib.edp_fat_list if listing else self.lib.edp_fat_stat)(check_name(path),entry))
        return values

    def statfs(self):
        total=ctypes.c_uint64(0);free=ctypes.c_uint64(0)
        self.check(self.lib.edp_fat_statfs(ctypes.byref(total),ctypes.byref(free)))
        return {'total_bytes':int(total.value),'free_bytes':int(free.value)}

    def call(self,operation,*args):
        converted=[os.fsencode(a) if isinstance(a,(str,Path)) else a for a in args]
        self.check(getattr(self.lib,'edp_fat_'+operation)(*converted))

    def close(self):
        if self.mounted:
            self.lib.edp_fat_unmount();self.mounted=False;LOCK.release()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

class FatStream(io.RawIOBase):
    def __init__(self,volume,path,size):
        self.native=NativeFat(volume.source,volume.size);self.handle=ctypes.c_void_p();self.length=size;self.position=0
        self._buf=ctypes.create_string_buffer(1024*1024)
        try:self.native.check(self.native.lib.edp_fat_open(check_name(path),ctypes.byref(self.handle)))
        except BaseException:self.native.close();raise
    def readable(self):return True
    def seekable(self):return True
    def tell(self):return self.position
    def read(self,size=-1):
        if self.closed:raise ValueError('read on closed file')
        remaining=max(0,self.length-self.position);size=remaining if size<0 else min(size,remaining)
        parts=[]
        while size:
            count=min(size,1024*1024);done=ctypes.c_uint32()
            self.native.check(self.native.lib.edp_fat_read(self.handle,self._buf,count,ctypes.byref(done)))
            if not done.value:break
            parts.append(self._buf.raw[:done.value]);self.position+=done.value;size-=done.value
        return b''.join(parts)
    def readinto(self,buffer):
        data=self.read(len(buffer));buffer[:len(data)]=data;return len(data)
    def seek(self,offset,whence=io.SEEK_SET):
        position=offset if whence==io.SEEK_SET else self.position+offset if whence==io.SEEK_CUR else self.length+offset if whence==io.SEEK_END else -1
        if position<0 or position>self.length:raise ValueError('seek outside file')
        self.native.check(self.native.lib.edp_fat_seek(self.handle,position));self.position=position;return position
    def close(self):
        if not self.closed:
            try:
                if self.handle:self.native.check(self.native.lib.edp_fat_close(self.handle));self.handle=None
            finally:self.native.close();super().close()

class FatRecord:
    def __init__(self,volume,path,info):
        self.volume,self.path,self.info=volume,path,info;self.segment=path.casefold()
        date,time=info['date'],info['time']
        try:modified=datetime.datetime(1980+(date>>9),(date>>5)&15,date&31,time>>11,(time>>5)&63,(time&31)*2).astimezone()
        except ValueError:modified=datetime.datetime(1980,1,1).astimezone()
        self.attribute=SimpleNamespace(is_dir=self.is_dir,last_modification_time=modified)
    def is_dir(self):return bool(self.info['attr']&0x10)
    def is_reparse_point(self):return False
    def size(self):return self.info['size']
    def dereference(self):return self
    def listdir(self,**_):
        with NativeFat(self.volume.source,self.volume.size) as native:
            return {i['name']:FatRecord(self.volume,str(PurePosixPath(self.path)/i['name']),i)
                    for i in native.entries(self.path,True) if i['name'] not in ('.','..')}
    def open(self):
        if self.is_dir():raise IsADirectoryError(self.path)
        return FatStream(self.volume,self.path,self.size())

class FatVolume:
    def __init__(self,source,size):self.source,self.size=source,size
    def record(self,path):
        check_name(path)
        if path=='/':return FatRecord(self,path,{'name':'/','size':0,'attr':16,'date':0,'time':0})
        with NativeFat(self.source,self.size) as native:info=native.entries(path)[0]
        return FatRecord(self,path,info)

def write_status(session):
    def read(offset,size):session.volume.seek(offset);return session.volume.read(size)
    boot=read(0,512);reasons=[]
    with NativeFat(session.volume,session.size) as native:filesystem=native.filesystem
    if filesystem=='exFAT':
        flags=struct.unpack_from('<H',boot,106)[0]
        if flags&6:reasons.append('exFAT 未正常关闭或存在介质错误')
        if struct.unpack_from('<H',boot,104)[0]!=0x100 or boot[108]!=9:reasons.append('exFAT 版本或扇区大小不受支持')
        for start in (0,12*512):
            region=read(start,12*512);checksum=0
            for index,value in enumerate(region[:11*512]):
                if index in (106,107,112):continue
                checksum=(((checksum&1)<<31)|(checksum>>1))+value;checksum&=0xffffffff
            if len(region)!=12*512 or region[11*512:]!=struct.pack('<I',checksum)*128:
                reasons.append('exFAT 启动区校验失败');break
    elif filesystem in ('FAT16','FAT32'):
        reserved=struct.unpack_from('<H',boot,14)[0];fat_size=struct.unpack_from('<H',boot,22)[0] or struct.unpack_from('<I',boot,36)[0]
        active=0
        if filesystem=='FAT32':
            flags=struct.unpack_from('<H',boot,40)[0]
            if flags&128:active=flags&15
        fat_start=(reserved+active*fat_size)*512
        if filesystem=='FAT32':
            state=struct.unpack('<I',read(fat_start+4,4))[0]
            if state&0x0c000000!=0x0c000000:reasons.append('FAT32 未正常关闭或记录了磁盘错误')
        else:
            state=struct.unpack('<H',read(fat_start+2,2))[0]
            if state&0xc000!=0xc000:reasons.append('FAT16 未正常关闭或记录了磁盘错误')
    reason='；'.join(reasons)
    if reason:reason+='，当前保留只读访问。请先检查并正常弹出分区。'
    return {'available':not reasons,'reason':reason,'health':{'filesystem':filesystem}}
