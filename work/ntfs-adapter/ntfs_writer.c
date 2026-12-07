/* SPDX-License-Identifier: GPL-2.0-or-later
 * Application bridge to the unmodified NTFS-3G userspace library. */
#include "config.h"
#include "edp_ntfs.h"
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <CommonCrypto/CommonDigest.h>
#include "ntfs-3g/device.h"
#include "ntfs-3g/volume.h"
#include "ntfs-3g/inode.h"
#include "ntfs-3g/attrib.h"
#include "ntfs-3g/dir.h"
#include "ntfs-3g/unistr.h"
#include "ntfs-3g/logfile.h"

typedef edp_session session;

static int d_open(struct ntfs_device *d, int flags) {
    session *s = d->d_private;
    if (NDevOpen(d)) { errno = EBUSY; return -1; }
    if (s->readonly && (flags & O_RDWR)) { errno = EROFS; return -1; }
    NDevSetOpen(d);
    if (!(flags & O_RDWR)) NDevSetReadOnly(d);
    return 0;
}
static int d_close(struct ntfs_device *d) { NDevClearOpen(d); return 0; }
static s64 d_seek(struct ntfs_device *d, s64 offset, int whence) {
    session *s = d->d_private;
    s64 base = whence == SEEK_SET ? 0 : whence == SEEK_CUR ? s->position : whence == SEEK_END ? s->size : -1;
    if (base < 0 || offset < -base || (offset > 0 && base > INT64_MAX-offset)) { errno=EINVAL; return -1; }
    return s->position = base + offset;
}
static s64 d_pread(struct ntfs_device *d, void *buf, s64 count, s64 offset) {
    session *s = d->d_private;
    if (offset < 0 || count < 0 || offset > s->size || count > s->size-offset) { errno=EIO; return -1; }
    s64 result=s->read_callback(offset,count,buf);
    if (result < 0) errno=EIO;
    return result;
}
static s64 d_pwrite(struct ntfs_device *d, const void *buf, s64 count, s64 offset) {
    session *s = d->d_private;
    if (s->readonly || NDevReadOnly(d)) { errno=EROFS; return -1; }
    if (offset < 0 || count < 0 || offset > s->size || count > s->size-offset) { errno=EIO; return -1; }
    s64 result=s->write_callback(offset,count,(void *)buf);
    if (result < 0) errno=EIO;
    return result;
}
static s64 d_read(struct ntfs_device *d, void *buf, s64 count) {
    session *s=d->d_private; s64 n=d_pread(d,buf,count,s->position); if(n>0)s->position+=n; return n;
}
static s64 d_write(struct ntfs_device *d, const void *buf, s64 count) {
    session *s=d->d_private; s64 n=d_pwrite(d,buf,count,s->position); if(n>0)s->position+=n; return n;
}
static int d_sync(struct ntfs_device *d) { NDevClearDirty(d); return 0; }
static int d_stat(struct ntfs_device *d, struct stat *st) {
    session *s=d->d_private; memset(st,0,sizeof(*st)); st->st_mode=S_IFREG|0600; st->st_size=s->size; st->st_blksize=512; return 0;
}
static int d_ioctl(struct ntfs_device *d, unsigned long request, void *arg) { (void)d;(void)request;(void)arg;errno=EOPNOTSUPP;return -1; }
struct ntfs_device_operations edp_device_operations={d_open,d_close,d_seek,d_read,d_write,d_pread,d_pwrite,d_sync,d_stat,d_ioctl};

void edp_safe_device_free(struct ntfs_device *dev) {
    if (dev) {
        NDevClearOpen(dev);
        ntfs_device_free(dev);
    }
}

int edp_ntfs_close(void *handle);
int edp_ntfs_inspect(void *handle,int *values);

void *edp_ntfs_open(io_callback reader, io_callback writer, int64_t size, int readonly) {
    ntfs_set_char_encoding("UTF-8");
    session *s=calloc(1,sizeof(*s)); if(!s)return NULL;
    s->read_callback=reader;s->write_callback=writer;s->size=size;s->readonly=readonly;
    struct ntfs_device *device=ntfs_device_alloc("EDP staged volume",0,&edp_device_operations,s);
    if(!device){free(s);return NULL;}
    s->volume=ntfs_device_mount(device,readonly?NTFS_MNT_RDONLY:NTFS_MNT_NONE);
    if(!s->volume){int e=errno;edp_safe_device_free(device);free(s);errno=e;return NULL;}
    return s;
}
int edp_ntfs_close(void *handle) {
    session *s=handle; if(!s){errno=EINVAL;return -1;}
    int result=ntfs_umount(s->volume,0),e=errno;free(s);errno=e;return result;
}
int edp_ntfs_inspect(void *handle,int *values) {
    session *s=handle;values[0]=le16_to_cpu(s->volume->flags);
    ntfs_inode *ni=ntfs_inode_open(s->volume,FILE_LogFile);if(!ni)return -1;
    ntfs_attr *na=ntfs_attr_open(ni,AT_DATA,AT_UNNAMED,0);if(!na){ntfs_inode_close(ni);return -1;}
    RESTART_PAGE_HEADER *rp=NULL;
    values[1]=ntfs_check_logfile(na,&rp);values[2]=values[1]?ntfs_is_logfile_clean(na,rp):0;
    values[3]=rp?le16_to_cpu(rp->major_ver):-1;values[4]=rp?le16_to_cpu(rp->minor_ver):-1;
    free(rp);ntfs_attr_close(na);ntfs_inode_close(ni);
    values[5]=ntfs_volume_check_hiberfile(s->volume,0)?errno:0;return 0;
}
int edp_ntfs_statfs(void *handle, int64_t *total_bytes, int64_t *free_bytes) {
    session *s=handle;
    if(!s || !s->volume){errno=EINVAL;return -1;}
    if(ntfs_volume_get_free_space(s->volume)){return -1;}
    if(total_bytes)*total_bytes=(int64_t)s->volume->nr_clusters*(int64_t)s->volume->cluster_size;
    if(free_bytes)*free_bytes=(int64_t)s->volume->free_clusters*(int64_t)s->volume->cluster_size;
    return 0;
}
static ntfs_inode *parent_inode(session *s,const char *path,ntfschar **name,int *length) {
    char *copy=strdup(path);if(!copy)return NULL;
    char *slash=strrchr(copy,'/');
    if(!slash || !slash[1]){free(copy);errno=EINVAL;return NULL;}
    *length=ntfs_mbstoucs(slash+1,name);
    if(*length<1 || *length>255){free(*name);*name=NULL;free(copy);errno=EINVAL;return NULL;}
    if(slash==copy)slash[1]=0;else *slash=0;
    ntfs_inode *parent=ntfs_pathname_to_inode(s->volume,NULL,copy);free(copy);
    if(parent && (parent->flags&FILE_ATTR_REPARSE_POINT)){ntfs_inode_close(parent);errno=EOPNOTSUPP;return NULL;}
    return parent;
}
static int permitted(ntfs_inode *ni) {
    if(ni->mft_no<FILE_first_user || (ni->flags&FILE_ATTR_REPARSE_POINT)){errno=EPERM;return 0;}return 1;
}
int edp_ntfs_put_hash(void *handle,const char *path,const char *local,int replace,uint8_t sha256_out[32]) {
    session *s=handle;ntfs_inode *ni=NULL,*parent=NULL;ntfs_attr *attribute=NULL;ntfschar *name=NULL;
    FILE *input=NULL;int length=0,result=-1,saved=0;char *buffer=NULL;
    CC_SHA256_CTX ctx;if(sha256_out)CC_SHA256_Init(&ctx);
    input=fopen(local,"rb");if(!input)goto done;
    ni=ntfs_pathname_to_inode(s->volume,NULL,path);
    if(ni) {
        if(!replace){errno=EEXIST;goto done;}
        if(!permitted(ni) || (ni->mrec->flags&MFT_RECORD_IS_DIRECTORY)){errno=EPERM;goto done;}
    } else {
        if(errno!=ENOENT)goto done;
        parent=parent_inode(s,path,&name,&length);if(!parent)goto done;
        ni=ntfs_create(parent,const_cpu_to_le32(0),name,length,S_IFREG);if(!ni)goto done;
        if(ntfs_inode_close(parent)){parent=NULL;goto done;}parent=NULL;
    }
    attribute=ntfs_attr_open(ni,AT_DATA,AT_UNNAMED,0);if(!attribute)goto done;
    if(ntfs_attr_truncate(attribute,0))goto done;
    buffer=malloc(1024*1024);if(!buffer)goto done;
    int64_t position=0;size_t n;
    while((n=fread(buffer,1,1024*1024,input))>0) {
        if(sha256_out)CC_SHA256_Update(&ctx,buffer,(CC_LONG)n);
        s64 written=ntfs_attr_pwrite(attribute,position,n,buffer);
        if(written!=(s64)n){if(written>=0)errno=EIO;goto done;}position+=n;
    }
    if(ferror(input)){errno=EIO;goto done;}
    if(sha256_out)CC_SHA256_Final(sha256_out,&ctx);
    ntfs_attr_close(attribute);attribute=NULL;
    ni->flags|=FILE_ATTR_ARCHIVE;ntfs_inode_mark_dirty(ni);ntfs_inode_update_times(ni,NTFS_UPDATE_MCTIME);
    result=0;
done:
    saved=errno;
    if(attribute)ntfs_attr_close(attribute);
    if(parent && ntfs_inode_close(parent) && !result){result=-1;saved=errno;}
    if(ni && ntfs_inode_close(ni) && !result){result=-1;saved=errno;}
    if(input)fclose(input);free(name);free(buffer);errno=saved;return result;
}
int edp_ntfs_put(void *handle,const char *path,const char *local,int replace) {
    return edp_ntfs_put_hash(handle,path,local,replace,NULL);
}
int edp_ntfs_mkdir(void *handle,const char *path) {
    session *s=handle;ntfschar *name=NULL;int length=0;
    ntfs_inode *existing=ntfs_pathname_to_inode(s->volume,NULL,path);
    if(existing){ntfs_inode_close(existing);errno=EEXIST;return -1;}
    if(errno!=ENOENT)return -1;
    ntfs_inode *parent=parent_inode(s,path,&name,&length);if(!parent){free(name);return -1;}
    ntfs_inode *ni=ntfs_create(parent,const_cpu_to_le32(0),name,length,S_IFDIR);int e=errno,result=ni?0:-1;
    if(ntfs_inode_close(parent) && !result){result=-1;e=errno;}
    if(ni && ntfs_inode_close(ni) && !result){result=-1;e=errno;}
    free(name);errno=e;return result;
}
static int remove_internal(void *handle,const char *path,int require_empty) {
    session *s=handle;ntfs_inode *ni=ntfs_pathname_to_inode(s->volume,NULL,path);if(!ni)return -1;
    if(!permitted(ni)){int e=errno;ntfs_inode_close(ni);errno=e;return -1;}
    if(require_empty && (ni->mrec->flags&MFT_RECORD_IS_DIRECTORY) && ntfs_check_empty_dir(ni)){int e=errno;ntfs_inode_close(ni);errno=e;return -1;}
    ntfschar *name=NULL;int length=0;ntfs_inode *parent=parent_inode(s,path,&name,&length);
    if(!parent){int e=errno;ntfs_inode_close(ni);free(name);errno=e;return -1;}
    int result=ntfs_delete(s->volume,path,ni,parent,name,length),e=errno;free(name);errno=e;return result;
}
int edp_ntfs_remove(void *handle,const char *path) { return remove_internal(handle,path,1); }
int edp_ntfs_rename(void *handle,const char *source,const char *destination) {
    session *s=handle;ntfs_inode *existing=ntfs_pathname_to_inode(s->volume,NULL,destination);
    if(existing){ntfs_inode_close(existing);errno=EEXIST;return -1;}if(errno!=ENOENT)return -1;
    ntfs_inode *ni=ntfs_pathname_to_inode(s->volume,NULL,source);if(!ni)return -1;
    if(!permitted(ni)){int e=errno;ntfs_inode_close(ni);errno=e;return -1;}
    ntfschar *name=NULL;int length=0;ntfs_inode *parent=parent_inode(s,destination,&name,&length);
    if(!parent){int e=errno;ntfs_inode_close(ni);free(name);errno=e;return -1;}
    int result=ntfs_link(ni,parent,name,length),e=errno;
    if(ntfs_inode_close(parent) && !result){result=-1;e=errno;}
    if(ntfs_inode_close(ni) && !result){result=-1;e=errno;}
    free(name);if(!result)result=remove_internal(handle,source,0);else errno=e;return result;
}
