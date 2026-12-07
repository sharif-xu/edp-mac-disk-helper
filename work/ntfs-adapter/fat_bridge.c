/* SPDX-License-Identifier: MIT
 * FatFs callback adapter. Disk writes target the caller's local COW overlay.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <CommonCrypto/CommonDigest.h>
#include "ff.h"
#include "diskio.h"

typedef int64_t (*io_callback)(int64_t,int64_t,void*);
typedef int (*entry_callback)(const char*,uint64_t,uint32_t,uint32_t,uint32_t);
typedef struct {FATFS fs;io_callback read,write;uint64_t size;int readonly;} Context;
static Context *active;
DSTATUS disk_initialize(BYTE drive){return drive||!active?STA_NOINIT:(active->readonly?STA_PROTECT:0);}
DSTATUS disk_status(BYTE drive){return disk_initialize(drive);}
DRESULT disk_read(BYTE drive,BYTE *buffer,LBA_t sector,UINT count){
    if(drive||!active||!count||sector>=active->size/512||count>active->size/512-sector)return RES_PARERR;
    int64_t length=(int64_t)count*512;
    return active->read((int64_t)sector*512,length,buffer)==length?RES_OK:RES_ERROR;
}
DRESULT disk_write(BYTE drive,const BYTE *buffer,LBA_t sector,UINT count){
    if(drive||!active||!count||sector>=active->size/512||count>active->size/512-sector)return RES_PARERR;
    if(active->readonly)return RES_WRPRT;
    int64_t length=(int64_t)count*512;
    return active->write((int64_t)sector*512,length,(void*)buffer)==length?RES_OK:RES_ERROR;
}
DRESULT disk_ioctl(BYTE drive,BYTE cmd,void *buffer){
    if(drive||!active)return RES_NOTRDY;
    if(cmd==CTRL_SYNC)return RES_OK;
    if(cmd==GET_SECTOR_COUNT){*(LBA_t*)buffer=active->size/512;return RES_OK;}
    if(cmd==GET_BLOCK_SIZE){*(DWORD*)buffer=1;return RES_OK;}
    return RES_PARERR;
}
void *ff_memalloc(UINT size){return malloc(size);}
void ff_memfree(void *pointer){free(pointer);}
DWORD get_fattime(void){
    time_t now=time(NULL);struct tm value;localtime_r(&now,&value);
    if(value.tm_year<80)value.tm_year=80;
    return ((DWORD)(value.tm_year-80)<<25)|((DWORD)(value.tm_mon+1)<<21)|((DWORD)value.tm_mday<<16)|((DWORD)value.tm_hour<<11)|((DWORD)value.tm_min<<5)|(value.tm_sec/2);
}
int edp_fat_mount(io_callback read,io_callback write,uint64_t size,int readonly){
    if(active)return FR_LOCKED;
    Context *ctx=calloc(1,sizeof(*ctx));if(!ctx)return FR_NOT_ENOUGH_CORE;
    ctx->read=read;ctx->write=write;ctx->size=size;ctx->readonly=readonly;active=ctx;
    FRESULT result=f_mount(&ctx->fs,"0:",1);
    if(result){f_mount(NULL,"0:",0);active=NULL;free(ctx);}
    return result;
}
int edp_fat_type(void){return active?active->fs.fs_type:0;}
void edp_fat_unmount(void){if(active){Context *ctx=active;f_mount(NULL,"0:",0);active=NULL;free(ctx);}}
int edp_fat_stat(const char *path,entry_callback callback){
    FILINFO info;FRESULT result=f_stat(path,&info);
    if(!result&&callback)callback(info.fname,info.fsize,info.fattrib,info.fdate,info.ftime);
    return result;
}
int edp_fat_list(const char *path,entry_callback callback){
    DIR dir;FILINFO info;FRESULT result=f_opendir(&dir,path);if(result)return result;
    while(!(result=f_readdir(&dir,&info))&&info.fname[0]){
        if(callback(info.fname,info.fsize,info.fattrib,info.fdate,info.ftime)){result=FR_INT_ERR;break;}
    }
    FRESULT close_result=f_closedir(&dir);return result?result:close_result;
}
int edp_fat_open(const char *path,void **handle){
    FIL *file=calloc(1,sizeof(*file));if(!file)return FR_NOT_ENOUGH_CORE;
    FRESULT result=f_open(file,path,FA_READ);if(result)free(file);else *handle=file;return result;
}
int edp_fat_read(void *handle,void *buffer,uint32_t count,uint32_t *read){return f_read(handle,buffer,count,(UINT*)read);}
int edp_fat_seek(void *handle,uint64_t offset){return f_lseek(handle,offset);}
int edp_fat_close(void *handle){FRESULT result=f_close(handle);free(handle);return result;}
int edp_fat_mkdir(const char *path){return f_mkdir(path);}
int edp_fat_remove(const char *path){return f_unlink(path);}
int edp_fat_rename(const char *source,const char *destination){return f_rename(source,destination);}
int edp_fat_statfs(uint64_t *total_bytes,uint64_t *free_bytes){
    if(!active)return FR_NOT_READY;
    DWORD fre_clust=0;FATFS *fs=&active->fs;
    FRESULT res=f_getfree("0:",&fre_clust,&fs);
    if(res)return res;
    uint64_t csize=(uint64_t)fs->csize*512ULL;
    if(total_bytes)*total_bytes=(uint64_t)(fs->n_fatent-2)*csize;
    if(free_bytes)*free_bytes=(uint64_t)fre_clust*csize;
    return FR_OK;
}
int edp_fat_put_hash(const char *path,const char *source,int replace,uint8_t sha256_out[32]){
    if(!active||active->readonly)return FR_WRITE_PROTECTED;
    FILE *input=fopen(source,"rb");if(!input)return FR_DISK_ERR;
    FIL out;FRESULT result=f_open(&out,path,FA_WRITE|(replace?FA_CREATE_ALWAYS:FA_CREATE_NEW));
    if(result){fclose(input);return result;}
    unsigned char *buffer=malloc(1024*1024);if(!buffer){f_close(&out);fclose(input);return FR_NOT_ENOUGH_CORE;}
    CC_SHA256_CTX ctx;if(sha256_out)CC_SHA256_Init(&ctx);
    size_t count;
    while((count=fread(buffer,1,1024*1024,input))){
        if(sha256_out)CC_SHA256_Update(&ctx,buffer,(CC_LONG)count);
        UINT written=0;result=f_write(&out,buffer,(UINT)count,&written);
        if(result||written!=count){if(!result)result=FR_DENIED;break;}
    }
    if(ferror(input))result=FR_DISK_ERR;
    if(!result&&sha256_out)CC_SHA256_Final(sha256_out,&ctx);
    free(buffer);fclose(input);FRESULT closed=f_close(&out);return result?result:closed;
}
int edp_fat_put(const char *path,const char *source,int replace){
    return edp_fat_put_hash(path,source,replace,NULL);
}
