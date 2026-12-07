#define EDP_RECOVER_LIB 1
#include "config.h"
#include "edp_ntfs.h"

/* Include original ntfsrecover.c with main() disabled via EDP_RECOVER_LIB */
#include "../ntfs-3g-2026.9.28/ntfsprogs/ntfsrecover.c"

static void cleanup_recovery_state(CONTEXT *ctx)
{
    for (int i = 0; i < (BUFFERCNT + BASEBLKS); i++) {
        if (buffer_table[i]) {
            free(buffer_table[i]);
            buffer_table[i] = NULL;
        }
    }
    for (unsigned int i = 0; i < attrcount; i++) {
        if (attrtable && attrtable[i]) {
            free(attrtable[i]);
            attrtable[i] = NULL;
        }
    }
    if (attrtable) {
        free(attrtable);
        attrtable = NULL;
    }
    attrcount = 0;
    if (ctx && ctx->vol) {
        freeclusterentry((struct STORE*)NULL);
    }
}

static BOOL open_staged_volume(CONTEXT *ctx, io_callback reader, io_callback writer, int64_t size, char *boot_buf)
{
    ctx->vol = NULL;
    ctx->file = NULL;
    ctx->firstaction = NULL;
    ctx->lastaction = NULL;

    edp_session *s = calloc(1, sizeof(*s));
    if (!s) return FALSE;
    s->read_callback = reader;
    s->write_callback = writer;
    s->size = size;
    s->readonly = 0;

    int64_t got = reader(0, 1024, boot_buf);
    if (got != 1024) {
        free(s);
        return FALSE;
    }

    struct ntfs_device *device = ntfs_device_alloc("EDP staged volume", 0, &edp_device_operations, s);
    if (!device) {
        free(s);
        return FALSE;
    }

    ctx->vol = ntfs_device_mount(device, NTFS_MNT_FORENSIC);
    if (!ctx->vol) {
        edp_safe_device_free(device);
        free(s);
        return FALSE;
    }

    if (!getvolumedata(ctx, boot_buf)) {
        ntfs_umount(ctx->vol, TRUE);
        ctx->vol = NULL;
        free(s);
        return FALSE;
    }

    return TRUE;
}

int edp_ntfs_recover_replay(io_callback reader, io_callback writer, int64_t size, int *actions_played, char *err_msg, int err_msg_len)
{
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    union {
        char buf[1024];
        long long force_align;
    } boot;

    if (!checkstructs()) {
        if (err_msg) snprintf(err_msg, err_msg_len, "NTFS 内部结构校验失败");
        return -1;
    }

    optb = optc = optd = opth = opti = optf = optn = optp = optr = optt = optu = FALSE;
    optv = 0;
    optk = 1; /* kill fast restart */
    opts = 1; /* sync committed changes */

    redocount = 0;
    undocount = 0;
    actionnum = 0;
    attrcount = 0;
    redos_met = 0;
    playedactions = 0;
    attrtable = (struct ATTR**)NULL;
    for (int i = 0; i < (BUFFERCNT + BASEBLKS); i++)
        buffer_table[i] = (struct BUFFER*)NULL;

    if (!open_staged_volume(&ctx, reader, writer, size, boot.buf)) {
        if (err_msg) snprintf(err_msg, err_msg_len, "无法挂载 NTFS 卷或读取日志元数据");
        cleanup_recovery_state(&ctx);
        return -1;
    }

    int err = walk(&ctx);
    if (!err) {
        err = reset_logfile(&ctx);
        if (err && err_msg) {
            snprintf(err_msg, err_msg_len, "回放后重置日志头失败");
        }
    } else {
        if (err_msg) snprintf(err_msg, err_msg_len, "回放日志记录失败 (错误码 %d)", err);
    }

    if (actions_played) {
        *actions_played = (int)redocount;
    }

    if (log_na) { ntfs_attr_close(log_na); log_na = NULL; }
    if (log_ni) { ntfs_inode_close(log_ni); log_ni = NULL; }
    if (ctx.vol) {
        edp_session *s = ctx.vol->dev->d_private;
        ntfs_umount(ctx.vol, TRUE);
        ctx.vol = NULL;
        free(s);
    }
    cleanup_recovery_state(&ctx);

    return err ? -1 : 0;
}

int edp_ntfs_recover_reset(io_callback reader, io_callback writer, int64_t size, char *err_msg, int err_msg_len)
{
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    union {
        char buf[1024];
        long long force_align;
    } boot;

    if (!checkstructs()) {
        if (err_msg) snprintf(err_msg, err_msg_len, "NTFS 内部结构校验失败");
        return -1;
    }

    optb = optc = optd = opth = opti = optf = optn = optp = optr = optt = optu = FALSE;
    optv = 0;
    optk = 1;
    opts = 0;

    redocount = 0;
    undocount = 0;
    actionnum = 0;
    attrcount = 0;
    redos_met = 0;
    playedactions = 0;
    attrtable = (struct ATTR**)NULL;
    for (int i = 0; i < (BUFFERCNT + BASEBLKS); i++)
        buffer_table[i] = (struct BUFFER*)NULL;

    if (!open_staged_volume(&ctx, reader, writer, size, boot.buf)) {
        if (err_msg) snprintf(err_msg, err_msg_len, "无法挂载 NTFS 卷或读取日志元数据");
        cleanup_recovery_state(&ctx);
        return -1;
    }

    const struct BUFFER *restart_buf = read_restart(&ctx);
    int err = 0;
    if (restart_buf) {
        err = reset_logfile(&ctx);
        if (err && err_msg) {
            snprintf(err_msg, err_msg_len, "重置日志头失败");
        }
    } else {
        err = -1;
        if (err_msg) snprintf(err_msg, err_msg_len, "无法读取 $LogFile 重启页");
    }

    if (log_na) { ntfs_attr_close(log_na); log_na = NULL; }
    if (log_ni) { ntfs_inode_close(log_ni); log_ni = NULL; }
    if (ctx.vol) {
        edp_session *s = ctx.vol->dev->d_private;
        ntfs_umount(ctx.vol, TRUE);
        ctx.vol = NULL;
        free(s);
    }
    cleanup_recovery_state(&ctx);

    return err ? -1 : 0;
}
