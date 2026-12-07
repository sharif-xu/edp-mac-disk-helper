#ifndef EDP_NTFS_H
#define EDP_NTFS_H

#include "config.h"
#include <stdint.h>
#include <sys/stat.h>
#include "ntfs-3g/device.h"
#include "ntfs-3g/volume.h"

typedef int64_t (*io_callback)(int64_t, int64_t, void *);

typedef struct edp_session {
    ntfs_volume *volume;
    io_callback read_callback, write_callback;
    int64_t size, position;
    int readonly;
} edp_session;

extern struct ntfs_device_operations edp_device_operations;
void edp_safe_device_free(struct ntfs_device *dev);

/* Writer interface */
void *edp_ntfs_open(io_callback reader, io_callback writer, int64_t size, int readonly);
int edp_ntfs_close(void *handle);
int edp_ntfs_inspect(void *handle, int *values);
int edp_ntfs_statfs(void *handle, int64_t *total_bytes, int64_t *free_bytes);
int edp_ntfs_put(void *handle, const char *path, const char *local, int replace);
int edp_ntfs_put_hash(void *handle, const char *path, const char *local, int replace, uint8_t sha256_out[32]);
int edp_ntfs_mkdir(void *handle, const char *path);
int edp_ntfs_remove(void *handle, const char *path);
int edp_ntfs_rename(void *handle, const char *source, const char *destination);

/* Journal replay & reset interface */
int edp_ntfs_recover_replay(io_callback reader, io_callback writer, int64_t size, int *actions_played, char *err_msg, int err_msg_len);
int edp_ntfs_recover_reset(io_callback reader, io_callback writer, int64_t size, char *err_msg, int err_msg_len);

#endif /* EDP_NTFS_H */
