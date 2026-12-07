/*
 * edp_disk_helper.c — High-speed, privilege-scoped USB raw-sector helper (v5)
 * Replaces legacy diskutil-per-chunk v4-core with direct kernel ioctl + binary streaming.
 *
 * Security invariants:
 *   1. Caller must be root or a member of the local "admin" group.
 *   2. Target must strictly match ^disk[0-9]+$ (optional /dev/ prefix stripped).
 *   3. Target must be verified via DiskArbitration as an external, whole, USB disk
 *      with 512-byte blocks.
 *   4. Write mode verifies LBA 11 begins with "DRKB" and hard-blocks writes to
 *      sectors [0, 16) and all MBR partition ranges (including Windows "启动区").
 */

#include <CoreFoundation/CoreFoundation.h>
#include <DiskArbitration/DiskArbitration.h>
#include <IOKit/IOKitLib.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

#define EDP_HELPER_VERSION "edp-disk-helper-v5.1"
#define EDP_SECTOR_SIZE 512ULL
#define EDP_MAX_READ_SECTORS 32768U   /* 16 MiB */
#define EDP_MAX_WRITE_SECTORS 16384U  /* 8 MiB */

typedef struct __attribute__((packed)) {
    char magic[4];       /* "EDPR" or "EDPW" */
    uint32_t version;    /* 5 */
    uint64_t total_sectors;
} edp_ready_hdr_t;

typedef struct __attribute__((packed)) {
    uint64_t lba;
    uint32_t sectors;
    uint32_t flags;      /* 0 = data op, 1 = commit/flush sentinel (sectors == 0) */
} edp_req_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t status;     /* 0 = OK, nonzero = errno/error */
    uint32_t byte_len;
} edp_read_rsp_t;

typedef struct __attribute__((packed)) {
    uint32_t status;     /* 0 = OK */
    uint32_t sectors;    /* or regions count on final summary */
    uint64_t value;      /* lba on ack, or total_bytes on final summary */
} edp_write_rsp_t;

typedef struct {
    uint64_t start;
    uint64_t count;
} protected_range_t;

static int caller_is_admin(void) {
    uid_t uid = getuid();
    if (uid == 0) return 1;
    struct group *grp = getgrnam("admin");
    if (!grp) return 0;
    if (getgid() == grp->gr_gid) return 1;
    int ngroups = 64;
    gid_t groups[64];
    if (getgroups(ngroups, groups) > 0) {
        for (int i = 0; i < ngroups; i++) {
            if (groups[i] == grp->gr_gid) return 1;
        }
    }
    if (grp->gr_mem) {
        const char *user = getlogin();
        if (user) {
            for (char **m = grp->gr_mem; *m; m++) {
                if (strcmp(*m, user) == 0) return 1;
            }
        }
    }
    return 0;
}

static int normalize_disk_name(const char *arg, char *out, size_t out_sz) {
    if (!arg || !*arg) return 0;
    const char *p = arg;
    if (strncmp(p, "/dev/", 5) == 0) p += 5;
    if (strncmp(p, "rdisk", 5) == 0) p += 1; /* allow rdiskN -> diskN */
    if (strncmp(p, "disk", 4) != 0) return 0;
    const char *digits = p + 4;
    if (!*digits) return 0;
    for (const char *c = digits; *c; c++) {
        if (!isdigit((unsigned char)*c)) return 0;
    }
    if (strlen(p) >= out_sz) return 0;
    snprintf(out, out_sz, "%s", p);
    return 1;
}

static int verify_external_usb_whole_disk(const char *disk_name, uint64_t *out_bytes) {
    DASessionRef session = DASessionCreate(kCFAllocatorDefault);
    if (!session) return 0;
    DADiskRef disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, disk_name);
    if (!disk) {
        CFRelease(session);
        return 0;
    }
    CFDictionaryRef desc = DADiskCopyDescription(disk);
    CFRelease(disk);
    CFRelease(session);
    if (!desc) return 0;

    int ok = 0;
    CFBooleanRef internal_ref = CFDictionaryGetValue(desc, kDADiskDescriptionDeviceInternalKey);
    CFBooleanRef whole_ref = CFDictionaryGetValue(desc, kDADiskDescriptionMediaWholeKey);
    CFStringRef proto_ref = CFDictionaryGetValue(desc, kDADiskDescriptionDeviceProtocolKey);
    CFNumberRef blk_ref = CFDictionaryGetValue(desc, kDADiskDescriptionMediaBlockSizeKey);
    CFNumberRef size_ref = CFDictionaryGetValue(desc, kDADiskDescriptionMediaSizeKey);

    long long blk = 0;
    long long sz = 0;
    if (internal_ref == kCFBooleanFalse &&
        whole_ref == kCFBooleanTrue &&
        proto_ref && CFGetTypeID(proto_ref) == CFStringGetTypeID() &&
        CFStringCompare(proto_ref, CFSTR("USB"), 0) == kCFCompareEqualTo &&
        blk_ref && CFNumberGetValue(blk_ref, kCFNumberLongLongType, &blk) && blk == 512 &&
        size_ref && CFNumberGetValue(size_ref, kCFNumberLongLongType, &sz) && sz > 0) {
        if (out_bytes) *out_bytes = (uint64_t)sz;
        ok = 1;
    }
    CFRelease(desc);
    return ok;
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, p + done, len - done);
        if (n > 0) {
            done += (size_t)n;
        } else if (n == 0) {
            return 0; /* EOF */
        } else if (errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 1;
}

static int write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n > 0) {
            done += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int pread_exact(int fd, void *buf, size_t len, off_t offset) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, p + done, len - done, offset + (off_t)done);
        if (n > 0) {
            done += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int pwrite_exact(int fd, const void *buf, size_t len, off_t offset) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, p + done, len - done, offset + (off_t)done);
        if (n > 0) {
            done += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int get_total_sectors_ioctl(int fd, uint64_t fallback_bytes, uint64_t *out_sectors) {
    uint64_t count = 0;
    uint32_t bsize = 0;
    if (ioctl(fd, DKIOCGETBLOCKCOUNT, &count) == 0 &&
        ioctl(fd, DKIOCGETBLOCKSIZE, &bsize) == 0 &&
        bsize == 512 && count > 0) {
        *out_sectors = count;
        return 0;
    }
    if (fallback_bytes >= 512) {
        *out_sectors = fallback_bytes / 512ULL;
        return 0;
    }
    return -1;
}

static void unmount_disk_if_busy(const char *disk_name) {
    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execl("/usr/sbin/diskutil", "diskutil", "unmountDisk", "force", disk_name, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
}

static int load_write_protection(int fd, uint64_t total_sectors, protected_range_t *ranges, int *num_ranges) {
    uint8_t sec0[512];
    uint8_t sec11[512];
    if (pread_exact(fd, sec0, 512, 0) != 0) return -1;
    if (pread_exact(fd, sec11, 512, 11 * 512) != 0) return -1;
    if (memcmp(sec11, "DRKB", 4) != 0) {
        fprintf(stderr, "Not an EDP encrypted disk\n");
        return -1;
    }
    int n = 0;
    ranges[n++] = (protected_range_t){0, 16}; /* Boot/label sectors */
    if (sec0[510] == 0x55 && sec0[511] == 0xAA) {
        for (int i = 0; i < 4; i++) {
            const uint8_t *e = sec0 + 446 + i * 16;
            uint8_t ptype = e[4];
            uint32_t lba_start = (uint32_t)e[8] | ((uint32_t)e[9] << 8) | ((uint32_t)e[10] << 16) | ((uint32_t)e[11] << 24);
            uint32_t lba_len = (uint32_t)e[12] | ((uint32_t)e[13] << 8) | ((uint32_t)e[14] << 16) | ((uint32_t)e[15] << 24);
            if (ptype != 0 && lba_len > 0 && (uint64_t)lba_start < total_sectors) {
                ranges[n++] = (protected_range_t){(uint64_t)lba_start, (uint64_t)lba_len};
            }
        }
    }
    *num_ranges = n;
    return 0;
}

static int is_write_allowed(uint64_t lba, uint32_t sectors, uint64_t total_sectors, const protected_range_t *ranges, int num_ranges) {
    if (sectors == 0 || sectors > EDP_MAX_WRITE_SECTORS) return 0;
    if (lba >= total_sectors || (uint64_t)sectors > total_sectors - lba) return 0;
    uint64_t end = lba + (uint64_t)sectors;
    for (int i = 0; i < num_ranges; i++) {
        uint64_t r0 = ranges[i].start;
        uint64_t r1 = r0 + ranges[i].count;
        if (lba < r1 && end > r0) return 0;
    }
    return 1;
}

static int cmd_readbin(const char *disk_name, uint64_t da_bytes) {
    char rpath[64];
    snprintf(rpath, sizeof(rpath), "/dev/r%s", disk_name);
    int fd = open(rpath, O_RDONLY);
    if (fd < 0) return 1;
    uint64_t total_sectors = 0;
    if (get_total_sectors_ioctl(fd, da_bytes, &total_sectors) != 0) {
        close(fd);
        return 1;
    }

    edp_ready_hdr_t ready = {{'E', 'D', 'P', 'R'}, 5, total_sectors};
    if (write_exact(STDOUT_FILENO, &ready, sizeof(ready)) != 0) {
        close(fd);
        return 1;
    }

    uint8_t *buf = malloc((size_t)EDP_MAX_READ_SECTORS * EDP_SECTOR_SIZE);
    if (!buf) {
        close(fd);
        return 1;
    }

    edp_req_hdr_t req;
    while (read_exact(STDIN_FILENO, &req, sizeof(req)) == 1) {
        if (req.sectors == 0 || req.sectors > EDP_MAX_READ_SECTORS ||
            req.lba >= total_sectors || (uint64_t)req.sectors > total_sectors - req.lba) {
            edp_read_rsp_t rsp = {EINVAL, 0};
            (void)write_exact(STDOUT_FILENO, &rsp, sizeof(rsp));
            break;
        }
        size_t bytes = (size_t)req.sectors * EDP_SECTOR_SIZE;
        if (pread_exact(fd, buf, bytes, (off_t)(req.lba * EDP_SECTOR_SIZE)) != 0) {
            edp_read_rsp_t rsp = {(uint32_t)(errno ? errno : EIO), 0};
            (void)write_exact(STDOUT_FILENO, &rsp, sizeof(rsp));
            break;
        }
        edp_read_rsp_t rsp = {0, (uint32_t)bytes};
        if (write_exact(STDOUT_FILENO, &rsp, sizeof(rsp)) != 0 ||
            write_exact(STDOUT_FILENO, buf, bytes) != 0) {
            break;
        }
    }

    free(buf);
    close(fd);
    return 0;
}

static int cmd_writebin(const char *disk_name, uint64_t da_bytes) {
    char rpath[64];
    snprintf(rpath, sizeof(rpath), "/dev/r%s", disk_name);
    int fd = open(rpath, O_RDWR);
    if (fd < 0 && errno == EBUSY) {
        unmount_disk_if_busy(disk_name);
        for (int retry = 0; retry < 5 && fd < 0; retry++) {
            usleep(100000);
            fd = open(rpath, O_RDWR);
        }
    }
    if (fd < 0) return 1;

    uint64_t total_sectors = 0;
    if (get_total_sectors_ioctl(fd, da_bytes, &total_sectors) != 0) {
        close(fd);
        return 1;
    }

    protected_range_t ranges[8];
    int num_ranges = 0;
    if (load_write_protection(fd, total_sectors, ranges, &num_ranges) != 0) {
        close(fd);
        return 1;
    }

    edp_ready_hdr_t ready = {{'E', 'D', 'P', 'W'}, 5, total_sectors};
    if (write_exact(STDOUT_FILENO, &ready, sizeof(ready)) != 0) {
        close(fd);
        return 1;
    }

    uint8_t *buf = malloc((size_t)EDP_MAX_WRITE_SECTORS * EDP_SECTOR_SIZE);
    if (!buf) {
        close(fd);
        return 1;
    }

    uint32_t regions = 0;
    uint64_t total_bytes = 0;
    int rc = 0;
    edp_req_hdr_t req;
    while (read_exact(STDIN_FILENO, &req, sizeof(req)) == 1) {
        if (req.sectors == 0 && req.flags == 1) {
            if (fcntl(fd, F_FULLFSYNC) != 0 && fsync(fd) != 0) {
                edp_write_rsp_t err_rsp = {(uint32_t)(errno ? errno : EIO), regions, total_bytes};
                (void)write_exact(STDOUT_FILENO, &err_rsp, sizeof(err_rsp));
                rc = 1;
                break;
            }
            edp_write_rsp_t summary = {0, regions, total_bytes};
            if (write_exact(STDOUT_FILENO, &summary, sizeof(summary)) != 0) rc = 1;
            break;
        }
        if (!is_write_allowed(req.lba, req.sectors, total_sectors, ranges, num_ranges)) {
            edp_write_rsp_t err_rsp = {EPERM, 0, req.lba};
            (void)write_exact(STDOUT_FILENO, &err_rsp, sizeof(err_rsp));
            rc = 1;
            break;
        }
        size_t bytes = (size_t)req.sectors * EDP_SECTOR_SIZE;
        if (read_exact(STDIN_FILENO, buf, bytes) != 1) {
            rc = 1;
            break;
        }
        if (pwrite_exact(fd, buf, bytes, (off_t)(req.lba * EDP_SECTOR_SIZE)) != 0) {
            edp_write_rsp_t err_rsp = {(uint32_t)(errno ? errno : EIO), 0, req.lba};
            (void)write_exact(STDOUT_FILENO, &err_rsp, sizeof(err_rsp));
            rc = 1;
            break;
        }
        regions++;
        total_bytes += bytes;
        edp_write_rsp_t ack = {0, req.sectors, req.lba};
        if (write_exact(STDOUT_FILENO, &ack, sizeof(ack)) != 0) {
            rc = 1;
            break;
        }
    }

    free(buf);
    close(fd);
    return rc;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <version|readbin|writebin> [disk]\n", argv[0]);
        return 2;
    }
    if (strcmp(argv[1], "version") == 0) {
        printf("%s\n", EDP_HELPER_VERSION);
        return 0;
    }
    if (!caller_is_admin()) {
        fprintf(stderr, "Admin privileges required\n");
        return 77;
    }
    if (argc < 3) {
        fprintf(stderr, "Disk argument required\n");
        return 2;
    }
    char disk_name[32];
    if (!normalize_disk_name(argv[2], disk_name, sizeof(disk_name))) {
        fprintf(stderr, "Invalid disk identifier\n");
        return 2;
    }
    uint64_t da_bytes = 0;
    if (!verify_external_usb_whole_disk(disk_name, &da_bytes)) {
        fprintf(stderr, "External USB whole disk required\n");
        return 3;
    }
    if (strcmp(argv[1], "readbin") == 0) {
        return cmd_readbin(disk_name, da_bytes);
    }
    if (strcmp(argv[1], "writebin") == 0) {
        return cmd_writebin(disk_name, da_bytes);
    }
    fprintf(stderr, "Unsupported helper command\n");
    return 2;
}
