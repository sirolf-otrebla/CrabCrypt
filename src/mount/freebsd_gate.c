#include <sys/param.h>
#include <sys/bio.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <geom/gate/g_gate.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

int crabcrypt_gate_create(int fd, const char *name, int64_t size, unsigned sector, int writable)
{
    struct g_gate_ctl_create create = {
        .gctl_version = G_GATE_VERSION,
        .gctl_unit = G_GATE_NAME_GIVEN,
        .gctl_mediasize = size,
        .gctl_sectorsize = sector,
        .gctl_flags = writable ? 0 : G_GATE_FLAG_READONLY,
        .gctl_maxcount = G_GATE_MAX_QUEUE_SIZE
    };
    strlcpy(create.gctl_name, name, sizeof(create.gctl_name));
    if (ioctl(fd, G_GATE_CMD_CREATE, &create) < 0)
        return -1;
    return create.gctl_unit;
}

int crabcrypt_gate_destroy(int fd, const char *name)
{
    struct g_gate_ctl_destroy destroy = {
        .gctl_version = G_GATE_VERSION, .gctl_unit = G_GATE_NAME_GIVEN
    };
    strlcpy(destroy.gctl_name, name, sizeof(destroy.gctl_name));
    return ioctl(fd, G_GATE_CMD_DESTROY, &destroy);
}

struct crabcrypt_request {
    uintptr_t sequence;
    int64_t offset;
    int64_t length;
    unsigned command;
};

int crabcrypt_gate_start(int fd, int unit, void *data, size_t capacity, struct crabcrypt_request *request)
{
    struct g_gate_ctl_io io = {
        .gctl_version = G_GATE_VERSION, .gctl_unit = unit, .gctl_data = data, .gctl_length = capacity
    };
    if (ioctl(fd, G_GATE_CMD_START, &io) < 0)
        return -1;
    request->length = io.gctl_length;
    if (io.gctl_error != 0) {
        errno = io.gctl_error;
        return -1;
    }
    request->sequence = io.gctl_seq;
    request->offset = io.gctl_offset;
    switch (io.gctl_cmd) {
    case BIO_READ: request->command = 1; break;
    case BIO_WRITE: request->command = 2; break;
    case BIO_FLUSH: request->command = 3; break;
    default: request->command = 0;
    }
    return 0;
}

int crabcrypt_gate_done(int fd, int unit, const struct crabcrypt_request *request, void *data, int error)
{
    struct g_gate_ctl_io io = {
        .gctl_version = G_GATE_VERSION, .gctl_unit = unit, .gctl_seq = request->sequence,
        .gctl_data = data, .gctl_length = request->length, .gctl_error = error
    };
    return ioctl(fd, G_GATE_CMD_DONE, &io);
}

int crabcrypt_freebsd_mount_id(const char *path, const char *device, int32_t id[2])
{
    struct statfs info;
    if (statfs(path, &info) == -1) return -1;
    if (strcmp(info.f_mntfromname, device) != 0 || strcmp(info.f_mntonname, path) != 0) {
        errno = ENOENT;
        return -1;
    }
    memcpy(id, info.f_fsid.val, sizeof(info.f_fsid.val));
    return 0;
}

int crabcrypt_freebsd_unmount(const int32_t id[2])
{
    char target[64];
    snprintf(target, sizeof(target), "FSID:%d:%d", id[0], id[1]);
    return unmount(target, MNT_BYFSID);
}
