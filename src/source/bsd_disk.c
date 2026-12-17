#include <sys/types.h>
#include <sys/ioctl.h>
#include <stdint.h>
#include <errno.h>
#ifdef __FreeBSD__
#include <sys/disk.h>
#elif defined(__OpenBSD__)
#include <sys/disklabel.h>
#include <sys/dkio.h>
#include <sys/stat.h>
#endif

int crabcrypt_bsd_disk_geometry(int fd, uint64_t *bytes, uint32_t *sector)
{
#ifdef __FreeBSD__
    off_t size;
    if (ioctl(fd, DIOCGMEDIASIZE, &size) < 0 ||
        ioctl(fd, DIOCGSECTORSIZE, sector) < 0)
        return -1;
    if (size <= 0) {
        errno = ENXIO;
        return -1;
    }
    *bytes = (uint64_t)size;
#elif defined(__OpenBSD__)
    struct stat node;
    struct disklabel label;
    if (fstat(fd, &node) < 0 || ioctl(fd, DIOCGDINFO, &label) < 0)
        return -1;
    const unsigned partition = DISKPART(node.st_rdev);
    if (partition != RAW_PART && partition >= label.d_npartitions) {
        errno = ENXIO;
        return -1;
    }
    const uint64_t sectors = partition == RAW_PART
        ? DL_GETDSIZE(&label) : DL_GETPSIZE(&label.d_partitions[partition]);
    *sector = label.d_secsize;
    if (*sector == 0 || sectors > UINT64_MAX / *sector) {
        errno = EINVAL;
        return -1;
    }
    *bytes = sectors * *sector;
#endif
    return 0;
}
