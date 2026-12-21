#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>

struct dyn_cmd {
    uint8_t operation;
    uint32_t size;
    uint8_t hash[64];
};

int main(void)
{
    int fd = -1;
    long r;
    uint32_t appid = 0xffffffff;
    struct dyn_cmd dc;
    unsigned char mgr[4 + 8 * 8];

    r = syscall(SYS_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd);
    printf("reboot magic r=%ld fd=%d errno=%d\n", r, fd, errno);
    if (fd < 0)
        return 1;

    errno = 0;
    r = ioctl(fd, 0x80004b0a, &appid);  /* GET_MANAGER_APPID */
    printf("GET_MANAGER_APPID r=%ld appid=%u errno=%d\n", r, appid, errno);

    memset(&dc, 0, sizeof(dc));
    dc.operation = 3; /* DYNAMIC_MANAGER_OP_SET_SYNCHRONOUS */
    dc.size = 887;
    strcpy((char *)dc.hash, "d3469712b6214462764a1d8d3e5cbe1d6819a0b629791b9f4101867821f1df64");
    errno = 0;
    r = ioctl(fd, 0xc0004b67, &dc);  /* KSU_IOCTL_DYNAMIC_MANAGER */
    printf("DYNAMIC_MANAGER set r=%ld errno=%d (%s)\n", r, errno, strerror(errno));

    errno = 0;
    r = ioctl(fd, 0x80004b0a, &appid);
    printf("GET_MANAGER_APPID r=%ld appid=%u errno=%d\n", r, appid, errno);

    memset(mgr, 0, sizeof(mgr));
    *(uint16_t *)mgr = 8;
    errno = 0;
    r = ioctl(fd, 0xc0004b69, mgr); /* GET_MANAGERS */
    printf("GET_MANAGERS r=%ld errno=%d total=%u\n", r, errno, *(uint16_t *)(mgr + 2));
    for (int i = 0; i < *(uint16_t *)(mgr + 2) && i < 8; i++)
        printf("  mgr[%d] uid=%u sig_idx=%u\n", i,
               *(uint32_t *)(mgr + 4 + 8 * i), mgr[4 + 8 * i + 4]);
    return 0;
}
