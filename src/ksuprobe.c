#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <linux/fcntl.h>

int main(void)
{
    int fd = -1;
    long r;
    unsigned int info[4] = {0};
    unsigned int appid = 0xffffffff;
    unsigned long long ver[2] = {0,0};
    unsigned int hook = 0xffffffff;

    errno = 0;
    r = syscall(SYS_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd);
    printf("reboot magic: r=%ld fd=%d errno=%d\n", r, fd, errno);
    if (fd < 0)
        return 1;

    errno = 0;
    r = ioctl(fd, (unsigned long)0x80104b02, info);
    printf("GET_INFO: r=%ld errno=%d version=%u flags=%#x features=%#x uapi=%u\n",
           r, errno, info[0], info[1], info[2], info[3]);

    errno = 0;
    r = ioctl(fd, (unsigned long)0x80004b0a, &appid);
    printf("GET_MANAGER_APPID: r=%ld errno=%d appid=%u\n", r, errno, appid);

    errno = 0;
    r = ioctl(fd, (unsigned long)0x80004b64, ver);
    printf("GET_FULL_VERSION: r=%ld errno=%d ver=%llu\n", r, errno, ver[0]);

    errno = 0;
    r = ioctl(fd, (unsigned long)0x80004b65, &hook);
    printf("HOOK_TYPE: r=%ld errno=%d hook=%u\n", r, errno, hook);

    return 0;
}
