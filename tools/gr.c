#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>

static void show(const char *tag)
{
    char buf[4096];
    int fd = open("/proc/self/status", O_RDONLY);
    int n = fd >= 0 ? read(fd, buf, sizeof(buf) - 1) : -1;
    if (fd >= 0) close(fd);
    printf("== %s ==\n", tag);
    if (n <= 0) { printf("(status read failed)\n"); return; }
    buf[n] = 0;
    char *p = buf;
    while (*p) {
        char *e = strchr(p, '\n');
        if (e) *e = 0;
        if (!strncmp(p, "Uid:", 4) || !strncmp(p, "Gid:", 4))
            printf("%s\n", p);
        if (!e) break;
        p = e + 1;
    }
    char cbuf[128] = {0};
    int cf = open("/proc/self/attr/current", O_RDONLY);
    if (cf >= 0) { int m = read(cf, cbuf, sizeof(cbuf) - 1); if (m > 0) printf("ctx: %s\n", cbuf); close(cf); }
}

int main(void)
{
    show("before");
    int fd = -1;
    long r = syscall(SYS_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd);
    printf("reboot r=%ld fd=%d\n", r, fd);
    if (fd < 0) return 1;
    errno = 0;
    long g = ioctl(fd, 0x4b01, 0);
    printf("GRANT_ROOT ret=%ld errno=%d\n", g, errno);
    show("after-grant");
    return 0;
}
