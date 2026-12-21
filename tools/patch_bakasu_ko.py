#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""
Binary patch helper for the ALN-specific BakaSU v7 kernel module
(artifacts/bakasu-custom.ko from the cve43499-aln project, sha256
3f22b69c96fa7d7637fe80139ed636b2283b05be1ac1cef8c0530d2557afde5e).

Patches (all optional, applied in order):
  --preflight        ksu_borrowed_policy_preflight -> "mov w0,#0; ret"
                     (the borrowed-policy preflight demands a full-cap root
                     caller whose policy/avc pointers equal ksu_cred's; our
                     caller is a shell-domain root obtained via TimerRoot)
  --manager-stub     replace do_track_throne with a stub that unregisters all
                     managers and registers appid 10212 (BakaSU Manager)
  --domain NAME      rewrite default_root_profile.selinux_domain at
                     ksu_allowlist_init time to NAME.  NAME is one of
                     system_server / untrusted_app.  EXPERIMENTAL, see
                     docs/04-manager-ui.md.
  --fsuid-appid N    with --domain untrusted_app: also replace the fsuid
                     assignment in escape_with_root_profile with the constant
                     manager appid N (default 10212).  EXPERIMENTAL.

Usage:
  python3 patch_bakasu_ko.py bakasu-custom.ko out.ko --preflight --manager-stub
"""
import argparse
import hashlib
import struct
import sys

TEXT_OFF = 0x8000          # .text file offset
PREFLIGHT_VA = 0xF154      # ksu_borrowed_policy_preflight
TRACK_THRONE_VA = 0x7E30   # do_track_throne

# do_track_throne stub (8 instructions, 32 bytes):
#   stp x29,x30,[sp,#-16]! ; mov x29,sp
#   bl  ksu_unregister_all_manager  (0x87cc)
#   movz w0,#10212 ; movz w1,#0
#   bl  ksu_register_manager        (0x8420)
#   ldp x29,x30,[sp],#16 ; ret
MANAGER_STUB = [0xA9BF7BFD, 0x910003FD, 0x94000265, 0x5284FC80,
                0x52800001, 0x94000177, 0xA8C17BFD, 0xD65F03C0]

# Inline copy of init_default_profiles() inside ksu_allowlist_init (0x24c)
# is dead code in this build (the compiler also inlined it twice inside
# kernelsu_init).  The live copies are in .init.text at 0x118 (non-late-load)
# and at 0x188..0x1c8 (late-load).  Only the late-load path is patched here
# because borrowed mode is late-load.
INIT_TEXT_OFF = 0x24C40      # .init.text file offset
INIT_RODATA_OFF = 0x20310    # .init.rodata file offset
RELA_INIT_OFF = 0x49F20      # .rela.init.text file offset, entry size 24
RELA_INIT_SIZE = 0x3558
INIT_RODATA_BLANK = 0x3900   # 24-byte blank slot inside .init.rodata

# Domain string (24 bytes incl. NUL padding)
DOMAINS = {
    "system_server": b"u:r:system_server:s0",
    "untrusted_app": b"u:r:untrusted_app:s0",
}


def rd32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def wr32(b, off, v):
    struct.pack_into("<I", b, off, v)


def patch_preflight(b):
    off = TEXT_OFF + PREFLIGHT_VA
    if rd32(b, off) != 0xD503233F or rd32(b, off + 4) != 0xA9BD7BFD:
        raise SystemExit("preflight signature mismatch at %#x" % off)
    b[off:off + 8] = bytes.fromhex("00008052c0035fd6")  # mov w0,#0 ; ret
    print("[+] preflight patched")


def patch_manager_stub(b):
    off = TEXT_OFF + TRACK_THRONE_VA
    if rd32(b, off) != 0xD503233F:  # paciasp at function entry
        raise SystemExit("do_track_throne signature mismatch at %#x" % off)
    for i, w in enumerate(MANAGER_STUB):
        wr32(b, off + 4 * i, w)
    print("[+] do_track_throne stub patched")


def patch_domain(b, name):
    s = DOMAINS[name]
    assert len(s) <= 24
    s = s + b"\x00" * (24 - len(s))
    b[INIT_RODATA_OFF + INIT_RODATA_BLANK:INIT_RODATA_OFF + INIT_RODATA_BLANK + 24] = s
    # Late-load inline copy inside kernelsu_init: 0x188..0x1c8
    #   adrp x8,  .bss+0x910            (kept)
    #   add  x8,  x8, #0x0              (kept)
    #   mov  x9,  #0x1ffffffffff        (kept)
    #   adrp x11, .init.rodata+0x3900   (was .rodata+0x405, reloc 0x194)
    #   add  x11, x11, #0x0             (reloc 0x198 addend 0x3900)
    #   mov  w19, #1 ; mov x1, xzr
    #   str  x9,  [x8, #144]
    #   ldr  x9,  [x11, #16]
    #   ldp  x10, x13, [x11]
    #   str  x9,  [x8, #184]
    #   adrp x11, .bss+0x904            (reloc moved 0x1bc -> 0x1b4)
    #   stp  x10, x13, [x8, #168]
    #   stp  xzr, x19, [x8]             (reloc at 0x1bc removed)
    #   nop ; nop ; nop
    it = INIT_TEXT_OFF
    w = lambda x: rd32(b, it + x)
    ins = [w(0x188), w(0x18C), w(0x190), w(0x194), w(0x198),
           0x52800033,   # 19c mov w19,#1
           0xAA1F03E1,   # 1a0 mov x1,xzr
           0xF9004909,   # 1a4 str x9,[x8,#144]
           0xF9400969,   # 1a8 ldr x9,[x11,#16]
           0xA940356A,   # 1ac ldp x10,x13,[x11]
           0xF9005D09,   # 1b0 str x9,[x8,#184]
           w(0x1BC),     # 1b4 adrp x11,.bss+0x904
           0xA90AB50A,   # 1b8 stp x10,x13,[x8,#168]
           w(0x1B8),     # 1bc stp xzr,x19,[x8]
           0xD503201F, 0xD503201F, 0xD503201F]
    for i, v in enumerate(ins):
        wr32(b, it + 0x188 + 4 * i, v)
    # Retarget relocations in .rela.init.text.
    n = RELA_INIT_SIZE // 24
    targets = {0x194, 0x198}
    seen = set()
    for k in range(n):
        o = RELA_INIT_OFF + k * 24
        r_off, r_info, r_add = struct.unpack_from("<QQq", b, o)
        if r_off in targets:
            struct.pack_into("<QQq", b, o, r_off, (1783 << 32) | (r_info & 0xFFFFFFFF), 0x3900)
            seen.add(r_off)
        if r_off == 0x1BC and (r_info & 0xFFFFFFFF) == 275 and r_add == 0x904:
            struct.pack_into("<Q", b, o, 0x1B4)  # move ADRP reloc to its new slot
    if seen != targets:
        raise SystemExit("relocation retarget incomplete: %s" % sorted(seen))
    print("[+] default_root_profile domain -> %s" % name)


def patch_fsuid(b, appid):
    # escape_with_root_profile: "ldr w8,[x20]" then "str w8,[x19,#28]" (fsuid)
    off = TEXT_OFF + 0x1F28
    if rd32(b, off) != 0xB9400288 or rd32(b, off + 4) != 0xB9001E68:
        raise SystemExit("fsuid assignment signature mismatch at %#x" % off)
    # movz w8, #appid  (appid < 65536)
    wr32(b, off, 0x52800008 | ((appid & 0xFFFF) << 5))
    print("[+] escape_with_root_profile fsuid -> %d" % appid)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("dst")
    ap.add_argument("--preflight", action="store_true")
    ap.add_argument("--manager-stub", action="store_true")
    ap.add_argument("--domain", choices=sorted(DOMAINS))
    ap.add_argument("--fsuid-appid", type=int, default=0)
    a = ap.parse_args()
    b = bytearray(open(a.src, "rb").read())
    print("[*] input  %s (%d bytes, md5 %s)" % (a.src, len(b), hashlib.md5(b).hexdigest()))
    if a.preflight:
        patch_preflight(b)
    if a.manager_stub:
        patch_manager_stub(b)
    if a.domain:
        patch_domain(b, a.domain)
        if a.domain == "untrusted_app" and a.fsuid_appid:
            patch_fsuid(b, a.fsuid_appid)
    open(a.dst, "wb").write(b)
    print("[*] output %s (md5 %s)" % (a.dst, hashlib.md5(b).hexdigest()))


if __name__ == "__main__":
    main()
