-- Based on original code by gezine (Luac0re: https://github.com/Gezine/Luac0re), modified.
PAGE_SIZE = 0x4000
PHYS_PAGE_SIZE = 0x1000

STDIN_FILENO = 0
STDOUT_FILENO = 1
STDERR_FILENO = 2

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 28
AF_ROUTE = 17
SOCK_STREAM = 1
SOCK_DGRAM = 2
SOCK_RAW = 3
IPPROTO_UDP = 17
IPPROTO_IPV6 = 41
IPV6_PKTINFO = 46
INADDR_ANY = 0

SOL_SOCKET = 0xffff
SO_REUSEADDR = 4

SCM_RIGHTS = 1

PROT_NONE = 0x0
PROT_READ = 0x1
PROT_WRITE = 0x2
PROT_EXECUTE = 0x4
GPU_READ = 0x10
GPU_WRITE = 0x20
GPU_RW = 0x30

MAP_SHARED = 0x1
MAP_PRIVATE = 0x2
MAP_FIXED = 0x10
MAP_ANONYMOUS = 0x1000
MAP_NO_COALESCE = 0x400000

O_RDONLY = 0
O_WRONLY = 1
O_RDWR = 2
O_CREAT = 0x100
O_TRUNC = 0x1000
O_APPEND = 0x2000
O_NONBLOCK = 0x4000

SIGILL = 4
SIGBUS = 10
SIGSEGV = 11
SA_SIGINFO = 0x4

PROT_READ = 0x1
PROT_WRITE = 0x2
PROT_EXEC = 0x4
PROT_RWX = PROT_READ | PROT_WRITE | PROT_EXEC

LIBKERNEL_HANDLE = 0x2001

LIBKERNEL_BASE = 0

PLATFORM = nil
FW_VERSION = nil
TITLE_ID = nil

-- Loader version string (used by payloads in their success dialog, e.g. poops). luac0re sets this in
-- its loader; our project doesn't, so payloads' show_dialog(string.format("%s",version_string,..)) would
-- error with a nil arg on the post-jailbreak path. Define it so the success dialog renders.
version_string = "UltraC0re"

THREAD_HANDLE_RUNTIME_BRIDGE = EBOOT_BASE + 0xd09e50 -- "Runtime Bridge Listener" (reads the bridge socket fd 13=WAKE1@+0xd09e5c); 0x3A1A38 was a SW-Racer leftover
THREAD_HANDLE_IOP_SPU2 = EBOOT_BASE + 0x5BF9738
THREAD_HANDLE_GS = EBOOT_BASE + 0x57F89B0

-- eboot scratch memory (JAK X)
DIALOG_SCRATCH = EBOOT_BASE + 0x3C00000
LUA_PIVOT_RAX = EBOOT_BASE + 0x21DCED8
LUA_PIVOT_SCRATCH = EBOOT_BASE + 0x1C00000

-- ROP gadget constants (JAK X — from src/jakx_ultrac0re.c, verified)
RET = EBOOT_BASE + 0x4C
POP_RAX_RET = EBOOT_BASE + 0xAC2FE
POP_RBX_RET = EBOOT_BASE + 0x85B1
POP_RCX_RET = EBOOT_BASE + 0x55293
POP_RDI_RET = EBOOT_BASE + 0x6EE87
POP_RSI_RET = EBOOT_BASE + 0x77F35
POP_RDX_RET = EBOOT_BASE + 0x9BB08
POP_RBP_RET = EBOOT_BASE + 0x79
POP_RSP_RET = EBOOT_BASE + 0x48279
POP_R14_RET = EBOOT_BASE + 0x77F34
POP_R15_RET = EBOOT_BASE + 0x6EE86
-- Gadget for the 6-argument call_rop (r8=arg5, r9=arg6). Jak X does NOT have clean pop r8/r9 -> custom setters.
-- r8: SET_R8_RSI (eboot, clean ret). r9: sign-extend gadget in libkernel_sys (the eboot only has zero-extend,
-- unusable because the RET-table delta is negative). LIBKERNEL_SYS_BASE leaked at runtime.
SET_R8_RSI = EBOOT_BASE + 0x38643 -- mov r8,rsi; mov[rdi+0x70],rsi; mov[rcx],r8; mov rax,[rdi+0x38]; mov rax,[rax]; movzx eax,[rax]; ret
LIBKSYS_LEAK_SLOT = 0xcd1710 -- eboot GOT slot that points into libkernel_sys
LIBKSYS_LEAK_OFF = 0xe90 -- offset of the value in libkernel_sys -> LIBKERNEL_SYS_BASE = read64(EBOOT+slot)-off
LIBK_R9_GADGET_OFF = 0x37d8d -- mov r9,rdi; movsxd rdi,[rdi+r15*4]; add rdi,r9; movzx r9d,byte[rbp-0x68]; mov r15d,r9d; jmp rdi
POP_R9_JMP_RBX = EBOOT_BASE + 0xBCC035 -- pop r9 ; jmp rbx (FULL 64-bit r9; set rbx=RET so jmp rbx -> ret continues the chain). Clobbers rbx.

-- clean-return cclosure JAK X (capstone on disc_eboot.bin):
-- luac0re uses XCHG_RAX_RBP (0x7ea4) + SUB_RAX_RDX (0x41a2) for RBP backup/restore, but those
-- gadgets do NOT exist in our eboot. Substitutes: capture RBP via push rbp;pop rdi -> mov rax,rdi,
-- RSP restore via leave;ret. The call_rop (rop.lua) must be rewritten onto these. Frame offset = empirical.
PUSH_RBP_POP_RDI = EBOOT_BASE + 0x6758C5 -- push rbp; pop rdi; add ah,al; ret  -> rdi=rbp
MOV_RAX_RDI_RET = EBOOT_BASE + 0x37D20 -- mov rax, rdi ; ret
LEAVE_RET = EBOOT_BASE + 0x5A393 -- leave ; ret
LEA_RSP_RBP_M8 = EBOOT_BASE + 0x1C359 -- lea rsp,[rbp-8]; pop rbx; pop rbp; ret
-- placeholder to keep luac0re's rop.lua from nil-erroring until it is rewritten:
XCHG_RAX_RBP = EBOOT_BASE + 0x0 -- does NOT exist in Jak X (see above)
SUB_RAX_RDX_RET = EBOOT_BASE + 0x0 -- does NOT exist clean in Jak X (see above)

-- pivot cclosure (JAK X)
-- mov rax,[LUA_PIVOT_RAX] ; jmp [rax+0x50]
LUA_PIVOT1 = EBOOT_BASE + 0xB43D8
-- xchg [rax+7], esp ; ret
LUA_PIVOT2 = EBOOT_BASE + 0x8BEE2
MOV_DEREF_RDI_RAX_RET = EBOOT_BASE + 0x6C1CC
MOV_RAX_DEREF_RAX_RET = EBOOT_BASE + 0xA0A794
OR_RAX_RDX_RET = EBOOT_BASE + 0x9CE1B -- or rax, rdx ; ret  (native rsp reconstruction: esp | 0x700000000)
JMP_SELF = EBOOT_BASE + 0x16281 -- jmp $ (native hang, no crash -> ps5debug can read)

-- native scratch (EE mirror) for diagnostics: read via ps5debug
SCR_DIAG = 0x8000336000

SCE_KERNEL_DLSYM = 0

-- Jak X GOT (0xcd...) re-derived via got_dump.py (EBOOT_BASE=0x596e4000): the old 0x388Exx were
-- luac0re's and pointed to CODE (calloc=garbage -> patch_malloc crashed). Slots confirmed from the C bootstrap
-- (sceKernel*/MsgDialog) + libc.prx disasm (malloc 0x67c40, free 0x68100).
EBOOT_OFFSETS = {
    calloc = EBOOT_BASE + 0xcd1768, -- public import (thunk 0x5e720->0x67eb0, nmemb*size)
    free = EBOOT_BASE + 0xcd16b8, -- public import (thunk 0x5e700->0x67c60)
    malloc = EBOOT_BASE + 0xcd1790, -- public import (thunk 0x5e6e0)
    realloc = EBOOT_BASE + 0xcd1728, -- public import (thunk 0x5e740)
    sceKernelOpen = EBOOT_BASE + 0xcd1800,
    sceKernelWrite = EBOOT_BASE + 0xcd17f0,
    sceKernelClose = EBOOT_BASE + 0xcd1808,
    sceKernelStat = EBOOT_BASE + 0xcd1820,
    sceKernelUsleep = EBOOT_BASE + 0xcd18b0,
    sceUserServiceGetInitialUser = EBOOT_BASE + 0xcd1c38, -- GOT GetInitialUser (used by the native bootstrap for the mount); for the dialog's USER_ID
    sceMsgDialogInitialize = EBOOT_BASE + 0xcd1c48,
    sceMsgDialogOpen = EBOOT_BASE + 0xcd1eb0,
    sceMsgDialogTerminate = EBOOT_BASE + 0xcd1ed8,
    sceKernelRemoveExceptionHandler = EBOOT_BASE + 0xcd2158, -- sigaction(416); pair 0xcd2150(Install)/0xcd2158(Remove) by NID order (TO BE CONFIRMED)
    scePthreadCreate = EBOOT_BASE + 0xcd1958, -- thr_new(455)+umtx(454) pthread cluster (get_syscalls4)
    scePthreadJoin = EBOOT_BASE + 0xcd1960, -- internal 0x801820eb0: mov fs:[0x10]+test rsi = join(thread,&retval) (get_join)
    scePthreadSelf = EBOOT_BASE + 0xcd1900, -- fs:[0x10] self-accessor (get_eh); Cancel=Self+0x10 in func.lua
    -- NOTE: the eboot does NOT import the JIT funcs in its GOT (only the compiler does), so these had no
    -- valid GOT slot here (the old 0xcd2110/18/20 pointed at wrong functions -> EINVAL). They are resolved
    -- in func.lua directly from libkernel_sys: Create=+0x19570, Alias=+0x195b0, Map=+0x195f0.
    recv_fd = EBOOT_BASE + 0x657b0, -- eboot .text function: recvmsg+SCM_RIGHTS, fd at control+0x10 (xref PLT recvmsg 0xcd1ab8)
    memcpy = EBOOT_BASE + 0xcd22c0, -- libc+0x54a60 (vmovdqu [rsi]=copy); = still the C bootstrap's libc
    memset = EBOOT_BASE + 0xcd22d0 -- libc+0x552e0 (vpshufb esi=fill)

}

LIBC_OFFSETS = {
    -- offsets for OUR libc.prx (Jak X FW) — luac0re's (0xCEED0...) were .eh_frame/garbage.
    -- Found via .text refs in live_libc.bin: enable@0x641ED sets override=1+size=-1; accessor@0x657B9 movzx;shl.
    malloc_heap_override_enabled = LIBC_BASE + 0xE6238, -- u32, flag (set/cmp@0x62B81 alloc path)
    malloc_heap_size_limit = LIBC_BASE + 0xE6230, -- u64 (-1 write @0x64471)
    malloc_heap_page_align = LIBC_BASE + 0xE6278, -- u8 (movzx;shl @0x657B9)
    malloc_heap_premapped_base = LIBC_BASE + 0xE6240, -- u64 (best-guess, luac0re layout override+8)

    sceKernelGetModuleInfoFromAddr = LIBC_BASE + 0xDBEB0, -- GOT->libkernel+0x36270 (RE: flags-check+EINVAL/EFAULT/ESRCH+FindByAddress, ref [info+0x160])
    gettimeofday = LIBC_BASE + 0xDBD60, -- GOT slot (timeval-idiom callers @0x44720/0x448A0)
    libc_strerror = LIBC_BASE + 0x559A0, -- .text fn (jump-table errno, sys_errlist@0xDA6A0)
    libc_error = LIBC_BASE + 0xDBC80 -- GOT slot (__error, 571 callers)

}

SYSCALL_TABLE = {
    read = 0x3,
    write = 0x4,
    open = 0x5,
    close = 0x6,
    setuid = 0x17,
    getuid = 0x18,
    recvmsg = 0x1b,
    sendmsg = 0x1c,
    accept = 0x1e,
    pipe = 0x2a,
    mprotect = 0x4a,
    socket = 0x61,
    connect = 0x62,
    bind = 0x68,
    setsockopt = 0x69,
    listen = 0x6a,
    socketex = 0x71,
    getsockopt = 0x76,
    netgetiflist = 0x7d,
    socketpair = 0x87,
    sysctl = 0xca,
    nanosleep = 0xf0,
    sigaction = 0x1a0,
    thr_self = 0x1b0,
    dlsym = 0x24f,
    dynlib_load_prx = 0x252,
    dynlib_unload_prx = 0x253,
    randomized_path = 0x25a,
    is_in_sandbox = 0x249,
    mmap = 0x1dd,
    getpid = 0x14,
    jitshm_create = 0x215,
    jitshm_alias = 0x216,
    unlink = 0xa,
    chmod = 0xf,
    recvfrom = 0x1d,
    getsockname = 0x20,
    rename = 0x80,
    sendto = 0x85,
    mkdir = 0x88,
    rmdir = 0x89,
    stat = 0xbc,
    getdents = 0x110,
    lseek = 0x1de,
    dup = 0x29,
    dup2 = 0x5a,
    fcntl = 0x5c,
    select = 0x5d,
    fstat = 0xbd,
    umtx_op = 0x1c6,
    cpuset_getaffinity = 0x1e7,
    cpuset_setaffinity = 0x1e8,
    rtprio_thread = 0x1d2,
    ftruncate = 0x1e0,
    sched_yield = 0x14b,
    munmap = 0x49,
    thr_new = 0x1c7,
    thr_exit = 0x1af,
    fsync = 0x5f,
    ioctl = 0x36,
    kill = 0x25
}

DLSYM_OFFSETS = {}

-- ===== DOOR1 / compiler — our path into the 0x40 =====
-- The eboot<->compiler bridge mapping (ps2_bridge_comm_rw) is ASLR'd: its base moves on every
-- PS5 reboot. The eboot keeps a pointer to that base at EBOOT_BASE+0xd09e30, so we resolve it at
-- runtime (init_bridge) instead of hardcoding it — a hardcoded base only works for the single boot
-- on which it was leaked. All bridge addresses below are offsets from that resolved base.
EBOOT_BRIDGE_PTR = 0xd09e30
COMP_FROM_D3 = 0x220220

-- Resolve the bridge base + all bridge-relative addresses. Needs read64 (memory.lua) and the
-- bootstrap-exposed EBOOT_BASE, so it MUST be called after the requires — see main.lua.
function init_bridge()
    BRIDGE = read64(EBOOT_BASE + EBOOT_BRIDGE_PTR)
    D3SHM = BRIDGE + 0x9d14e0
    FAKEVT = BRIDGE + 0x500100
    FAKE_OBJ = BRIDGE + 0x501000
    FAKE_RSP = BRIDGE + 0x502000
    MARK_DOOR1 = BRIDGE + 0x503000
    DOOR1 = BRIDGE + 0x7390
    return BRIDGE
end
-- compiler gadgets (comp-relative offsets)
C_PIVOT1 = 0x135034 -- mov rcx,[rdi+0x98]; mov rax,[rdi]; call [rax+0x38]
C_PIVOT2 = 0x2090f0 -- push rcx; jmp [rax-0x4f]
C_POPRSPDEREF = 0x1769bc
C_PRAX = 0x1aea4
C_PRDI_PRBP = 0x863
C_WRDI = 0x1f73bb
C_JMPSELF = 0x8b394
C_MOVRAXDEREF = 0x18997
-- extra gadgets for the jit-compat call primitive (jit_rop, up to 4 args)
C_PRSI_PRBP = 0x78 -- pop rsi; pop rbp; ret
C_MOVRDXRSI = 0x867de -- mov rdx, rsi; ret
C_PRCX = 0xc7c2f -- pop rcx; adc byte [rax+0x63], cl; ret  (rax must be a writable scratch)
C_PRBX = 0x128708 -- pop rbx; ret
C_MOVRAXRDI = 0x13ad20 -- mov rax, rdi; ret
GOT_GETPID = 0x225cb8
-- fake-vtable (15 entries, comp-relative offsets)
VTOFF = {
    0x13a360, 0x13a370, 0x13a390, 0x94e0, 0x13a3d0, 0x13a420, 0x9520, 0x95a0,
    0x9620, 0x96d0, 0x9780, 0x9800, 0x9880, 0x9930, 0x99e0
}
-- DOOR1 fields
D1_TRIG = 0x3CE8
D1_JVT = 0x3CF0
D1_S1 = 0x3CF8
D1_S2 = 0x3D20
D1_S2B = 0x3D28
D1_RDI = 0x3D18
D1_S3 = 0x3D30
D1_NIT = 0x4134
OBJ_OFF = 0x5000240

-- thread handles (pthread_t) found via enum scePthreadCreate(0xb754b0): &handle=rdi, name=r8 (xref thread strings).
-- Overrides the luac0re values (lines ~66-68, wrong for Jak X). read64(THREAD_HANDLE_*)=live handle.
THREAD_HANDLE_IOP_SPU2 = EBOOT_BASE + 0x8460148 -- name "Runtime_IOP-SPU2" (game crashes if not killed)
THREAD_HANDLE_GS = EBOOT_BASE + 0x805f378 -- name "GS"
