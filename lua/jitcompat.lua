-- Based on original code by gezine (Luac0re: https://github.com/Gezine/Luac0re), modified.
-- jitcompat.lua — luac0re jit/* API surface, reimplemented on OUR cmd-0x215 engine (jit_run/jit_sc).
-- Lets unmodified luac0re payloads (jit_read/write/malloc/func_wrap/syscall/sceKernelJit*) run on Jak X.
-- No luac0re oob2/3/4 machinery: jit_rop here is just a builder over our persistent 0x40 spin.
-- Call primitive supports up to 4 register args (rdi/rsi/rdx/rcx) — enough for the payloads' native calls.
-- Scratch inside the bridge (set by jit_compat_init after BRIDGE/J_COMP exist). Must not collide with
-- door1 scratch (FAKEVT +0x500100, FAKE_RSP +0x502000, J_* +0x504xxx, CTRL/DATA/IOV/MSG +0x5043xx).
function jit_compat_init()
    JIT_SCRATCH = BRIDGE + 0x505000 -- general scratch (rax target for the pop-rcx gadget side effect)
    JIT_STRING_SCRATCH = BRIDGE + 0x510000 -- string-argument marshalling area
    SHELLCODE_SCRATCH = BRIDGE + 0x540000 -- eboot-writable staging for write_shellcode (then jit_memcpy -> EE)
    JIT_BASE = J_COMP -- luac0re payloads expect JIT_BASE = compiler module base

    -- bridge program regions: contiguous from BRIDGE, r-x in eboot (executable) + rw in compiler (writable).
    -- offsets are fixed relative to BRIDGE (verified live), so reboot-stable like the rest of the bridge.
    IPU_PROG_BASE = BRIDGE + 0x9ec000
    EE_PROG_BASE = BRIDGE + 0xa2c000;
    EE_PROG_SIZE = 0x2000000
    IOP_PROG_BASE = BRIDGE + 0x2a2c000
    VU0_PROG_BASE = BRIDGE + 0x322c000
    VU1_PROG_BASE = BRIDGE + 0x3a30000
    VU0_HEAP_BASE = BRIDGE + 0x4a34000;
    VU0_HEAP_SIZE = 0x100000
    VU1_HEAP_BASE = BRIDGE + 0x4b38000;
    VU1_HEAP_SIZE = 0x400000
    SHELLCODE_BASE = EE_PROG_BASE + 0x10000 -- executable in eboot, written via the compiler

    jit_init_native_functions() -- resolve calloc/sceKernelJit*/memcpy/memset/VirtualQuery from the GOT
    jit_syscall.init() -- jit_syscall.* via the getpid+7 stub
    NEW_JIT_SOCK = ORG_JIT_SOCK -- reuse our working fd-pass channel for jit_send_recv_fd
    NEW_MAIN_SOCK = ORG_MAIN_SOCK
end

-- ===== memory in the 0x40 (direct gadgets, no full jit_rop needed) =====
function jit_read64(address)
    local comp = J_COMP
    return jit_run(function(cc)
        cc(comp + C_PRAX);
        cc(address - 0x4960) -- rax = address - 0x4960
        cc(comp + C_MOVRAXDEREF) -- rax = [rax + 0x4960] = [address]
    end)
end
function jit_read32(a) return jit_read64(a) & 0xFFFFFFFF end
function jit_read16(a) return jit_read64(a) & 0xFFFF end
function jit_read8(a) return jit_read64(a) & 0xFF end

function jit_write64(address, value)
    local comp = J_COMP
    jit_run(function(cc)
        cc(comp + C_PRDI_PRBP);
        cc(address);
        cc(0) -- rdi = address
        cc(comp + C_PRAX);
        cc(value) -- rax = value
        cc(comp + C_WRDI) -- [rdi] = rax
    end)
end
-- partial writes: read-modify-write so adjacent bytes are preserved
function jit_write32(address, value)
    local old = jit_read64(address)
    jit_write64(address, (old & ~0xFFFFFFFF) | (value & 0xFFFFFFFF))
end
function jit_write16(address, value)
    local old = jit_read64(address)
    jit_write64(address, (old & ~0xFFFF) | (value & 0xFFFF))
end
function jit_write8(address, value)
    local old = jit_read64(address)
    jit_write64(address, (old & ~0xFF) | (value & 0xFF))
end

-- ===== call primitive in the 0x40: up to 4 args (rdi/rsi/rdx/rcx) + rax, returns rax =====
function jit_rop(address, rax, arg1, arg2, arg3, arg4)
    local comp = J_COMP
    rax = rax or 0
    local str_idx = 0
    local function marshal(arg)
        if arg == nil then return 0 end
        if type(arg) == "string" then
            if #arg > 0x2500 then
                error("jit_rop string arg exceeds 0x2500")
            end
            local a = JIT_STRING_SCRATCH + str_idx * 0x2500
            write_string(a, arg)
            str_idx = str_idx + 1
            return a
        end
        return arg
    end
    local a1, a2, a3, a4 = marshal(arg1), marshal(arg2), marshal(arg3),
                           marshal(arg4)
    return jit_run(function(cc)
        cc(comp + C_PRAX);
        cc(JIT_SCRATCH) -- rax = writable scratch (for the pop-rcx side effect)
        cc(comp + C_PRCX);
        cc(a4) -- rcx = arg4  (adc [rax+0x63],cl hits scratch -> harmless)
        cc(comp + C_PRSI_PRBP);
        cc(a3);
        cc(0) -- rsi = arg3
        cc(comp + C_MOVRDXRSI) -- rdx = rsi = arg3
        cc(comp + C_PRSI_PRBP);
        cc(a2);
        cc(0) -- rsi = arg2 (final)
        cc(comp + C_PRDI_PRBP);
        cc(a1);
        cc(0) -- rdi = arg1
        cc(comp + C_PRAX);
        cc(rax) -- rax = rax (final)
        cc(address) -- call address(rdi,rsi,rdx,rcx), rax preset
    end)
end

function jit_func_wrap(function_address)
    return function(a1, a2, a3, a4)
        return jit_rop(function_address, 0, a1, a2, a3, a4)
    end
end
function jit_func_wrap_with_rax(function_address, rax)
    return function(a1, a2, a3, a4)
        return jit_rop(function_address, rax, a1, a2, a3, a4)
    end
end

-- ===== buffer helpers (ported from luac0re jit_memory.lua; built on jit_read64/jit_write64) =====
function jit_read_buffer(addr, size)
    local str = string.rep("\0", size)
    local str_data_addr = addrof(str) + 0x20
    local qwords = size // 8
    for i = 0, qwords - 1 do
        write64(str_data_addr + i * 8, jit_read64(addr + i * 8))
    end
    for i = 0, (size % 8) - 1 do
        write8(str_data_addr + qwords * 8 + i, jit_read8(addr + qwords * 8 + i))
    end
    return str
end

function jit_write_buffer(dest, buffer)
    local buffer_addr = addrof(buffer) + 0x20
    local size = #buffer
    local qwords = size // 8
    for i = 0, qwords - 1 do
        jit_write64(dest + i * 8, read64(buffer_addr + i * 8))
    end
    for i = 0, (size % 8) - 1 do
        jit_write8(dest + qwords * 8 + i, read8(buffer_addr + qwords * 8 + i))
    end
end

function jit_read_null_terminated_string(addr)
    local result = ""
    while true do
        local chunk = jit_read_buffer(addr, 0x8)
        local null_pos = chunk:find("\0")
        if null_pos then return result .. chunk:sub(1, null_pos - 1) end
        result = result .. chunk
        addr = addr + 0x8
    end
end

-- ===== jit_malloc =====
function jit_malloc(size) return jit_calloc(size, 1) end

-- ===== native functions resolved from the Jak X compiler GOT (offsets verified live via ps5debug:
--       getpid wrapper = mov rax,0x14;mov r10,rcx;syscall ; calloc thunk ; memcpy/memset prologues ;
--       sceKernelJit*/VirtualQuery real funcs in libkernel_sys) =====
JIT_GOT = {
    getpid = 0x225cb8,
    calloc = 0x225ab0,
    sceKernelJitCreateSharedMemory = 0x225d10,
    sceKernelJitCreateAliasOfSharedMemory = 0x225d18,
    sceKernelJitMapSharedMemory = 0x225d08,
    sceKernelVirtualQuery = 0x225d60,
    memcpy = 0x225e48,
    memset = 0x225e58
}
function jit_init_native_functions()
    jit_getpid_addr = jit_read64(JIT_BASE + JIT_GOT.getpid)
    jit_calloc_addr = jit_read64(JIT_BASE + JIT_GOT.calloc)
    jit_sceKernelJitCreateSharedMemory_addr =
        jit_read64(JIT_BASE + JIT_GOT.sceKernelJitCreateSharedMemory)
    jit_sceKernelJitCreateAliasOfSharedMemory_addr =
        jit_read64(JIT_BASE + JIT_GOT.sceKernelJitCreateAliasOfSharedMemory)
    jit_sceKernelJitMapSharedMemory_addr =
        jit_read64(JIT_BASE + JIT_GOT.sceKernelJitMapSharedMemory)
    jit_memcpy_addr = jit_read64(JIT_BASE + JIT_GOT.memcpy)
    jit_memset_addr = jit_read64(JIT_BASE + JIT_GOT.memset)
    jit_sceKernelVirtualQuery_addr = jit_read64(JIT_BASE +
                                                    JIT_GOT.sceKernelVirtualQuery)
    jit_sceKernelVirtualQueryAll_addr = jit_sceKernelVirtualQuery_addr + 0x30

    JIT_LIBC_BASE = jit_calloc_addr - 0x5e2e0 -- libc.prx base (calloc is at libc+0x5e2e0)

    jit_calloc = jit_func_wrap(jit_calloc_addr)
    jit_sceKernelJitCreateSharedMemory = jit_func_wrap(
                                             jit_sceKernelJitCreateSharedMemory_addr)
    jit_sceKernelJitCreateAliasOfSharedMemory = jit_func_wrap(
                                                    jit_sceKernelJitCreateAliasOfSharedMemory_addr)
    jit_sceKernelJitMapSharedMemory = jit_func_wrap(
                                          jit_sceKernelJitMapSharedMemory_addr)
    jit_memcpy = jit_func_wrap(jit_memcpy_addr)
    jit_memset = jit_func_wrap(jit_memset_addr)
    jit_sceKernelVirtualQuery = jit_func_wrap(jit_sceKernelVirtualQuery_addr)
    jit_sceKernelVirtualQueryAll = jit_func_wrap(
                                       jit_sceKernelVirtualQueryAll_addr)
end

-- ===== jit_syscall: on PS5 every syscall goes through the getpid wrapper's "mov r10,rcx; syscall"
--       at getpid+7, so arg4 (rcx) reaches r10. Up to 4 syscall args supported. =====
jit_syscall = {}
-- 5-6 arg syscalls need r8/r9, for which this compiler has NO usable ROP gadget. Solution: a tiny
-- syscall trampoline in a JIT-RWX region of the 0x40 that loads all 6 args (+num) from a struct and
-- issues the syscall. Set up with <=4-arg calls only (sceKernelJitMap is a 3-arg ioctl wrapper, no mmap).
-- Trampoline (rbx=&args; struct: [0]num [8]a1 [10]a2 [18]a3 [20]a4 [28]a5 [30]a6 [38]ret):
--   mov rbx,rdi; mov rax,[rbx]; mov rsi,[rbx+10]; mov rdx,[rbx+18]; mov r10,[rbx+20];
--   mov r8,[rbx+28]; mov r9,[rbx+30]; mov rdi,[rbx+8]; syscall; mov [rbx+38],rax; ret
local SYSCALL_TRAMPOLINE =
    "\x48\x89\xfb\x48\x8b\x03\x48\x8b\x73\x10\x48\x8b\x53\x18\x4c\x8b\x53\x20" ..
        "\x4c\x8b\x43\x28\x4c\x8b\x4b\x30\x48\x8b\x7b\x08\x0f\x05\x48\x89\x43\x38\xc3"

function jit_setup_syscall_trampoline()
    -- correct JIT-RWX pattern (from luac0re shellcode_test): valid name ptr + two separate aliases (RX/RW),
    -- map each. NOTE: this maps RX in the compiler; if PS5 enforces per-process W^X it will fail here
    -- (caught -> clean error, no crash). Kept behind JIT_ENABLE_TRAMPOLINE until validated on HW.
    local PR, PW, PX = 1, 2, 4
    local hp = JIT_SCRATCH + 0x600 -- bridge scratch for handle/addr outputs (shared)
    local name = JIT_SCRATCH + 0x680
    jit_write_buffer(name, "ultra")
    write64(hp, 0)
    jit_sceKernelJitCreateSharedMemory(name, 0x4000, PR | PW | PX, hp) -- name,len,maxProt,&base
    local base = read32(hp)
    write64(hp + 8, 0);
    write64(hp + 16, 0)
    jit_sceKernelJitCreateAliasOfSharedMemory(base, PR | PX, hp + 8) -- RX alias
    local rx_alias = read32(hp + 8)
    jit_sceKernelJitCreateAliasOfSharedMemory(base, PR | PW, hp + 16) -- RW alias
    local rw_alias = read32(hp + 16)
    write64(hp + 24, 0);
    write64(hp + 32, 0)
    jit_sceKernelJitMapSharedMemory(rw_alias, PR | PW, hp + 32) -- writable view in compiler
    local write_addr = read64(hp + 32)
    jit_sceKernelJitMapSharedMemory(rx_alias, PR | PX, hp + 24) -- executable view in compiler
    local exec_addr = read64(hp + 24)
    if exec_addr == 0 or write_addr == 0 then
        error(string.format("jit trampoline map failed (exec=0x%x write=0x%x)",
                            exec_addr, write_addr))
    end
    jit_write_buffer(write_addr, SYSCALL_TRAMPOLINE) -- appears at exec_addr (aliased)
    JIT_TRAMP_EXEC = exec_addr
    JIT_TRAMP_ARGS = JIT_SCRATCH + 0x700 -- bridge scratch for the arg struct
end

JIT_ENABLE_TRAMPOLINE = false -- 6-arg jit syscalls via JIT-RWX trampoline (needs HW validation; payloads don't need it)
function jit_syscall6(num, a1, a2, a3, a4, a5, a6)
    if not JIT_TRAMP_EXEC then
        error("6-arg jit syscall " .. num ..
                  " needs JIT_ENABLE_TRAMPOLINE (not validated yet)")
    end
    local A = JIT_TRAMP_ARGS
    write64(A + 0x00, num);
    write64(A + 0x08, a1 or 0);
    write64(A + 0x10, a2 or 0)
    write64(A + 0x18, a3 or 0);
    write64(A + 0x20, a4 or 0);
    write64(A + 0x28, a5 or 0);
    write64(A + 0x30, a6 or 0)
    return jit_rop(JIT_TRAMP_EXEC, 0, A) -- trampoline returns the syscall result in rax
end

function jit_syscall.init()
    jit_syscall.syscall_address = jit_getpid_addr + 7
    local stub = jit_syscall.syscall_address
    local function make(num)
        return function(a1, a2, a3, a4, a5, a6)
            if a5 == nil and a6 == nil then
                return jit_rop(stub, num, a1, a2, a3, a4) -- <=4 args: rcx -> r10 via getpid+7
            end
            return jit_syscall6(num, a1, a2, a3, a4, a5, a6)
        end
    end
    for name, num in pairs(SYSCALL_TABLE) do
        if jit_syscall[name] == nil then jit_syscall[name] = make(num) end
    end
    local pid = jit_syscall.getpid()
    if not pid or pid == 0 then
        error("jit_syscall sanity check failed (pid=" .. tostring(pid) .. ")")
    end
    -- Opt-in: the 6-arg trampoline still needs HW validation (PS5 JIT-RWX map semantics). Off by default
    -- so a 5-6 arg syscall raises a clean Lua error instead of risking a native crash. Set true to enable.
    if JIT_ENABLE_TRAMPOLINE then
        local ok, err = pcall(jit_setup_syscall_trampoline)
        if not ok then
            send_notification("jit syscall trampoline unavailable: " ..
                                  tostring(err))
        end
    end
end

function jit_get_error_string()
    return "jit errno (decode unavailable)" -- best-effort: error text not decoded (non critical path)
end

function jit_get_memory_info(addr, info_buf)
    local ret = jit_sceKernelVirtualQuery(addr, 0, info_buf, 0x48)
    if ret ~= 0 then
        send_notification("jit_sceKernelVirtualQuery error: " .. to_hex(ret))
        return -1
    end
    local s = jit_read64(info_buf + 0x00)
    local e = jit_read64(info_buf + 0x08)
    return s, e - s
end

-- ===== fd-pass: send a 0x40 fd to the eboot over our working ORG_JIT_SOCK/ORG_MAIN_SOCK channel =====
function jit_send_recv_fd(target_fd, jit_src_sock, main_dest_sock)
    local CTRL = BRIDGE + 0x504300;
    local DATA = BRIDGE + 0x504340
    local IOV = BRIDGE + 0x504350;
    local MSG = BRIDGE + 0x504380
    write64(CTRL + 0x00, 0x0000ffff00000014) -- cmsg_len=0x14, cmsg_level=SOL_SOCKET
    write64(CTRL + 0x08, 1) -- cmsg_type=SCM_RIGHTS
    write64(CTRL + 0x10, target_fd)
    write64(DATA, 0)
    write64(IOV + 0x00, DATA);
    write64(IOV + 0x08, 1)
    write64(MSG + 0x00, 0);
    write64(MSG + 0x08, 0);
    write64(MSG + 0x10, IOV)
    write64(MSG + 0x18, 1);
    write64(MSG + 0x20, CTRL);
    write64(MSG + 0x28, 20)
    jit_sc(28, jit_src_sock, MSG, 0) -- sendmsg in the 0x40
    return call_rop(EBOOT_BASE + 0x657b0, 0, main_dest_sock) & 0xFFFFFFFF -- recv_fd in the eboot
end
