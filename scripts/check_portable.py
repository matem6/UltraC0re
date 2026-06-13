#!/usr/bin/env python3
# check_portable.py <ps2-emu-compiler_dump.bin>
#
# Heuristic portability checker for the UltraC0re "Part B" methodology (eboot -> 0x40).
# Given a dump of a PS2-emulator JIT compiler (ps2-emu-compiler.self / "the 0x40"), it looks
# for the STRUCTURAL signatures that the route into the compiler relies on:
#
#   1. OOB-write doorbell handler   -> the primitive used to corrupt a heap object
#        mov rax, fs:[0] ; mov rdi, [rax-0x18] ; ... ; mov rax, [rdi] ; call [rax+0x60]
#   2. method70 vcall on a global heap object -> the hijack TARGET (Jak X: 0x18dd0)
#        mov REG, [rip+disp] ; mov rdi, REG ; mov rax, [REG] ; call [rax+0x70]
#   3. ROP gadgets for the post-hijack spin-loop (stack pivot, pop rax, write, syscall)
#
# A positive result means the same vectors exist in this build (offsets differ per game and must be
# re-based); it does NOT prove full exploitability -- bridge layout and runtime reachability still
# need confirmation on hardware. A negative result means the methodology likely does not apply as-is.

import sys

try:
    import capstone
except ImportError:
    sys.exit("needs capstone:  pip install capstone")

if len(sys.argv) != 2:
    sys.exit(f"usage: {sys.argv[0]} <compiler_dump.bin>")

d = open(sys.argv[1], "rb").read()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
md.skipdata = True   # keep sweeping past data/padding instead of stopping at the first bad byte
X = capstone.x86
RIP = X.X86_REG_RIP

print(f"[*] {sys.argv[1]}  ({len(d)} bytes)")
print("[*] disassembling (linear sweep)...")
insns = list(md.disasm(d, 0))
print(f"[*] {len(insns)} instructions\n")

def is_call_slot(ins, slot):
    # call qword ptr [reg + slot]
    if ins.mnemonic != "call" or len(ins.operands) != 1:
        return None
    o = ins.operands[0]
    if o.type != X.X86_OP_MEM or o.mem.base in (0, RIP) or o.mem.index != 0 or o.mem.disp != slot:
        return None
    return o.mem.base

def reg_of(ins, idx):
    o = ins.operands[idx]
    return o.reg if o.type == X.X86_OP_REG else None

# ---------------------------------------------------------------------------
# 1) OOB-write doorbell handler:  mov rdi,[rax-0x18] (this from TLS) + call [rax+0x60] (method60)
oob_tls = 0      # mov reg,[rax-0x18] after mov rax,fs:[0]
oob_method60 = []  # the call [rax+0x60] sites that vcall a TLS object
for i, ins in enumerate(insns):
    # TLS-object load: mov reg, qword ptr [rax - 0x18]
    if (ins.mnemonic == "mov" and len(ins.operands) == 2
            and ins.operands[1].type == X.X86_OP_MEM
            and ins.operands[1].mem.disp == -0x18
            and ins.operands[1].mem.index == 0):
        # confirm a fs:[0] load shortly before
        for j in range(max(0, i - 4), i):
            if "fs:" in insns[j].op_str:
                oob_tls += 1
                break
for i, ins in enumerate(insns):
    if is_call_slot(ins, 0x60) is not None:
        # look back: mov rax,[rdi]  +  mov rdi,[reg-0x18]
        win = insns[max(0, i - 8):i]
        has_vt = any(c.mnemonic == "mov" and c.operands and c.operands[0].type == X.X86_OP_REG
                     and c.reg_name(c.operands[0].reg) == "rax"
                     and c.operands[1].type == X.X86_OP_MEM and c.operands[1].mem.disp == 0 for c in win)
        has_tls = any("- 0x18]" in c.op_str and "rdi" in c.op_str for c in win)
        if has_vt and has_tls:
            oob_method60.append(ins.address)

# ---------------------------------------------------------------------------
# 2) method70 vcall on a global heap object (hijack target):
#    mov REG,[rip+disp] ; mov rdi,REG ; mov rax,[REG] ; call [rax+0x70]
m70_any = 0       # any  mov rax,[reg]; call [rax+0x70]  (method70 slot used by the codegen)
m70_hijack = []   # the directly-hijackable ones: this=global-object, vcall slot 0x70
for i, ins in enumerate(insns):
    if is_call_slot(ins, 0x70) is None:
        continue
    win = insns[max(0, i - 6):i]
    # vtable load right before: mov rax, [REG]
    vt_reg = None
    for c in win:
        if (c.mnemonic == "mov" and c.operands and c.operands[0].type == X.X86_OP_REG
                and c.reg_name(c.operands[0].reg) == "rax"
                and c.operands[1].type == X.X86_OP_MEM and c.operands[1].mem.disp == 0
                and c.operands[1].mem.base not in (0, RIP)):
            vt_reg = c.operands[1].mem.base
    if vt_reg is None:
        continue
    m70_any += 1
    # is the object pointer (vt_reg) a RIP-relative global, and is it also passed as rdi (this)?
    glob = any(c.mnemonic == "mov" and c.operands and c.operands[0].type == X.X86_OP_REG
               and c.operands[0].reg == vt_reg and c.operands[1].type == X.X86_OP_MEM
               and c.operands[1].mem.base == RIP for c in win)
    this_obj = any(c.mnemonic == "mov" and reg_of(c, 0) == X.X86_REG_RDI and reg_of(c, 1) == vt_reg for c in win)
    if glob and this_obj:
        m70_hijack.append(ins.address)

# ---------------------------------------------------------------------------
# 3) ROP gadgets for the spin-loop
def has(pat):
    return d.find(pat) >= 0
gadgets = {
    "stack pivot (pop rsp; ret)":  has(b"\x5c\xc3"),
    "pop rax; ret":                has(b"\x58\xc3"),
    "write primitive (mov [rdi],rax; ret)": has(b"\x48\x89\x07\xc3"),
    "jmp rax / call rax":          has(b"\xff\xe0") or has(b"\xff\xd0"),
    "syscall":                     has(b"\x0f\x05"),
}

# ---------------------------------------------------------------------------
print("=== 1) OOB-write doorbell handler (the primitive) ===")
print(f"    TLS-object loads (mov reg,[fs:0-0x18]): {oob_tls}")
print(f"    method60 vcalls  (call [obj_vt+0x60]):  {len(oob_method60)}"
      + (f"   e.g. {hex(oob_method60[0])}" if oob_method60 else ""))
ok_oob = oob_tls > 0 and len(oob_method60) > 0

print("\n=== 2) method70 vcall on a heap object (the hijack target) ===")
print(f"    method70 vcalls total (call [vt+0x70]):    {m70_any}")
print(f"    directly hijackable (this=global object):  {len(m70_hijack)}"
      + (f"   e.g. {', '.join(hex(a) for a in m70_hijack[:4])}" if m70_hijack else ""))
ok_m70 = len(m70_hijack) > 0

print("\n=== 3) ROP gadgets (post-hijack spin-loop) ===")
for name, present in gadgets.items():
    print(f"    [{'OK' if present else '--'}] {name}")
ok_gadgets = sum(gadgets.values()) >= 4

print("\n" + "=" * 60)
score = sum([ok_oob, ok_m70, ok_gadgets])
if score == 3:
    print("VERDICT: PORTABLE (structural) -- all three signatures present.")
    print("  The cmd 0x215 OOB primitive, a hijackable method70 vcall, and the")
    print("  ROP gadgets all exist in this build. The methodology should apply")
    print("  after re-basing the offsets; confirm bridge layout/reachability at runtime.")
elif ok_m70 and ok_oob:
    print("VERDICT: LIKELY PORTABLE -- primitive + hijack target present, gadget set thin.")
elif ok_m70 or ok_oob:
    print("VERDICT: PARTIAL -- one core signature missing; methodology may not apply as-is.")
else:
    print("VERDICT: NOT MATCHING -- neither the OOB handler nor a hijackable method70 found.")
print("=" * 60)
print("(Heuristic only: a positive result indicates the same vectors exist, not a working exploit.)")
