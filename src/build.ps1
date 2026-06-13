# Based on original code by gezine (Luac0re: https://github.com/Gezine/Luac0re), modified.
# Build of a PS2 EE shellcode for Jak X.
# Usage:  .\build.ps1 -src shellcode.c -addr 0x100000 -out shellcode
param(
    [string]$src  = "shellcode.c",
    [string]$addr = "0x100000",
    [string]$out  = "shellcode"
)
$ee = "C:\ps2dev\ps2dev\ee\bin"
$env:PATH   = "$ee;C:\Windows\System32;C:\Windows"
$env:PS2DEV = "C:\ps2dev\ps2dev"
$env:PS2SDK = "C:\ps2dev\ps2dev\ps2sdk"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

# linker script (parametric load address, spaces around '=' MANDATORY for ld 2.45)
$ld = @"
ENTRY(_start)
SECTIONS
{
    . = $addr ;
    .text : { *(.text.startup) *(.text*) }
    .rodata : { *(.rodata*) }
    .data : { *(.data*) }
    .bss : {
        __bss_start = . ;
        *(.bss*) *(COMMON)
        __bss_end = . ;
    }
    /DISCARD/ : { *(.MIPS.abiflags) *(.reginfo) *(.comment) }
}
"@
Set-Content "$here\_link.ld" $ld -Encoding ascii

$CFLAGS = @("-D_EE","-Os","-G0","-Wall","-fno-pic","-mno-abicalls","-nostartfiles","-nostdlib",
            "-fno-builtin","-fno-tree-loop-distribute-patterns","-ffreestanding",
            "-I$env:PS2SDK\ee\include","-I$env:PS2SDK\common\include")
& mips64r5900el-ps2-elf-gcc -mno-abicalls -c start.s -o start.o
& mips64r5900el-ps2-elf-gcc @CFLAGS -c $src -o "$out.o"
if ($LASTEXITCODE -ne 0) { Write-Host "COMPILE FAIL"; return }  # $LASTEXITCODE (not $?): gcc warnings on stderr falsified $?
& mips64r5900el-ps2-elf-ld -T _link.ld start.o "$out.o" -o "$out.elf" 2>$null
if (-not (Test-Path "$here\$out.elf")) { Write-Host "LINK FAIL"; return }
& mips64r5900el-ps2-elf-objcopy -O binary "$out.elf" "$out.bin"
$sz = (Get-Item "$here\$out.bin").Length
Write-Host "OK -> $out.bin ($sz byte) @ $addr"
& mips64r5900el-ps2-elf-objdump -d "$out.elf"
