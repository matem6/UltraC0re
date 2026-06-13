/* Based on original code by gezine (Luac0re: https://github.com/Gezine/Luac0re), modified. */
#include <tamtypes.h>
#define ENC_SRC 0x71cac0
#define DST 0x01FF01A0 /* TOP of PS2 RAM (~31.9MB), FREE zone like luac0re — NOT 0x800000 (game/JIT region) */
#define N 6144         /* bytes copied to DST: covers the shellcode with setup_lua_primitives (~6024); 6144*4=24576<0x6200 body */
int main(){ volatile u32* s=(volatile u32*)ENC_SRC; volatile u8* d=(volatile u8*)DST;
  for(int i=0;i<N;i++) d[i]=(u8)s[i]; ((void(*)(void))DST)(); return 0; }
