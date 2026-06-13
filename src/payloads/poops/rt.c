/* Freestanding mem* helpers for the clang/zig build (gcc inlined these as rep stosq).
   optnone + the build's -fno-builtin stops clang's loop-idiom pass from turning the
   byte loops back into a call to memset/memcpy (which would not link). */
#include "types.h"

__attribute__((used, optnone)) void *memset(void *d, int c, u64 n) {
    u8 *p = (u8 *)d;
    for (u64 i = 0; i < n; i++) p[i] = (u8)c;
    return d;
}

__attribute__((used, optnone)) void *memcpy(void *d, const void *s, u64 n) {
    u8 *a = (u8 *)d; const u8 *b = (const u8 *)s;
    for (u64 i = 0; i < n; i++) a[i] = b[i];
    return d;
}

__attribute__((used, optnone)) void *memmove(void *d, const void *s, u64 n) {
    u8 *a = (u8 *)d; const u8 *b = (const u8 *)s;
    if (a < b) { for (u64 i = 0; i < n; i++) a[i] = b[i]; }
    else       { for (u64 i = n; i-- > 0;)  a[i] = b[i]; }
    return d;
}
