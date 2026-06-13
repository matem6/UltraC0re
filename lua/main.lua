-- Based on original code by gezine (Luac0re: https://github.com/Gezine/Luac0re), modified.
-- main.lua — entry point: set up native primitives, then jit_init() (code-exec in the 0x40) + remote_lua_loader.
require "global"
require "rop"
require "memory"
require "func"
require "misc"
require "syscall"

init_native_functions()
syscall.init()
init_bridge() -- resolve the ASLR'd eboot<->compiler bridge base (reboot-proof)

-- USER_ID exposed by the native bootstrap at guest 0x330800 (sceUserServiceGetInitialUser from Lua hangs)
USER_ID = read64(0x8000330800) & 0xFFFFFFFF

-- FW_VERSION / TITLE_ID dynamic via sysctl (luac0re port). pcall: if they fail, they stay nil (dialog shows "?") but the loader continues.
pcall(function() FW_VERSION = get_fwversion() end)
pcall(function() TITLE_ID = get_title_id() end)

require "door1"
require "jitcompat" -- luac0re jit/* API on our engine, for payload compatibility
jit_init() -- enters the 0x40 spin + fd-pass setup (ORG_JIT_SOCK=3, ORG_MAIN_SOCK=WAKE1) + cancel bridge listener
-- jit-compat layer init (native funcs/jit_syscall/regions). pcall: if it fails, the loader still comes up.
local jit_ok, jit_err = pcall(jit_compat_init)
if not jit_ok then
    send_notification("jitcompat init failed: " .. tostring(jit_err))
end
remote_lua_loader(8888) -- remote lua loader: socket AF_INET via fd-pass, bind/listen/accept eboot-native, run_lua_buffer

while true do end
