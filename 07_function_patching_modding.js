'use strict';
/*
 * Example 07 - Lib Modding (Patching Native Code)
 * ===============================================
 * Purpose:  Modify native code behavior at runtime:
 *           1. Interceptor.replace - full function re-implementation
 *           2. Memory.patchCode  - flip individual instructions
 *           3. Memory.protect    - make a region writable first
 * Usage:    frida -U -f com.example.app -l 07_function_patching_modding.js
 */

const LIB = "libexample.so";

// ------------------------------------------------------------------
// 1) Full function replacement with Interceptor.replace
// ------------------------------------------------------------------
function replaceFunction(moduleName, exportName, impl) {
    const addr = Module.findExportByName(moduleName, exportName);
    if (addr === null) { console.log("[!] " + exportName + " not exported"); return; }
    Interceptor.replace(addr, new NativeCallback(impl,
        "int", ["pointer", "int"]));
    console.log("[*] Replaced " + exportName);
}

// Classic license check: int check_key(const char* key, int mode)
// We ignore both args and always return 1 (valid).
replaceFunction(LIB, "check_key", function (keyPtr, mode) {
    try { console.log("[+] check_key called with key=" + keyPtr.readUtf8String()); }
    catch (e) { /* ignore */ }
    return 1;
});

// ------------------------------------------------------------------
// 2) Instruction-level patching with Memory.patchCode
// ------------------------------------------------------------------
function patchBytesAt(moduleName, exportName, offset, hexBytes) {
    const base = Module.findExportByName(moduleName, exportName);
    if (base === null) { console.log("[!] export missing"); return; }
    const target = base.add(offset);
    const bytes = hexBytes.split(" ").map(function (b) { return parseInt(b, 16); });
    // Make the page writable, patch, restore protection
    Memory.patchCode(target, bytes.length, function (code) {
        code.writeByteArray(bytes);
    });
    console.log("[*] Patched " + exportName + "+" + offset +
                " with [" + hexBytes + "]");
}

// Example: on ARM64 'beq <skip>' is 0x54 00 00 01 style; this is a NOP demo.
// Real-world: change a conditional branch (beq/bne) to NOP to skip a check.
patchBytesAt(LIB, "verify_flag", 0x14, "1F 20 03 D5");  // ARM64 NOP

// ------------------------------------------------------------------
// 3) Read & write memory in a data region (e.g. patch a global flag)
// ------------------------------------------------------------------
function patchGlobalFlag(moduleName, exportName, offset, value) {
    const base = Module.findExportByName(moduleName, exportName);
    const addr = base.add(offset);
    Memory.protect(addr, 4, "rwx");
    addr.writeU32(value);
    console.log("[*] Wrote " + value + " to global at " + addr);
}
// patchGlobalFlag(LIB, "some_getter", 0x2c, 0);

console.log("[*] Lib modding hooks installed. Interact with the app.");
