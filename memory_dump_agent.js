'use strict';
/*
 * Memory Dump Agent
 * =================
 * Hex-dumps a region, searches for byte patterns, and finds strings
 * referencing a given pointer. Useful to locate data structures and
 * to dump decrypted buffers right after an API call.
 *
 * Usage:  frida -U -n com.example.app -l memory_dump_agent.js
 */

const HEXDUMP_DEFAULT = {
    module: "libexample.so",
    offset: 0x0,        // module_base + offset
    length: 256
};

const SEARCH_DEFAULT = {
    pattern: "de ad be ef",      // hex pattern, spaces optional
    module: "libexample.so"
};

function hexdumpRegion(mod, offset, length) {
    const m = Process.getModuleByName(mod);
    const addr = m.base.add(offset);
    console.log("[*] hexdump " + mod + "+0x" + offset.toString(16) + " (" + length + " bytes)");
    console.log(hexdump(addr, { length: length, header: true, ansi: false }));
}

function searchPattern(pattern, modName) {
    const bytes = pattern.split(/\s+/).filter(Boolean).map(function (b) {
        return parseInt(b, 16);
    });
    const needle = new Uint8Array(bytes);
    const ranges = Process.getModuleByName(modName).enumerateRanges("r--");
    let hits = 0;
    ranges.forEach(function (r) {
        try {
            const buf = Memory.readByteArray(r.base, Math.min(r.size, 64 * 1024 * 1024));
            const hay = new Uint8Array(buf);
            for (let i = 0; i + needle.length <= hay.length; i++) {
                let ok = true;
                for (let j = 0; j < needle.length; j++) {
                    if (hay[i + j] !== needle[j]) { ok = false; break; }
                }
                if (ok) {
                    hits++;
                    console.log("[*] HIT @ " + r.base.add(i) + " (in " + r.protection + " region)");
                }
            }
        } catch (e) { /* skip */ }
    });
    console.log("[*] Search done. " + hits + " hit(s).");
}

function scanModuleStrings(modName, minLen) {
    const ranges = Process.getModuleByName(modName).enumerateRanges("r--");
    const out = new Set();
    ranges.forEach(function (r) {
        try {
            const bytes = Memory.readByteArray(r.base, r.size);
            const u8 = new Uint8Array(bytes);
            let cur = "";
            for (let i = 0; i < u8.length; i++) {
                const c = u8[i];
                if (c >= 0x20 && c <= 0x7e) { cur += String.fromCharCode(c); }
                else {
                    if (cur.length >= minLen) out.add(cur);
                    cur = "";
                }
            }
        } catch (e) {}
    });
    console.log("[*] Strings (" + out.size + " found, min " + minLen + "):");
    out.forEach(function (s) { console.log("  " + JSON.stringify(s)); });
}

// ---- expose as rpc so python tools can call these ----
rpc.exports = {
    hexdump: hexdumpRegion,
    search: searchPattern,
    strings: scanModuleStrings,
    modules: function () {
        return Process.enumerateModules().map(function (m) { return m.name; });
    }
};

console.log("[*] Memory dump agent loaded. RPC methods: hexdump, search, strings, modules");
