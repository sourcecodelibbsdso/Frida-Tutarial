'use strict';
/*
 * Example 05 - String Extractor
 * =============================
 * Purpose:  Extract ASCII/UTF-8 strings from a loaded .so module,
 *           plus its export (function) names.
 * Usage:    frida -U -f com.example.app -l 05_string_extractor.js
 *           Optional: pass module name via env var TARGET_MOD
 */

const TARGET_MODULE = process.env.TARGET_MOD || "libexample.so";

function extractStrings(moduleName, minLen) {
    const mod = Process.getModuleByName(moduleName);
    console.log("[*] Module base : " + mod.base + " size " + mod.size);
    console.log("[*] Scanning for strings (min length " + minLen + ")...\n");

    const ranges = mod.enumerateRanges("r--");
    const found = [];
    ranges.forEach(function (range) {
        try {
            const bytes = Memory.readByteArray(range.base, range.size);
            const u8 = new Uint8Array(bytes);
            let current = "";
            for (let i = 0; i < u8.length; i++) {
                const c = u8[i];
                if (c >= 0x20 && c <= 0x7e) {
                    current += String.fromCharCode(c);
                } else {
                    if (current.length >= minLen) found.push(current);
                    current = "";
                }
            }
            if (current.length >= minLen) found.push(current);
        } catch (e) { /* region unreadable, skip */ }
    });

    // Deduplicate + print
    const unique = Array.from(new Set(found));
    unique.forEach(function (s) {
        console.log("  STR " + JSON.stringify(s));
    });
    console.log("\n[*] Total unique strings: " + unique.length);
}

function listExports(moduleName) {
    const mod = Process.getModuleByName(moduleName);
    const exps = mod.enumerateExports();
    console.log("[*] Exported functions (" + exps.length + "):");
    exps.forEach(function (e) {
        console.log("  EXP " + e.type.padEnd(7) + " " + e.name + " @ " + e.address);
    });
}

try {
    listExports(TARGET_MODULE);
    extractStrings(TARGET_MODULE, 8);
} catch (e) {
    console.log("[!] Error: " + e);
    console.log("    Is the module loaded? Check Process.enumerateModules() first.");
}
