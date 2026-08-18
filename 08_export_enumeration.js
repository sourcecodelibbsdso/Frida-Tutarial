'use strict';
/*
 * Example 08 - Export / Symbol Enumeration
 * ========================================
 * Purpose:  Map out a module: modules list, exports, imports,
 *           symbols and memory ranges. The starting point for RE.
 * Usage:    frida -U -f com.example.app -l 08_export_enumeration.js
 */

const LIB = "libexample.so";

console.log("================ MODULES ================");
Process.enumerateModules().forEach(function (m) {
    console.log("  " + m.name.padEnd(40) + " " + m.base + " size=" + m.size);
});

function dumpModule(moduleName) {
    console.log("\n================ " + moduleName + " ================");
    const mod = Process.getModuleByName(moduleName);

    console.log("\n-- EXPORTS --");
    mod.enumerateExports().forEach(function (e) {
        console.log("  " + e.type.padEnd(6) + " " + e.name.padEnd(48) + " @ " + e.address);
    });

    console.log("\n-- IMPORTS --");
    mod.enumerateImports().forEach(function (i) {
        console.log("  " + i.module.padEnd(24) + " " + i.name.padEnd(48) + " -> " + i.address);
    });

    console.log("\n-- SYMBOLS --");
    try {
        mod.enumerateSymbols().slice(0, 100).forEach(function (s) {
            console.log("  " + s.type.padEnd(6) + " " + s.name.padEnd(48) + " @ " + s.address);
        });
    } catch (e) { console.log("  (symbols unavailable)"); }

    console.log("\n-- MEMORY RANGES --");
    mod.enumerateRanges("r--").forEach(function (r) {
        console.log("  " + r.protection.padEnd(8) + " " + r.base + " size=" + r.size +
                    (r.file ? " file=" + r.file.path : ""));
    });
}

dumpModule(LIB);
console.log("\n[*] Enumeration done.");
