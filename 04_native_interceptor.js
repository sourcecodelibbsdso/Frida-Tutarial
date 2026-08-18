'use strict';
/*
 * Example 04 - Native Interceptor
 * ================================
 * Purpose:  Hook exported functions inside a .so native library.
 * Usage:    frida -U -f com.example.app -l 04_native_interceptor.js
 */

const TARGET_MODULE = "libexample.so";          // change me
const TARGET_EXPORT = "Java_com_example_app_NativeBridge_checkLicense";

function hookExport(moduleName, exportName) {
    const addr = Module.findExportByName(moduleName, exportName);
    if (addr === null) {
        console.log("[!] Export not found: " + exportName);
        return;
    }
    console.log("[*] Hooking " + exportName + " @ " + addr);
    Interceptor.attach(addr, {
        onEnter(args) {
            this.arg0 = args[0];
            console.log("    called, arg0 (jstring) = " + args[0]);
        },
        onLeave(retval) {
            console.log("    returns " + retval);
        }
    });
}

function hookAllExportsByPrefix(moduleName, prefix) {
    const mod = Process.getModuleByName(moduleName);
    mod.enumerateExports().forEach(function (exp) {
        if (exp.name.indexOf(prefix) === 0) {
            console.log("[*] Found export: " + exp.name + " @ " + exp.address);
            Interceptor.attach(exp.address, {
                onEnter(args) {
                    console.log("    [" + exp.name + "] called");
                },
                onLeave(retval) {
                    console.log("    [" + exp.name + "] returned");
                }
            });
        }
    });
}

// Hook a single export
hookExport(TARGET_MODULE, TARGET_EXPORT);

// Or hook every export starting with "Java_" (JNI functions)
// hookAllExportsByPrefix(TARGET_MODULE, "Java_");

setTimeout(function () { }, 0);
console.log("[*] Interceptors installed. Interact with the app now.");
