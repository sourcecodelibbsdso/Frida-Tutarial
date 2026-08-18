#!/usr/bin/env python3
"""
Example 02 - Arguments & Return Values
======================================
Purpose:     Read and MODIFY arguments / return values of a hooked function.
             Demonstrates how to tamper with app logic in real time.
Requires:    A target that uses strcmp() with a secret (e.g. license check).
Run:         python 02_arguments_return_values.py [package_name]
"""

import sys

import frida

PACKAGE = sys.argv[1] if len(sys.argv) > 1 else "com.example.app"

JS_SNIPPET = r"""
'use strict';

// ------------------------------------------------------------------
// 1) READ arguments (onEnter) and return value (onLeave)
// ------------------------------------------------------------------
Interceptor.attach(Module.findExportByName("libc.so", "strcmp"), {
    onEnter(args) {
        this.s1 = args[0];
        this.s2 = args[1];
    },
    onLeave(retval) {
        try {
            console.log("[strcmp] '" + this.s1.readUtf8String() + "' vs '" +
                        this.s2.readUtf8String() + "' -> " + retval.toInt32());
        } catch (e) {
            console.log("[strcmp] (unreadable) -> " + retval.toInt32());
        }
    }
});

// ------------------------------------------------------------------
// 2) SPOOF the return value -> force "strings are equal"
//    (classic license-check bypass)
// ------------------------------------------------------------------
Interceptor.replace(Module.findExportByName("libc.so", "strcmp"),
    new NativeCallback(function (a, b) {
        try {
            console.log("[strcmp-SPOOF] '" + a.readUtf8String() + "' vs '" +
                        b.readUtf8String() + "' -> forced 0 (EQUAL)");
        } catch (e) { /* ignore */ }
        return 0;  // always equal
    }, "int", ["pointer", "pointer"]));

// ------------------------------------------------------------------
// 3) MODIFY an argument BEFORE the real call happens
// ------------------------------------------------------------------
Interceptor.attach(Module.findExportByName("libc.so", "strcpy"), {
    onEnter(args) {
        // args[0] = dst, args[1] = src
        const original = args[1].readUtf8String();
        console.log("[strcpy] src was: '" + original + "'");
        args[1].writeUtf8String("hacked_string");
        console.log("[strcpy] src now: 'hacked_string' (arg modified)");
    }
});

console.log("[*] argument/return tampering hooks installed.");
"""


def on_message(message, data):
    if message["type"] == "send":
        print("[MESSAGE]", message["payload"])
    elif message["type"] == "error":
        print("[ERROR]", message["stack"])
    else:
        print("[UNEXPECTED]", message)


def main():
    session = frida.get_usb_device().attach(PACKAGE)
    script = session.create_script(JS_SNIPPET)
    script.on("message", on_message)
    script.load()
    print(f"[*] Attached to {PACKAGE}. Press Ctrl+C to detach.")
    try:
        sys.stdin.read()
    except KeyboardInterrupt:
        pass
    session.detach()


if __name__ == "__main__":
    main()
