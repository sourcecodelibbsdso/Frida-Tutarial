#!/usr/bin/env python3
"""
Example 01 - Basic Function Hook
================================
Purpose:     Attach to a running process and hook a libc function (strlen).
Requires:    frida + frida-tools installed, target running on device/emulator.
Run:         python 01_basic_function_hook.py [package_name]
"""

import sys

import frida

PACKAGE = sys.argv[1] if len(sys.argv) > 1 else "com.example.app"

JS_SNIPPET = r"""
'use strict';

// Hook native libc function 'strlen' and log every call.
Interceptor.attach(Module.findExportByName("libc.so", "strlen"), {
    onEnter(args) {
        try {
            console.log("[strlen] called with: " + args[0].readUtf8String());
        } catch (e) {
            console.log("[strlen] called (unreadable pointer)");
        }
    },
    onLeave(retval) {
        console.log("[strlen] returns: " + retval.toInt32());
    }
});

console.log("[*] strlen hook installed. Waiting for calls...");
"""


def on_message(message, data):
    if message["type"] == "send":
        print("[MESSAGE]", message["payload"])
    elif message["type"] == "error":
        print("[ERROR]", message["stack"])
    else:
        print("[UNEXPECTED]", message)


def main():
    # Attach to the running process by name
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
