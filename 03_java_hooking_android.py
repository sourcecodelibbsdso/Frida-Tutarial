#!/usr/bin/env python3
"""
Example 03 - Java Hooking (Android)
===================================
Purpose:     Hook Java methods on Android: log arguments, change behavior,
             bypass a login by spoofing the return value.
Requires:    Rooted device/emulator with frida-server, or frida-gadget.
Run:         python 03_java_hooking_android.py [package_name]
"""

import sys

import frida

PACKAGE = sys.argv[1] if len(sys.argv) > 1 else "com.example.app"

JS_SNIPPET = r"""
'use strict';

if (Java.available) {
    Java.perform(function () {
        console.log("[*] Java runtime attached.");

        // ----------------------------------------------------------
        // 1) Simple method hook with argument logging
        // ----------------------------------------------------------
        const Encryptor = Java.use("com.example.app.crypto.Encryptor");
        Encryptor.encrypt.implementation = function (data) {
            console.log("[Encryptor.encrypt] called with: " + data);
            const result = this.encrypt(data);   // call the ORIGINAL
            console.log("[Encryptor.encrypt] result: " + result);
            return result;
        };

        // ----------------------------------------------------------
        // 2) Overload handling: pick the exact signature
        // ----------------------------------------------------------
        const Auth = Java.use("com.example.app.auth.AuthManager");
        Auth.checkPin.overload("java.lang.String", "boolean")
            .implementation = function (pin, isBio) {
            console.log("[AuthManager.checkPin] pin=" + pin + " bio=" + isBio);
            return this.checkPin(pin, isBio);
        };

        // ----------------------------------------------------------
        // 3) LOGIN BYPASS: force isLoggedIn() to always return true
        // ----------------------------------------------------------
        const Session = Java.use("com.example.app.auth.Session");
        Session.isLoggedIn.implementation = function () {
            console.log("[Session.isLoggedIn] -> forced TRUE (bypass)");
            return true;
        };

        // ----------------------------------------------------------
        // 4) Field read/write (patch a boolean flag in memory)
        // ----------------------------------------------------------
        const Config = Java.use("com.example.app.Config");
        Config.isTrialVersion.value = false;   // unlock "pro" features
        console.log("[Config.isTrialVersion] set to false");

        console.log("[*] Java hooks installed.");
    });
} else {
    console.log("[!] Java is not available in this process.");
}
"""


def on_message(message, data):
    if message["type"] == "send":
        print("[MESSAGE]", message["payload"])
    elif message["type"] == "error":
        print("[ERROR]", message["stack"])
    else:
        print("[UNEXPECTED]", message)


def main():
    # Spawn the app so hooks are in place before any logic runs
    device = frida.get_usb_device()
    pid = device.spawn([PACKAGE])
    session = device.attach(pid)
    script = session.create_script(JS_SNIPPET)
    script.on("message", on_message)
    script.load()
    device.resume(pid)
    print(f"[*] Spawned and attached to {PACKAGE} (pid {pid}). Ctrl+C to quit.")
    try:
        sys.stdin.read()
    except KeyboardInterrupt:
        pass
    session.detach()


if __name__ == "__main__":
    main()
