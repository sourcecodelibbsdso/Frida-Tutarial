'use strict';
/*
 * Universal Hook Agent
 * ====================
 * A swiss-army-knife Frida agent: hooks, tracing, Java layer,
 * native layer, SSL bypass and helper utilities.
 *
 * Usage:
 *   frida -U -f com.example.app -l universal_hook_agent.js
 *   python tools/runner.py -U -f com.example.app -s agents/universal_hook_agent.js
 *
 * Toggle features by editing the CONFIG object below.
 */

const CONFIG = {
    module: "libexample.so",          // target native module
    hookLibC: true,                   // hook common libc funcs (strcmp/strlen/memcpy...)
    hookJNI: false,                   // hook all Java_* JNI exports of the module
    sslBypass: true,                  // Java + native SSL pinning bypass
    traceEnv: true,                   // trace getenv / system calls (sandbox detections)
    javaStrings: true,                // intercept String.equals for debug logging
    logEverything: false              // verbose mode
};

const LOG = function (tag, msg) {
    console.log("[" + tag + "] " + msg);
};

// ------------------------------------------------------------------
// NATIVE helpers
// ------------------------------------------------------------------
function hookNativeExport(mod, name) {
    const addr = Module.findExportByName(mod, name);
    if (addr === null) return false;
    Interceptor.attach(addr, {
        onEnter(args) {
            LOG(name, "called");
        },
        onLeave(retval) {
            LOG(name, "-> " + retval);
        }
    });
    return true;
}

function installNativeHooks() {
    if (CONFIG.hookLibC) {
        ["strcmp", "strncmp", "strlen", "strcpy", "memcpy", "memcmp",
         "atoi", "atoL", "getenv", "system", "pthread_create"].forEach(function (f) {
            if (hookNativeExport("libc.so", f)) {
                if (CONFIG.logEverything) LOG("libc", "hooked " + f);
            }
        });
        LOG("native", "libc hooks installed");
    }
    if (CONFIG.hookJNI) {
        const mod = Process.findModuleByName(CONFIG.module);
        if (mod) {
            mod.enumerateExports().forEach(function (e) {
                if (e.name.indexOf("Java_") === 0) {
                    Interceptor.attach(e.address, {
                        onEnter(args) { LOG(e.name, "called"); },
                        onLeave(retval) { LOG(e.name, "-> " + retval); }
                    });
                }
            });
            LOG("native", "JNI hooks installed on " + CONFIG.module);
        } else {
            LOG("native", "module not loaded yet: " + CONFIG.module);
        }
    }
    if (CONFIG.traceEnv) {
        const getenv = Module.findExportByName("libc.so", "getenv");
        if (getenv) {
            Interceptor.attach(getenv, {
                onEnter(args) {
                    try {
                        LOG("env", "getenv(" + args[0].readUtf8String() + ")");
                    } catch (e) {}
                }
            });
        }
    }
}

// ------------------------------------------------------------------
// JAVA helpers
// ------------------------------------------------------------------
function installJavaHooks() {
    if (!Java.available) { LOG("java", "not available"); return; }
    Java.perform(function () {
        // String.equals logging (debug)
        if (CONFIG.javaStrings) {
            const Str = Java.use("java.lang.String");
            Str.equals.implementation = function (other) {
                const s = other ? other.toString() : "null";
                LOG("str", "equals: '" + this.toString() + "' vs '" + s + "'");
                return this.equals(other);
            };
        }
        // Android SharedPreferences logging
        try {
            const SP = Java.use("android.app.SharedPreferencesImpl");
            SP.getString.implementation = function (key, def) {
                const v = this.getString(key, def);
                LOG("sp", key + " = " + v);
                return v;
            };
        } catch (e) {}
        LOG("java", "hooks installed");
    });
}

// ------------------------------------------------------------------
// SSL PINNING BYPASS
// ------------------------------------------------------------------
function installSslBypass() {
    if (Java.available) {
        Java.perform(function () {
            try {
                const TrustManagerImpl = Java.use("com.android.org.conscrypt.TrustManagerImpl");
                TrustManagerImpl.verifyChain.implementation = function () {
                    return this.verifyChainImpl.apply(this, arguments);
                };
            } catch (e) {}
            try {
                const CertPinner = Java.use("okhttp3.CertificatePinner");
                CertPinner.check.overload("java.lang.String", "java.util.List")
                    .implementation = function () {};
            } catch (e) {}
        });
    }
    const sslGet = Module.findExportByName("libssl.so", "SSL_get_verify_result");
    if (sslGet) {
        Interceptor.replace(sslGet, new NativeCallback(function () {
            return 0;
        }, "int", ["pointer"]));
    }
    LOG("ssl", "pinning bypass installed");
}

// ------------------------------------------------------------------
// BOOT
// ------------------------------------------------------------------
setImmediate(function () {
    LOG("agent", "universal hook agent v1.0 loaded");
    installNativeHooks();
    installJavaHooks();
    if (CONFIG.sslBypass) installSslBypass();
    LOG("agent", "ready. interact with the app to see hook output.");
});
