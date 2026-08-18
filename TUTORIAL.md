# Frida Reverse Engineering — Step-by-Step Tutorial

A practical, beginner-to-intermediate walkthrough. You will learn how to:
hook functions, modify arguments/returns, bypass checks, patch native
libraries, and extract functions from binaries.

**Target audience:** security researchers, CTF players, modders.
**Time to complete:** ~2–3 hours.

---

## Lesson 1 — Setup

### 1.1 Host install

```bash
pip install frida-tools frida
frida --version        # note the exact version
```

### 1.2 Android emulator/device

Download the **exact same version** of `frida-server` for your device ABI
from the [releases page](https://github.com/frida/frida/releases).

```bash
adb shell getprop ro.product.cpu.abi      # e.g. arm64-v8a
adb push frida-server-<ver>-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"
frida-ps -U
```

> 🔑 Version mismatch between host and device is the #1 cause of failure.
> Always match them.

### 1.3 Verify it works

```bash
frida-ps -U | head
frida-trace -U -f com.android.chrome -i "strlen" --no-pause
```

---

## Lesson 2 — Attaching & Spawning

Two ways to get a script into a process:

| Mode | Command | When |
|---|---|---|
| Attach | `frida -U -n com.example.app` | App already running |
| Spawn | `frida -U -f com.example.app -l hook.js` | App starts fresh, script loads first |

**Spawn is more reliable** for RE: you catch everything from the first
instruction, and the app can't detect you via "running process" checks.

### Exercise 2.1

```bash
frida -U -f com.example.app --no-pause
```

In the REPL type:

```js
Interceptor.attach(Module.findExportByName("libc.so", "getpid"), {
    onEnter(args) { console.log("getpid called"); }
});
```

---

## Lesson 3 — Hooking 101

### Native hook anatomy

```js
Interceptor.attach(Module.findExportByName("libc.so", "strlen"), {
    onEnter(args) {
        // args is an array of NativePointer (or value wrappers)
        console.log("arg0:", args[0].readUtf8String());
    },
    onLeave(retval) {
        // retval is the return value
        console.log("ret:", retval.toInt32());
    }
});
```

- `onEnter` — runs **before** the real function, `args[i]` are arguments.
- `onLeave` — runs **after**, `retval` is the return value.
- Use `this` to pass data between `onEnter` and `onLeave`.

### Reading types

| Type | API |
|---|---|
| C string | `ptr.readUtf8String()` / `ptr.readCString()` |
| int / uint | `ptr.readS32()` / `ptr.readU32()` |
| long | `ptr.readS64()` / `ptr.readU64()` |
| bytes | `ptr.readByteArray(len)` |
| float/double | `ptr.readFloat()` / `ptr.readDouble()` |
| writing | `ptr.writeUtf8String("x")` / `ptr.writeU32(1)` |

### Exercise 3.1

Hook `strcmp` and print both strings **plus** the return value. Then change
`onLeave` to spoof the return: `retval.replace(0);`

```js
Interceptor.attach(Module.findExportByName("libc.so", "strcmp"), {
    onEnter(args) {
        this.a = args[0].readUtf8String();
        this.b = args[1].readUtf8String();
    },
    onLeave(retval) {
        console.log(`"${this.a}" vs "${this.b}" -> ${retval}`);
        retval.replace(0);   // force equal
    }
});
```

✅ You just built a license-check bypass.

---

## Lesson 4 — Java (Android) Layer

Android apps run Java/Kotlin code on ART. Frida's `Java` bridge hooks it.

```js
if (Java.available) {
    Java.perform(function () {
        const Activity = Java.use("com.example.app.MainActivity");
        Activity.login.implementation = function (u, p) {
            console.log("login:", u, p);
            return this.login(u, p);   // call original
        };
    });
}
```

### Overloads

If a method has multiple signatures you must pick one:

```js
// error: "method has multiple overloads"
Activity.check.overload("int", "java.lang.String").implementation = ...
// or inspect:
console.log(Activity.check.overloads.map(o => o.toString()));
```

### Field patching

```js
const Cfg = Java.use("com.example.app.Config");
Cfg.debugMode.value = true;
```

### Bypass a login

```js
Java.perform(function () {
    const Session = Java.use("com.example.app.Session");
    Session.isAdmin.implementation = function () { return true; };
});
```

### Exercise 4.1

Use `frida-trace` on a real app's `onClick` handlers, then convert the
generated handler files into custom hooks.

```bash
frida-trace -U -f com.example.app -m "*onClick*"
```

---

## Lesson 5 — Native Libraries (.so) & JNI

Native code is compiled C/C++. Look for JNI exports `Java_<package>_<Class>_<method>`
when a Java app calls into C:

```bash
frida -U -f com.example.app -l examples/08_export_enumeration.js
```

Find the export address, then hook it:

```js
const addr = Module.findExportByName("libexample.so",
    "Java_com_example_app_NativeBridge_check");
Interceptor.attach(addr, {
    onEnter(args) {
        // args[0]=JNIEnv*, args[1]=jobject, args[2..]=real args
        const env = args[0];
        // read jstring param:
        const JNI = Java.vm.getEnv();
        const s = JNI.getStringUtfChars(args[2]).readCString();
        console.log("native check called with:", s);
    }
});
```

### Exercise 5.1

In `examples/04_native_interceptor.js`, enable `hookAllExportsByPrefix`
and observe which JNI functions the app calls while you use it.

---

## Lesson 6 — Function Extraction (Çıkarma)

### 6.1 Offline — from the .so file

```bash
python tools/extract_functions.py lib/arm64-v8a/libnative.so
python tools/extract_functions.py libnative.so --strings --json funcs.json
```

What you get: exported functions with addresses, imported libc functions
(a hint of what the code does: `strcmp` → checks, `fopen` → files, etc.),
strings (URLs, keys, error messages).

### 6.2 Online — from the running process

```bash
python tools/frida_extract_remote.py -U -n com.example.app -m libnative.so
python tools/frida_extract_remote.py -U -n com.example.app -m libnative.so --disasm Java_com_example_app_NativeBridge_login
```

The disassembly shows the exact instruction flow — including the
conditional branch you will patch in Lesson 7.

### 6.3 Reading disassembly — the 30-second course

```asm
ldr   w0, [x1]      ; load 32-bit value from address in x1
cmp   w0, #0x1234   ; compare with constant 0x1234
beq   +0x10         ; if equal, jump forward (the "good" path)
mov   w0, #0        ; else return 0 (fail)
ret
```

- `cmp` sets flags, `b.eq / b.ne / b.gt` branch on them.
- Patching `beq` → `bne` (or to NOP) flips the check.

---

## Lesson 7 — Lib Modding (Patching)

### 7.1 Full function replacement

```js
const fn = Module.findExportByName("libexample.so", "check_license");
Interceptor.replace(fn, new NativeCallback(function (key, len) {
    console.log("check_license(" + key.readUtf8String() + ") -> forced 1");
    return 1;                 // valid license
}, "int", ["pointer", "int"]));
```

### 7.2 Instruction patch (NOP out a branch)

```js
const addr = Module.findExportByName("libexample.so", "verify").add(0x24);
Memory.patchCode(addr, 4, function (code) {
    code.writeByteArray([0x1F, 0x20, 0x03, 0xD5]);  // ARM64 NOP
});
```

### 7.3 Persistent modification (real "modding")

To make a change survive a restart (no Frida), edit the `.so` on disk:

```bash
# find the offset of the instruction in the file
# (use the module base-relative address from Frida + readelf program headers)
dd if=libnative.so of=libnative_patched.so
# patch bytes at the right file offset with a hex editor / dd conv=notrunc
```

⚠️ Then re-package the APK and re-sign it. This is how "modded APKs" work.

---

## Lesson 8 — SSL Pinning & Traffic

HTTPS interception requires disabling pinning (see
`examples/06_ssl_pinning_bypass.js`).

Workflow:

1. Start proxy: `mitmproxy -p 8080`
2. Set device proxy: `adb shell settings put global http_proxy 127.0.0.1:8080`
3. Forward port: `adb forward tcp:8080 tcp:8080`
4. Install proxy CA in the system trust store (rooted) or use a pinning bypass.
5. Load `examples/06_ssl_pinning_bypass.js` and enjoy decrypted traffic.

---

## Lesson 9 — Anti-Frida / Anti-Debug Evasion

Common detections and counters:

| Detection | Counter |
|---|---|
| `frida-server` process scan | rename binary, run over adb tunnel |
| scan for `frida` strings in memory | use gadget in "listen" mode + binder |
| `ptrace` / `TracerPid` check | spawn mode (`-f`) instead of attach |
| timing checks on `getpid` | hook & fake the syscalls |
| SSL pinning in native code | hook `SSL_set_verify` / `X509_verify_cert` |

```js
// hide from simple "frida" string scans inside the app
const strstr = Module.findExportByName("libc.so", "strstr");
Interceptor.attach(strstr, {
    onEnter(args) {
        const h = args[0].readCString() || "";
        const n = args[1].readCString() || "";
        if (/frida/i.test(h) || /frida/i.test(n)) {
            this.block = true;
            console.log("[+] strstr frida-scan blocked");
        }
    },
    onLeave(retval) {
        if (this.block) retval.replace(ptr(0));
    }
});
```

---

## Lesson 10 — Putting It All Together

Your first full workflow (e.g. "why is this app slow / what does it send?"):

1. `frida-ps -U` — find the process.
2. `examples/08_export_enumeration.js` — map modules and exports.
3. `tools/extract_functions.py` (offline) + `tools/frida_extract_remote.py` (online)
   — build the function inventory.
4. Hook `strcmp/strlen/memcmp` first — cheap way to spot comparisons.
5. `agents/universal_hook_agent.js` — broad logging.
6. Disassemble the interesting function, patch it (`examples/07`).
7. Decrypt traffic (`examples/06`) to find the API endpoints.
8. Document everything in a report: asset, weakness, PoC, impact, fix.

---

## Final Exercises

1. Hook `android.util.Log` and dump every log line the app produces.
2. Find and dump all URLs in the `.so` (strings extraction).
3. Make a trial app "think" it is paid: field + return patching.
4. Extract the disassembly of a native login function and explain the flow.
5. Patch `beq` → `bne` for an anti-debug check and verify it's gone.

Good luck, and remember: **only test software you own or are authorized to test.**
