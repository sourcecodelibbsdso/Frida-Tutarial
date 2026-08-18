# Frida Reverse Engineering Kit

A ready-to-use starter kit for **mobile & native app reverse engineering** with Frida.

Contains:

- 🪝 **Frida agent scripts** — function hooking, argument/return reading & patching
- ☕ **Java (Android) layer hooking** — `Java.perform`, method overload handling, login bypass
- ⚙️ **Native lib modding** — `Interceptor.attach/replace`, `Memory.patchCode`, byte patching
- 🔎 **Function extraction** — export/symbol enumeration, string dump, memory scanning
- 🧰 **Python tooling** — script runner + function extractor
- 📖 **Step-by-step tutorial (English)** — from zero to custom agent

> ⚠️ **Legal disclaimer:** This material is for **security research, CTF, education and
> authorized testing only** — use it exclusively on your own devices, emulators, or apps you
> have explicit permission to test. Unauthorized use is illegal. You are responsible for
> compliance with applicable laws.

---

## Table of Contents

1. [What is Frida?](#what-is-frida)
2. [Installation](#installation)
3. [Quick Start](#quick-start)
4. [What is Hooking?](#what-is-hooking)
5. [Example Index](#example-index)
6. [Function Extraction](#function-extraction)
7. [Lib Modding (Patching Native Code)](#lib-modding-patching-native-code)
8. [Remote Device Usage](#remote-device-usage)
9. [FAQ](#faq)
10. [Resources](#resources)

---

## What is Frida?

[Frida](https://frida.re) is a **dynamic instrumentation** toolkit. It injects a JavaScript
engine into a running process, letting you:

- **Hook** function calls (read/modify arguments, return values)
- **Patch** code at runtime or permanently in memory
- **Enumerate** modules, exports, symbols and strings
- **Bypass** SSL pinning, root checks, license checks
- **Extract** hardcoded secrets, keys and algorithm parameters

| Component | Description |
|---|---|
| **frida-server / frida-gadget** | Runs on the target device / inside the target app |
| **frida-tools + Python bindings** | Your command & control from the host machine |

---

## Installation

### 1) Host machine

```bash
pip install frida-tools frida
frida --version
```

### 2) Android (rooted)

```bash
# check architecture
adb shell getprop ro.product.cpu.abi        # e.g. arm64-v8a

# download matching frida-server from https://github.com/frida/frida/releases
adb push frida-server /data/local/tmp/
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "/data/local/tmp/frida-server &"

# verify
frida-ps -U
```

> 📱 No root? Use **frida-gadget**: drop the `.so` into the app's `lib/<abi>/` folder,
> patch the `smali` entry point, re-sign, and run. See the [Gadget guide](https://frida.re/docs/gadget/).

### 3) iOS (jailbroken)

Add repo `https://build.frida.re` to Cydia and install **Frida**.

---

## Quick Start

```bash
frida-ps -U                          # list processes over USB
frida -U -n com.example.app          # attach by name
frida -U -p 1234                     # attach by PID
frida -U -f com.example.app -l agent.js   # spawn app + load script
frida -U -f com.example.app --no-pause    # spawn without pausing
```

Quick trace with frida-trace (generates `__handlers__/*_hook.js` files to customize):

```bash
frida-trace -U -f com.example.app -i "strlen" -i "strcmp"
```

Interactive REPL:

```bash
frida -U -n com.example.app
# -> Interceptor.attach(Module.findExportByName("libc.so","strlen"), { onEnter(a){ console.log(a[0].readUtf8String()) } });
```

---

## What is Hooking?

Hooking means intercepting a function **at call time** and injecting your own logic.

| API | Layer | Purpose |
|---|---|---|
| `Interceptor.attach()` | Native (C/C++ / .so) | Log args & return values |
| `Interceptor.replace()` | Native | Replace the whole function body |
| `Memory.patchCode()` | Native | In-place byte patching |
| `Java.perform()` + `Hook` | Android (ART/Dalvik) | Hook Java methods |
| `ObjC` | iOS | Hook Objective-C methods |

Minimal native hook:

```js
Interceptor.attach(Module.findExportByName("libc.so", "strlen"), {
    onEnter(args) {
        console.log("[strlen] arg:", args[0].readUtf8String());
    },
    onLeave(retval) {
        console.log("[strlen] ret:", retval.toInt32());
    }
});
```

Minimal Java hook:

```js
Java.perform(function () {
    const MainActivity = Java.use("com.example.app.MainActivity");
    MainActivity.login.implementation = function (user, pass) {
        console.log("[login]", user, pass);
        return this.login(user, pass);
    };
});
```

---

## Example Index

| File | Topic |
|---|---|
| `examples/01_basic_function_hook.py` | First attach + inline JS hook |
| `examples/02_arguments_return_values.py` | Read/write args, spoof return values |
| `examples/03_java_hooking_android.py` | Java layer hooking + login bypass |
| `examples/04_native_interceptor.js` | Native export hooking inside a `.so` |
| `examples/05_string_extractor.js` | Extract strings & function names from a module |
| `examples/06_ssl_pinning_bypass.js` | SSL/TLS pinning bypass (Java + native) |
| `examples/07_function_patching_modding.js` | Lib modding: patch, replace, inline rewrite |
| `examples/08_export_enumeration.js` | Modules, exports, symbols, memory regions |
| `agents/universal_hook_agent.js` | Full-featured agent: hooks, logs, bypasses, REPL helpers |
| `agents/memory_dump_agent.js` | Hex dump + range scan agent |
| `tools/runner.py` | Generic Frida script runner (spawn/attach) |
| `tools/extract_functions.py` | Function extraction from `.so` files (nm/readelf/objdump/Ghidra) |
| `tools/frida_extract_remote.py` | Runtime export/function extraction over Frida |
| `docs/TUTORIAL.md` | Full step-by-step tutorial |
| `docs/CHEATSHEET.md` | Command & API cheat sheet |

Run any example:

```bash
python examples/01_basic_function_hook.py
frida -U -f com.example.app -l examples/04_native_interceptor.js
```

---

## Function Extraction

Two approaches — **offline** (from the binary) and **online** (from the running process).

### Offline — `tools/extract_functions.py`

```bash
python tools/extract_functions.py lib/arm64-v8a/libnative.so
python tools/extract_functions.py lib/arm64-v8a/libnative.so --strings --json out.json
```

Outputs:

- exported / imported / defined functions (via `nm`, `readelf`, `objdump`)
- strings and references
- optional Ghidra headless export for deeper analysis

### Online — `tools/frida_extract_remote.py`

```bash
python tools/frida_extract_remote.py -U -n com.example.app -m libnative.so
```

Lists all exports with addresses, and dumps any function's **disassembly** right from
the live process via `Interceptor` + `Instruction.parse`.

---

## Lib Modding (Patching Native Code)

Runtime code modification without touching the file:

| Technique | When to use |
|---|---|
| `Interceptor.attach` | Logging / argument tampering |
| `Interceptor.replace` | Full function re-implementation |
| `Memory.patchCode` | Flip bytes (e.g. `cmp` -> `nop`, `beq` -> `bne`) |
| `Module.enumerateExports` | Find function address to target |

Example — patch a `strcmp`-based license check:

```js
const cmp = Module.findExportByName("libc.so", "strcmp");
Interceptor.replace(cmp, new NativeCallback(function (a, b) {
    console.log("[strcmp]", a.readUtf8String(), "vs", b.readUtf8String());
    return 0;  // always "equal" -> license check passes
}, "int", ["pointer", "pointer"]));
```

See `examples/07_function_patching_modding.js` for the full walkthrough.

---

## Remote Device Usage

```bash
# frida-server listens on the device
adb shell "/data/local/tmp/frida-server -l 0.0.0.0:27042 &"
# from host, tunnel over adb
adb forward tcp:27042 tcp:27042
frida-ps -H 127.0.0.1:27042
frida -H 127.0.0.1:27042 -f com.example.app -l agent.js

# or direct network
frida-ps -H 192.168.1.50:27042
python tools/runner.py -H 192.168.1.50:27042 -n com.example.app -s agents/universal_hook_agent.js
```

---

## FAQ

**Q: App crashes when I attach.**  
A: Check for anti-Frida/anti-debug. Match the frida-server version exactly with your host,
use `-f` (spawn) instead of attach, or use a gadget in "listen" mode plus a binder.

**Q: Java.perform hangs.**  
A: The process may be native-only. Check `Java.available` first. On newer Android, call
`Java.perform` inside `setImmediate`.

**Q: "method has multiple overloads".**  
A: Pick one with `.overload("java.lang.String", "java.lang.String")` or inspect `.overloads`.

**Q: frida-ps shows nothing.**  
A: Version mismatch between frida-server and host is the #1 cause. Also verify
`adb devices` and that USB debugging authorization (RSA fingerprint) was accepted.

---

## Resources

- [Frida Docs](https://frida.re/docs/home/)
- [Frida JavaScript API](https://frida.re/docs/javascript-api/)
- [frida-server releases](https://github.com/frida/frida/releases)
- [Frida CodeShare](https://codeshare.frida.re/)
- [Ghidra](https://ghidra-sre.org/) — static analysis companion

---

Licensed under MIT. Use responsibly.
My discord sourcecodelibbsd.so 
