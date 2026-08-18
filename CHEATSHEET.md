# Frida Cheat Sheet

## CLI commands

```bash
frida-ps -U                         # list processes (USB)
frida-ps -H 192.168.1.50:27042      # list processes (network)
frida -U -n com.example.app         # attach by name
frida -U -p 1234                    # attach by PID
frida -U -f com.example.app -l s.js # spawn + load script
frida -U -f com.example.app --no-pause
frida-trace -U -f com.example.app -i "strlen" -i "strcmp"
frida-trace -U -f com.example.app -m "*onClick*"    # Java method trace
frida -U -n app -l s.js -o out.log  # save agent console to file
```

## Core JS API

```js
// modules
Process.enumerateModules();
Process.getModuleByName("libx.so");
Process.findModuleByAddress(ptr("0x7f..."));

// exports / symbols
Module.findExportByName("libc.so", "strcmp");
Module.findBaseAddress("libx.so");
mod.enumerateExports();
mod.enumerateImports();
mod.enumerateSymbols();
mod.enumerateRanges("r--");
mod.getExportByName("name");

// memory
Memory.readUtf8String(ptr); Memory.readByteArray(ptr, n);
Memory.writeUtf8String(ptr, "x");
Memory.protect(addr, size, "rwx");
Memory.patchCode(addr, n, cb);
Memory.scan(base, size, "de ad be ef", cb);   // pattern scan
hexdump(addr, { length: 64 });

// interceptor
Interceptor.attach(addr, { onEnter(a){}, onLeave(r){} });
Interceptor.replace(addr, new NativeCallback(fn, "int", ["pointer","int"]));
Interceptor.detachAll();

// java
Java.available;
Java.perform(function(){});
Java.use("com.x.Class");
cls.method.implementation = function(){...};
cls.method.overload("int", "java.lang.String").implementation = ...;
cls.field.value = ...;
Java.vm.getEnv();
Java.choose("com.x.Class", { onMatch: function(o){}, onComplete: function(){} });

// objc (iOS)
ObjC.classes.NSUserDefaults["-stringForKey:"].implementation = ...;

// misc
setImmediate(fn); setTimeout(fn, ms);
send({...}); recv(type, cb);
rpc.exports = { name: fn };       // callable from Python via script.exports_sync.name()
```

## Reading C types from args

| C type | Read | Write |
|---|---|---|
| char* | `ptr.readUtf8String()` | `ptr.writeUtf8String(s)` |
| int32 | `ptr.readS32()` | `ptr.writeS32(v)` |
| uint32 | `ptr.readU32()` | `ptr.writeU32(v)` |
| int64 | `ptr.readS64()` | `ptr.writeS64(v)` |
| float | `ptr.readFloat()` | `ptr.writeFloat(v)` |
| double | `ptr.readDouble()` | `ptr.writeDouble(v)` |
| pointer | `ptr.readPointer()` | `ptr.writePointer(p)` |
| byte[] | `ptr.readByteArray(n)` | `ptr.writeByteArray(arr)` |

## NativeCallback type strings

`void`, `pointer`, `int`, `uint`, `long`, `ulong`, `char`, `uchar`,
`float`, `double`, `bool`, `int8`...`int64`, `uint8`...`uint64`

## ARM64 instruction patches (common)

| Purpose | Bytes | Instruction |
|---|---|---|
| NOP | `1F 20 03 D5` | nop |
| force equal-branch taken | `20 01 00 54` (b.eq +4) | varies |
| unconditional branch | `00 00 00 14` + imm26 | b #imm |
| mov w0, #1 | `20 00 80 52` | mov w0, #1 |
| ret | `C0 03 5F D6` | ret |

> Byte encoding depends on compiler/branch distances — verify with
> `tools/frida_extract_remote.py --disasm` before patching.

## x86-64 quick patches

| Purpose | Bytes | Instruction |
|---|---|---|
| NOP | `90` | nop |
| mov eax,1; ret | `B8 01 00 00 00 C3` | — |
| xor eax,eax; ret | `31 C0 C3` | return 0 |
| jmp short +2 (skip check) | `EB 02` | — |

## Python API (frida module)

```python
import frida
device = frida.get_usb_device()
# or: frida.get_device_manager().add_remote_device("192.168.1.50:27042")
pid = device.spawn(["com.example.app"])
session = device.attach(pid)
script = session.create_script(open("agent.js").read())
script.on("message", lambda m, d: print(m))
script.load()
device.resume(pid)
script.exports_sync.myFunction("arg")   # call rpc.exports
session.detach()
```

## Useful device tricks

```bash
adb forward tcp:27042 tcp:27042            # tunnel frida
adb shell settings put global http_proxy 127.0.0.1:8080
adb shell am start -n com.example.app/.MainActivity
adb pull /data/data/com.example.app/databases/db.db
adb shell run-as com.example.app ls files/   # debug app data
```

## Anti-debug counters (short list)

```js
// fake getpid for TracerPid checks
const getpid = Module.findExportByName("libc.so", "getpid");
Interceptor.replace(getpid, new NativeCallback(function(){ return 12345; }, "int", []));

// neutralize pthread_create-based anti-frida threads (careful!)
const pt = Module.findExportByName("libc.so", "pthread_create");
Interceptor.attach(pt, { onEnter(a){ console.log("thread created"); } });
```
