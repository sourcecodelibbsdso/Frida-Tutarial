#!/usr/bin/env python3
"""
Online function extractor (via Frida).
======================================
Enumerates exports of a loaded module in a RUNNING process and can
disassemble any function using Frida's Instruction API.

Usage:
  python frida_extract_remote.py -U -n com.example.app -m libexample.so
  python frida_extract_remote.py -U -f com.example.app -m libexample.so --disasm Java_com_example_app_NativeBridge_login
  python frida_extract_remote.py -U -n com.example.app -m libexample.so --strings
"""

import argparse
import json
import sys

import frida

JS = r"""
'use strict';

const MOD = %(module)s;
const TARGET_FUNC = %(disasm)s;
const WANT_STRINGS = %(strings)s;

function listExports() {
    const mod = Process.findModuleByName(MOD);
    if (!mod) { send({error: "module not loaded: " + MOD}); return; }
    const out = [];
    mod.enumerateExports().forEach(function (e) {
        out.push({name: e.name, type: e.type, address: e.address.toString()});
    });
    send({exports: out, base: mod.base.toString(), size: mod.size});
}

function disasm(name) {
    const mod = Process.findModuleByName(MOD);
    const exp = mod ? mod.getExportByName(name) : null;
    if (!exp) { send({error: "export not found: " + name}); return; }
    const lines = [];
    let p = exp;
    const limit = exp.add(0x400);
    try {
        while (p.compare(limit) < 0) {
            const insn = Instruction.parse(p);
            lines.push(p.toString() + "  " + insn.mnemonic + " " + insn.opStr);
            p = insn.next;
        }
    } catch (e) { /* end of executable code */ }
    send({disasm: lines});
}

function dumpStrings() {
    const mod = Process.findModuleByName(MOD);
    if (!mod) { send({error: "module not loaded"}); return; }
    const out = [];
    mod.enumerateRanges("r--").forEach(function (r) {
        try {
            const bytes = Memory.readByteArray(r.base, r.size);
            const u8 = new Uint8Array(bytes);
            let cur = "";
            for (let i = 0; i < u8.length; i++) {
                const c = u8[i];
                if (c >= 0x20 && c <= 0x7e) cur += String.fromCharCode(c);
                else { if (cur.length >= 6) out.push(cur); cur = ""; }
            }
        } catch (e) {}
    });
    send({strings: Array.from(new Set(out))});
}

rpc.exports = {
    list: listExports,
    disasm: disasm,
    strings: dumpStrings
};
send({ready: true});
"""


def main():
    p = argparse.ArgumentParser(description="Extract functions from a live process")
    p.add_argument("-U", "--usb", action="store_true")
    p.add_argument("-H", "--host", metavar="HOST:PORT")
    p.add_argument("-n", "--name")
    p.add_argument("-f", "--spawn")
    p.add_argument("-m", "--module", required=True)
    p.add_argument("--disasm", metavar="FUNC", help="disassemble this export")
    p.add_argument("--strings", action="store_true", help="dump module strings")
    p.add_argument("--json", metavar="OUT", help="write JSON output")
    args = p.parse_args()

    if args.usb:
        device = frida.get_usb_device()
    elif args.host:
        device = frida.get_device_manager().add_remote_device(args.host)
    else:
        p.error("need -U or -H")

    script_src = JS % {
        "module": json.dumps(args.module),
        "disasm": json.dumps(args.disasm or ""),
        "strings": "true" if args.strings else "false",
    }

    if args.spawn:
        pid = device.spawn([args.spawn])
        session = device.attach(pid)
        device.resume(pid)
    else:
        session = device.attach(args.name)

    collected = {}
    def on_message(message, data):
        if message["type"] == "send":
            collected.update(message["payload"])
        elif message["type"] == "error":
            print("[SCRIPT-ERROR]", message.get("stack", message), file=sys.stderr)

    script = session.create_script(script_src)
    script.on("message", on_message)
    script.load()

    script.exports_sync.list()
    if args.disasm:
        script.exports_sync.disasm(args.disasm)
    if args.strings:
        script.exports_sync.strings()

    # small delay for async messages
    import time
    time.sleep(1)

    if "error" in collected:
        print("[!]", collected["error"])
        sys.exit(1)

    if "exports" in collected:
        print(f"[*] {args.module} @ {collected['base']} (size {collected['size']})")
        print(f"[*] Exports: {len(collected['exports'])}")
        for e in collected["exports"]:
            print(f"    {e['address']}  {e['name']}")

    if "disasm" in collected:
        print(f"\n[*] Disassembly of {args.disasm}:")
        for line in collected["disasm"]:
            print("    " + line)

    if "strings" in collected:
        print(f"\n[*] Strings: {len(collected['strings'])}")
        for s in collected["strings"][:200]:
            print("    " + repr(s))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(collected, f, indent=2)
        print(f"\n[*] JSON written to {args.json}")

    session.detach()


if __name__ == "__main__":
    main()
