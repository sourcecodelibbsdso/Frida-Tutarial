#!/usr/bin/env python3
"""
Offline function extractor for .so binaries.
=============================================
Extracts exported/imported/defined functions from a shared library using
binutils (nm/readelf/objdump). Optional Ghidra headless export.

Requirements (any one is enough):
  apt install binutils            # nm, readelf, objdump
  (optional) Ghidra + JDK for --ghidra

Usage:
  python extract_functions.py lib/arm64-v8a/libnative.so
  python extract_functions.py libnative.so --strings --json out.json
  python extract_functions.py libnative.so --ghidra /opt/ghidra
"""

import argparse
import json
import os
import re
import subprocess
import sys


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
    except (subprocess.SubprocessError, FileNotFoundError):
        return ""


def parse_nm(output):
    """nm -D --defined-only -> {name: addr}"""
    funcs = {}
    for line in output.splitlines():
        m = re.match(r"([0-9a-fA-F]+)\s+[TtWw]\s+(\S+)", line)
        if m:
            funcs[m.group(2)] = int(m.group(1), 16)
    return funcs


def parse_undefined(output):
    """nm -D -u -> imported function names"""
    out = set()
    for line in output.splitlines():
        m = re.search(r"\sU\s(\S+)", line)
        if m:
            out.add(m.group(1))
    return sorted(out)


def parse_readelf_dynsyms(output):
    """readelf --dyn-syms --wide -> func info list"""
    funcs = []
    for line in output.splitlines():
        parts = line.split()
        # Format: "  42: 0000000000002a10   128 FUNC    GLOBAL DEFAULT   12 name"
        if len(parts) >= 8 and parts[0].endswith(":"):
            try:
                addr = int(parts[1], 16)
            except ValueError:
                continue
            if parts[3] in ("FUNC", "OBJECT"):
                funcs.append({
                    "addr": hex(addr) if addr else "-",
                    "type": parts[3],
                    "bind": parts[4],
                    "size": parts[2],
                    "name": parts[7],
                })
    return funcs


def parse_strings(output):
    return sorted(set(line for line in output.splitlines() if line.strip()))


def extract_ghidra(binary, ghidra_home, outdir):
    """Headless Ghidra: exports functions with signatures."""
    os.makedirs(outdir, exist_ok=True)
    project = os.path.join(outdir, "ghidra_proj")
    script = os.path.join(outdir, "ExportFuncs.java")
    with open(script, "w") as f:
        f.write("""
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
public class ExportFuncs extends GhidraScript {
    public void run() throws Exception {
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function fn = it.next();
            println(fn.getEntryPoint() + " " + fn.getName() + " @" + fn.getEntryPoint());
        }
    }
}
""".strip() + "\n")
    cmd = [
        os.path.join(ghidra_home, "support", "analyzeHeadless"),
        project, "REKit", "-import", binary, "-postScript", script,
        "-scriptPath", outdir, "-deleteProject"
    ]
    return run(cmd)


def main():
    p = argparse.ArgumentParser(description="Extract functions from .so")
    p.add_argument("binary", help="path to .so file")
    p.add_argument("--strings", action="store_true", help="also extract strings")
    p.add_argument("--json", metavar="OUT", help="write JSON output")
    p.add_argument("--ghidra", metavar="GHIDRA_HOME", help="optional ghidra headless export")
    args = p.parse_args()

    if not os.path.exists(args.binary):
        sys.exit(f"file not found: {args.binary}")

    print(f"[*] Analyzing {args.binary}")
    result = {"file": args.binary}

    defined = parse_nm(run(["nm", "-D", "--defined-only", args.binary]))
    result["defined_functions"] = [{"name": n, "addr": hex(a)} for n, a in defined.items()]

    result["imported_functions"] = parse_undefined(run(["nm", "-D", "-u", args.binary]))

    dyn = parse_readelf_dynsyms(run(["readelf", "--dyn-syms", "--wide", args.binary]))
    result["dynamic_symbols"] = dyn

    if args.strings:
        result["strings"] = parse_strings(run(["strings", "-n", "6", args.binary]))

    # pretty console output
    print(f"\n[*] Defined functions ({len(defined)}):")
    for name, addr in list(defined.items())[:80]:
        print(f"    {hex(addr):>12}  {name}")
    if len(defined) > 80:
        print(f"    ... and {len(defined) - 80} more (use --json for full output)")

    print(f"\n[*] Imported functions ({len(result['imported_functions'])}):")
    print("    " + ", ".join(result["imported_functions"][:40]))

    if args.ghidra:
        print(f"\n[*] Running Ghidra headless...")
        result["ghidra_log"] = extract_ghidra(args.binary, args.ghidra, "ghidra_out")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2)
        print(f"\n[*] JSON written to {args.json}")


if __name__ == "__main__":
    main()
