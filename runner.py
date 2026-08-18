#!/usr/bin/env python3
"""
Generic Frida script runner.
============================
Attach to or spawn an app, load a JS script/agent, stream messages.

Usage:
  python runner.py -U -n com.example.app -s agents/universal_hook_agent.js
  python runner.py -H 192.168.1.50:27042 -f com.example.app -s agent.js --no-pause
  python runner.py -U -p 1234 -s script.js
"""

import argparse
import sys
import time

import frida


def on_message(message, data):
    if message["type"] == "send":
        print("[MESSAGE]", message.get("payload", data))
    elif message["type"] == "error":
        print("[SCRIPT-ERROR]", message.get("stack", message))
    else:
        print("[UNEXPECTED]", message)


def build_device(args):
    if args.host:
        return frida.get_device_manager().add_remote_device(args.host)
    return frida.get_usb_device(timeout=5000)


def main():
    p = argparse.ArgumentParser(description="Frida script runner")
    p.add_argument("-U", "--usb", action="store_true", help="USB device")
    p.add_argument("-H", "--host", metavar="HOST:PORT", help="remote device")
    p.add_argument("-n", "--name", help="attach by process name")
    p.add_argument("-p", "--pid", type=int, help="attach by PID")
    p.add_argument("-f", "--spawn", help="spawn package instead of attach")
    p.add_argument("-s", "--script", required=True, help="path to JS script/agent")
    p.add_argument("--no-pause", action="store_true", help="resume immediately after spawn")
    args = p.parse_args()

    if not (args.usb or args.host):
        p.error("choose -U (USB) or -H HOST:PORT")

    device = build_device(args)
    script_src = open(args.script, "r", encoding="utf-8").read()

    if args.spawn:
        pid = device.spawn([args.spawn])
        print(f"[*] Spawned {args.spawn} (pid {pid})")
        session = device.attach(pid)
        script = session.create_script(script_src)
        script.on("message", on_message)
        script.load()
        if args.no_pause:
            device.resume(pid)
        else:
            print("[*] Spawned but paused. Type 'resume' to continue:")
            # simple interactive resume
            for line in sys.stdin:
                if line.strip() == "resume":
                    device.resume(pid)
                    break
    else:
        target = args.pid if args.pid else args.name
        if target is None:
            p.error("need -n NAME, -p PID or -f PACKAGE")
        print(f"[*] Attaching to {target}")
        session = device.attach(target)
        script = session.create_script(script_src)
        script.on("message", on_message)
        script.load()

    print("[*] Loaded. Ctrl+C to detach.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        session.detach()
        print("[*] Detached.")


if __name__ == "__main__":
    main()
