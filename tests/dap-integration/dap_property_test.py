#!/usr/bin/env python3
#
# pdr-dap property test: a property read through a virtual getter is
# evaluated with the override of the instance's runtime class, and a
# descendant's inherited properties appear in the Variables pane, against
# integration-blaise/test_48_virtual_property_getter (GitHub issue #10).
#
# Usage: dap_property_test.py <pdr-dap> <program> <source-path>
# Exit code 0 when every check passes.
#
# Copyright (c) 2026 Graeme Geldenhuys
# SPDX-License-Identifier: BSD-3-Clause

import json
import subprocess
import sys
import threading
import queue

adapter, program, source = sys.argv[1], sys.argv[2], sys.argv[3]
proc = subprocess.Popen([adapter], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE)
messages = queue.Queue()
stderr_lines = []


def reader():
    out = proc.stdout
    while True:
        length = None
        while True:
            line = out.readline()
            if not line:
                messages.put(None)
                return
            line = line.strip()
            if not line:
                break
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        messages.put(json.loads(out.read(length)))


def drain_stderr():
    for line in proc.stderr:
        stderr_lines.append(line.decode(errors="replace").rstrip())


threading.Thread(target=reader, daemon=True).start()
threading.Thread(target=drain_stderr, daemon=True).start()

seq = 0
failures = 0
checks = 0


def check(cond, what):
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
        print("FAIL:", what)


def send(command, arguments=None):
    global seq
    seq += 1
    msg = {"seq": seq, "type": "request", "command": command}
    if arguments is not None:
        msg["arguments"] = arguments
    body = json.dumps(msg).encode()
    proc.stdin.write(b"Content-Length: %d\r\n\r\n" % len(body) + body)
    proc.stdin.flush()
    return seq


def expect(kind, name, timeout=20):
    """The next response or event named NAME (others are skipped)."""
    key = "command" if kind == "response" else "event"
    while True:
        try:
            m = messages.get(timeout=timeout)
        except queue.Empty:
            check(False, "timed out waiting for %s %s" % (kind, name))
            return {}
        if m is None:
            check(False, "adapter closed before %s %s" % (kind, name))
            return {}
        if m.get("type") == kind and m.get(key) == name:
            return m


send("initialize", {"adapterID": "pdr", "linesStartAt1": True})
expect("response", "initialize")
send("launch", {"program": program})
r = expect("response", "launch")
check(r.get("success"), "launch: %s" % r.get("message"))
expect("event", "initialized")
send("setBreakpoints", {"source": {"path": source}, "breakpoints": [{"line": 81}]})
expect("response", "setBreakpoints")
send("configurationDone")
expect("response", "configurationDone")
e = expect("event", "stopped")
check(e.get("body", {}).get("reason") == "breakpoint", "stopped at the WriteLn: %s" % e)


def evaluate(expr):
    send("evaluate", {"expression": expr, "frameId": 0, "context": "watch"})
    r = expect("response", "evaluate")
    return r.get("body", {}).get("result")


# A virtual getter runs the override of the instance's runtime class
for expr, want in [("Shape.Area", "6"), ("Box.Area", "30"), ("Cube.Area", "52"),
                   ("AsShape.Area", "30"), ("Box.Kind", "'box'"),
                   ("AsShape.Kind", "'box'"), ("Box.Width", "4")]:
    got = evaluate(expr)
    check(got == want, "evaluate %s: %r, expected %r" % (expr, got, want))

# The Globals pane lists a descendant's inherited properties, naming the
# getter the instance dispatches to
send("scopes", {"frameId": 0})
r = expect("response", "scopes")
refs = {s.get("name"): s.get("variablesReference") for s in r.get("body", {}).get("scopes", [])}
send("variables", {"variablesReference": refs.get("Globals", 0)})
r = expect("response", "variables")
globs = {v["name"].lower(): v["value"] for v in r.get("body", {}).get("variables", [])}
box = globs.get("box", "")
for part in [", Caption: 'shape caption'", "Width: <getter: TShape_GetWidth>",
             "Area: <getter: TBox_GetArea>", "Kind: <getter: TBox_GetKind>"]:
    check(part in box, "Globals: Box shows %s: %s" % (part, box))

send("disconnect")
expect("response", "disconnect")
try:
    proc.wait(timeout=10)
except subprocess.TimeoutExpired:
    proc.kill()
    check(False, "adapter did not exit after disconnect")

print("%d/%d checks passed" % (checks - failures, checks))
if failures:
    print("--- adapter stderr ---")
    print("\n".join(stderr_lines[-40:]))
sys.exit(1 if failures else 0)
