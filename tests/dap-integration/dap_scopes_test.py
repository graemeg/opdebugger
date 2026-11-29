#!/usr/bin/env python3
#
# pdr-dap scopes test: stopped in a routine, its parameters are in an
# "Arguments" scope (presentationHint "arguments") and its other locals in
# "Locals", against integration-blaise/test_42_step_into_managed.
#
# Usage: dap_scopes_test.py <pdr-dap> <program> <source-path>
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
send("setBreakpoints", {"source": {"path": source}, "breakpoints": [{"line": 15}]})
expect("response", "setBreakpoints")
send("configurationDone")
expect("response", "configurationDone")
e = expect("event", "stopped")
check(e.get("body", {}).get("reason") == "breakpoint", "stopped in Log: %s" % e)

send("scopes", {"frameId": 0})
r = expect("response", "scopes")
scopes = r.get("body", {}).get("scopes", [])
names = [s.get("name") for s in scopes]
check(names == ["Arguments", "Locals", "Globals"], "scope names: %s" % names)
refs = {s.get("name"): s.get("variablesReference") for s in scopes}
hints = {s.get("name"): s.get("presentationHint") for s in scopes}
check(hints.get("Arguments") == "arguments" and hints.get("Locals") == "locals",
      "presentation hints: %s" % hints)


def variables(ref):
    send("variables", {"variablesReference": ref})
    r = expect("response", "variables")
    return {v["name"].lower(): v["value"] for v in r.get("body", {}).get("variables", [])}


args = variables(refs.get("Arguments", 0))
check(args == {"msg": "'Graeme'"}, "Log's arguments: %s" % args)
locs = variables(refs.get("Locals", 0))
check(list(locs) == ["ls"], "Log's locals, without its parameter: %s" % locs)

send("scopes", {"frameId": 1})
r = expect("response", "scopes")
refs = {s.get("name"): s.get("variablesReference") for s in r.get("body", {}).get("scopes", [])}
check(variables(refs.get("Arguments", 0)) == {}, "the main program has no arguments")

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
