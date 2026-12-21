#!/usr/bin/env python3
#
# pdr-dap index test: a watch expression may follow an array index with a
# field access or a further index, and a field with an index, against
# integration-blaise/test_49_index_then_field.
#
# Usage: dap_index_test.py <pdr-dap> <program> <source-path>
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
send("setBreakpoints", {"source": {"path": source}, "breakpoints": [{"line": 57}]})
expect("response", "setBreakpoints")
send("configurationDone")
expect("response", "configurationDone")
e = expect("event", "stopped")
check(e.get("body", {}).get("reason") == "breakpoint", "stopped at the WriteLn: %s" % e)


def evaluate(expr):
    send("evaluate", {"expression": expr, "frameId": 0, "context": "watch"})
    r = expect("response", "evaluate")
    return r.get("body", {}).get("result")


# An index followed by a field or a further index, and a field followed by
# an index, each resolve to the element's own value
for expr, want in [("Recs[0]", "TMyRec { a: 12, b: 100 }"),
                   ("Recs[0].a", "12"), ("Recs[1].b", "200"), ("Recs[Idx].b", "200"),
                   ("Holder.Nums[1]", "8"), ("Holder.Items[1].a", "56"),
                   ("Grid[1][1]", "5"), ("Nodes[1].Value", "42"),
                   ("Nodes[1].Tag.b", "77"), ("Recs[0].a + Recs[1].a", "46")]:
    got = evaluate(expr)
    check(got == want, "evaluate %s: %r, expected %r" % (expr, got, want))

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
