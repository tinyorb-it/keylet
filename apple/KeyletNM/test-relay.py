#!/usr/bin/env python3
"""Smoke test for keylet-nm. Usage: test-relay.py <path to keylet-nm>"""
import json, pathlib, struct, subprocess, sys

exe = sys.argv[1]
ext_id = (pathlib.Path(__file__).resolve().parents[2] / "web/extension/extension-id.txt").read_text().strip()

p = subprocess.Popen([exe, f"chrome-extension://{ext_id}/"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
body = b'{"t":"ping"}'
p.stdin.write(struct.pack("=I", len(body)) + body)
p.stdin.flush()
head = p.stdout.read(4)
assert len(head) == 4, "no reply"
reply = json.loads(p.stdout.read(struct.unpack("=I", head)[0]))
assert reply["t"] == "pong" and isinstance(reply["app"], bool), reply
p.stdin.close()
assert p.wait(timeout=10) == 0, "expected exit 0 on EOF"

bad = subprocess.run([exe, "chrome-extension://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/"], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
assert bad.returncode != 0, "wrong origin must exit nonzero"
none = subprocess.run([exe], stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
assert none.returncode != 0, "no argv must exit nonzero"
print("ok")
