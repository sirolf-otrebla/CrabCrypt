#!/usr/bin/python3
"""A mount worker that checks the native application's private cache protocol."""
import base64
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import time


def event(name, **fields):
    print(json.dumps({"event": name, **fields}), flush=True)


def check(condition):
    if not condition:
        raise ValueError("cache fixture protocol mismatch")


def take(count):
    data = sys.stdin.buffer.read(count)
    check(len(data) == count)
    return data


def response(value):
    os.write(0, bytes([len(value)]) + value)


args = sys.argv[1:]
if args[:1] == ["--app-argv-base64"]:
    args = json.loads(base64.b64decode(args[1], validate=True))
check(args[0] == "mount")
source = Path(args[1])
case = source.name
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
signal.alarm(30)
event("unlocking")

if case == "disabled":
    check("--app-password-cache" not in args)
    check(sys.stdin.buffer.read() == b"fixture-a")
elif case == "cancel-cache-miss" and "--keyfile" in args:
    source.with_suffix(".retried").touch()
    sys.exit(1)
else:
    check("--app-password-cache" in args)
    with socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        check(channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM)
        check(not channel.getsockname() and not channel.getpeername())

    mixed = bytes(range(128))
    candidates = [take(take(1)[0]) for _ in range(take(1)[0])]
    credentials = sys.stdin.buffer.read()
    reply = b""
    if case.startswith("store-"):
        reply = ("fixture-" + case.removeprefix("store-")).encode()
        check(not candidates and credentials == reply)
    elif case.startswith("order-"):
        expected = [("fixture-" + label).encode() for label in case.removeprefix("order-")]
        check(candidates == expected and credentials == b"")
    elif case == "token-protected":
        check("--text-token-pin-events" in args)
        check(not candidates and "--protect-hidden" in args)
        check(credentials == struct.pack(">III", 19, 2, 5) + b"outerhidden")
        event("token_pin", slot=17, label="Fixture", retry=False)
        with os.fdopen(os.dup(1), "rb") as channel:
            check(channel.read(7) == struct.pack(">I", 3) + b"PIN")
        reply = mixed
    elif case == "reuse-protected":
        check(candidates == [mixed] and "--protect-hidden" in args)
        check(credentials == struct.pack(">III", 21, 3, 0) + b"next hidden")
    elif case == "early-error":
        check(not candidates and credentials == b"bad")
        event("error", kind="credentials", detail="Rejected test password.")
        sys.exit(1)
    elif case == "cancel-cache-miss":
        check(candidates == [b"fixture-b"] and credentials == b"")
        event("error", kind="credentials", detail="Cached fixture credential did not match.")
        source.with_suffix(".ready").touch()
        while True:
            signal.pause()
    elif case in ("token-error", "host-error"):
        check(not candidates and credentials == b"fixture-z")
        kind, detail = ("token", "Test token was removed.") if case == "token-error" else ("host_io", "Test disk read failed.")
        event("error", kind=kind, detail=detail)
        sys.exit(1)
    elif case in ("attach-failed", "wipe-pending", "cancel-pending", "malformed-reply", "missing-reply"):
        check(not candidates and credentials == b"fixture-z")
        reply = credentials
    else:
        raise ValueError("unrecognized cache fixture scenario")

    event("attaching")
    if case in ("malformed-reply", "missing-reply"):
        if case == "malformed-reply":
            os.write(0, bytes([129]))
        with socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM) as channel:
            channel.shutdown(socket.SHUT_WR)
    else:
        response(reply)
    if case == "attach-failed":
        event("error", kind="filesystem", detail="Test filesystem did not mount.")
        sys.exit(1)
    if case == "wipe-pending":
        source.with_suffix(".ready").touch()
        while not source.with_suffix(".continue").exists():
            time.sleep(0.01)
    elif case == "cancel-pending":
        def finish_after_cancel(*_):
            event("mounted", device="/dev/fixture", mount_point=str(source.parent), read_only=True)
            sys.exit(0)
        signal.signal(signal.SIGTERM, finish_after_cancel)
        source.with_suffix(".ready").touch()
        while True:
            signal.pause()

event("mounted", device="/dev/fixture", mount_point=str(source.parent), read_only=True)
while True:
    signal.pause()
