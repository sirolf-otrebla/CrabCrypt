#!/usr/bin/python3
"""Disposable child process for the native disk-session tests."""
import base64
import json
import os
from pathlib import Path
import signal
import sys
import time

args = sys.argv[1:]
if args[:1] == ["--app-argv-base64"]:
    args = json.loads(base64.b64decode(args[1], validate=True))
software_aes = args[:1] == ["--no-hardware-crypto"]
if software_aes:
    args = args[1:]
source = Path(args[1])
assert software_aes == (source.name in ("update-timestamps", "token-protected", "token-pipe-closed"))


def event(name, **fields):
    print(json.dumps({"event": name, **fields}), flush=True)


if args[0] == "hidden":
    source = Path(args[2])
    credentials = json.load(sys.stdin)
    assert credentials[0]["password"] == "test"
    if args[1] == "capacity":
        print(json.dumps({"min_size": 40960, "max_size": 196608, "sector_size": 512}), flush=True)
        sys.exit(0)
    assert args[1] == "create" and "--app-events" in args and "--yes" in args
    assert len(credentials) == 2
    after_write = source.name == "cancel-hidden-after-write.hc"
    signal.alarm(15)
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    if after_write:
        event("progress", stage="writing_data", written=1024, total=4096)
    else:
        event("progress", stage="preparing", written=0, total=0)
    assert signal.sigwait({signal.SIGINT}) == signal.SIGINT
    event("cancelled", disk_changed=after_write)
    sys.exit(1)


if args[0] == "create":
    if source.name.startswith("cancel-create-"):
        mode = source.name
        if mode.startswith("cancel-create-replace-"):
            identity = source.stat()
            assert args[2:6] == ["--size", "1048576", "--replace-file-id", f"{identity.st_dev}:{identity.st_ino}"]
        interrupted = False

        def request_cancel(*_):
            global interrupted
            interrupted = True

        signal.signal(signal.SIGINT, signal.SIG_DFL if mode == "cancel-create-early" else request_cancel)
        signal.alarm(15)
        assert sys.stdin.buffer.read() == b"test"
        stage = {
            "cancel-create-early": "preparing",
            "cancel-create-pristine": "preparing",
            "cancel-create-file": "writing_headers",
            "cancel-create-commit": "writing_headers",
            "cancel-create-replace-commit": "writing_headers",
            "cancel-create-race": "flushing_data",
        }.get(mode, "writing_data")
        event("progress", stage=stage, written=0 if stage == "preparing" else 4, total=0 if stage == "preparing" else 8)
        finish = source.with_suffix(".finish")
        while not interrupted and not finish.exists():
            time.sleep(0.01)
        if interrupted and mode != "cancel-create-race":
            if mode == "cancel-create-failure":
                print("Simulated write failure.", file=sys.stderr)
            elif mode == "cancel-create-flush-error":
                event("cancelled", disk_changed=True, flush_error="Simulated disk I/O error.")
            elif mode in ("cancel-create-cleanup-error", "cancel-create-both-errors"):
                fields = {"cleanup_error": f"Couldn’t remove {source.parent / 'unfinished container'}. Permission denied."}
                if mode == "cancel-create-both-errors":
                    fields["flush_error"] = "Simulated disk I/O error."
                event("cancelled", disk_changed=False, **fields)
            else:
                event("cancelled", disk_changed=mode in ("cancel-create-disk", "cancel-create-commit", "cancel-create-replace-cancel"))
                if mode == "cancel-create-disk":
                    source.with_suffix(".ack").touch()
                    while not finish.exists():
                        time.sleep(0.01)
            sys.exit(1)
        event("progress", stage="finished", written=8, total=8)
        event("created")
        sys.exit(0)
    if source.name == "new container.hc":
        assert args[2:] == [
            "--size", "33554432", "--password-stdin", "--app-events", "--filesystem", "fat",
            "--volume-name=Case File", "--quick", "--cluster-size", "4096", "--cipher", "AES-Twofish-Serpent",
            "--prf", "argon2id", "--pim-stdin", "--keyfile", str(source.parent / "key one"),
            "--keyfile", str(source.parent / "key two")
        ]
        assert sys.stdin.buffer.read() == b"17\n"
        print(json.dumps({"event": "created"}), flush=True)
        sys.exit(0)
    assert args[2:] == ["--device-id", "81", "--erase", "--password-stdin", "--app-events"]
    assert sys.stdin.buffer.read() == "  sécret\n".encode()
    if source.name == "failed-create":
        print("The selected disk is busy.", file=sys.stderr)
        sys.exit(1)
    if source.name == "unconfirmed-create":
        event("progress", stage="finished", written=8, total=8)
        sys.exit(0)
    assert source.name == "new-volume"
    event("progress", stage="writing_data", written=4, total=8)
    signal.alarm(15)
    while not source.with_suffix(".finish").exists():
        time.sleep(0.01)
    print(json.dumps({"event": "created"}), flush=True)
    sys.exit(0)

assert args[:1] == ["mount"]
assert args[2:6] == ["--app-events", "--password-stdin", "--parent-pid", str(os.getppid())]
args.remove("--app-eject-events")
password = sys.stdin.buffer.read()
mode = source.name
signal.alarm(15)


def mounted():
    access = {}
    if mode == "busy":
        access.update(slot=5, session_id="busy-fixture")
    if mode == "workspace-final-error":
        access.update(slot=6, session_id="workspace-final-fixture", source=str(source))
    if mode == "private-eject-failed":
        access.update(read_only=False, filesystem_id=42)
    if mode == "stale-finder-mount":
        access["filesystem_id"] = 42
    if mode in ("release-parent", "release-parent-error"):
        access["can_release_parent"] = True
    if mode == "raw-block":
        event("mounted", device="/dev/test-raw", mount_point="", read_only=False)
        return
    if mode == "favorite":
        event("mounted", device="/dev/test-disk", mount_point=str(source.parent / "my mount folder"), slot=5)
        return
    if mode == "system-favorite":
        event("mounted", device="/dev/test-disk", mount_point="", slot=9)
        return
    if mode in ("protected-outer", "protected-final", "protected-final-error"):
        access.update(read_only=False, hidden_protected=True)
    if mode == "protected-final-error":
        access.update(slot=8, source=str(source.resolve()))
    if mode in ("writable-disk", "writable-file", "update-timestamps", "explicit-timestamps", "ejected_with_error"):
        access["read_only"] = False
    if mode == "read-only-filesystem":
        access.update(read_only=False, filesystem_read_only=True, filesystem_id=42)
    if mode == "read-only-fallback":
        assert args[6:] == ["--read-write", "--allow-read-only-fallback"]
        access.update(read_only=True, read_only_fallback=True)
    if mode == "busy-source-disconnected":
        access.update(read_only=False, filesystem_id=42)
    if mode in ("read-only", "read-only-source-disconnected"):
        access["read_only"] = True
    event("mounted", device="/dev/test-disk", mount_point=str(source.parent / "mounted volume"), **access)


def stop(*_):
    if mode in ("read-only-source-disconnected", "busy-source-disconnected"):
        event("public_disk_detached")
        event("error", kind="ejected_with_error", detail="The encrypted container is no longer accessible from its host filesystem.")
        raise SystemExit(1)
    if mode == "workspace-final-error":
        event("error", kind="ejected_with_error", detail="test workspace final flush", dismount_reply_delivered=True)
        raise SystemExit(1)
    if mode in ("protected-final", "protected-final-error"):
        event("hidden_protection_triggered")
    if mode in ("ejected_with_error", "release-parent-error", "protected-final-error"):
        event("error", kind="ejected_with_error", detail="test final flush diagnostic")
        raise SystemExit(1)
    if mode in ("cancel-attach", "cancel-busy"):
        mounted()
    if mode == "cancel-unlock":
        event("error", kind="credentials", detail="late result during cancellation")
    if mode == "private-eject-pending":
        event("public_disk_detached")
        return
    if mode == "private-eject-failed":
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        event("error", kind="eject_failed", detail="test eject diagnostic", public_detached=True)
        return
    if mode in ("busy", "eject_failed", "cancel-busy"):
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
        event("error", kind="busy" if mode == "cancel-busy" else mode, detail="test eject diagnostic")
        return
    raise SystemExit(0)


signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGUSR1, lambda *_: sys.exit(0))
source.with_suffix(".pid").write_text(str(os.getpid()))
event("unlocking")
if mode == "source-busy":
    event("error", kind="busy", detail="test locked host")
    sys.exit(1)
if mode == "writable-disk":
    assert args[6:] == ["--read-write", "--device-id", "814"]
if mode in ("writable-file", "read-only-filesystem"):
    assert args[6:] == ["--read-write"]
if mode == "update-timestamps":
    assert args[6:] == ["--read-write", "--update-timestamps"]
if mode == "explicit-timestamps":
    assert args[6:] == ["--mount-point", str(source.parent / "custom mount folder"),
                        "--text-mount-point-policy=restricted", "--read-write", "--update-timestamps"]
if mode == "profile-timestamps":
    assert args[6:] == []
if mode == "read-only":
    assert args[6:] == ["--device-id", "814"]
if mode == "raw-block":
    assert args[6:] == ["--no-filesystem", "--read-write"]
if mode == "favorite":
    assert args[6:] == ["--slot", "5", "--mount-point", str(source.parent / "my mount folder")]
if mode == "system-favorite":
    assert args[6:] == ["--slot", "9", "--no-filesystem", "--system-scope", "--device-id", "814"]
if mode in ("protected-outer", "hidden-credentials"):
    assert args[6:] == ["--read-write", "--protect-hidden", "--credentials-framed", "--hidden-prf", "sha256",
                        "--hidden-keyfile", str(source.parent / "hidden key"), "--backup", "--prf", "sha512",
                        "--keyfile", str(source.parent / "outer key")]
    outer = " outer\nclé\r\n".encode()
    hidden = " hid\n秘\r\n".encode()
    import struct
    assert password == struct.pack(">III", 19, 23, len(outer)) + outer + hidden
    if mode == "hidden-credentials":
        event("error", kind="hidden_credentials", detail="test invalid hidden password")
        sys.exit(1)
if mode == "token-protected":
    outer_uri = "token://slot/71/file/café/%2F#outer"
    assert args[6:] == [
        "--read-write", "--protect-hidden", "--credentials-framed",
        "--hidden-keyfile", "token://slot/72/file/hidden\nlabel", "--hidden-keyfile", outer_uri,
        "--hidden-keyfile", "token://slot/73/file/pad", "--keyfile", outer_uri,
        "--token-lib", str(source.parent / "fixture-provider"), "--text-token-pin-events",
        "--token-expected-serial", "71=card-71", "--token-expected-serial", "72=card-72",
        "--token-expected-serial", "73=card-73",
    ]
    import struct
    assert password == struct.pack(">III", 1, 2, len(b"outer secret")) + b"outer secrethidden secret"
    with os.fdopen(os.dup(1), "rb") as channel:
        for slot, retry in ((71, False), (71, True), (72, False)):
            event("token_pin", slot=slot, retry=retry, label=f"Token {slot}")
            pin = b"incorrect" if slot == 71 and not retry else f"test-{slot}\nclé".encode()
            assert channel.read(4) == struct.pack(">I", len(pin))
            assert channel.read(len(pin)) == pin
if mode == "token-pipe-closed":
    assert "--text-token-pin-events" in args
    event("token_pin", slot=71, retry=False, label="Token 71")
    os.close(1)
    while True:
        signal.pause()
if mode == "input":
    event("error", kind=mode, detail="VeraCrypt passwords may contain at most 128 bytes")
    sys.exit(1)
if mode in ("disk_authorization", "disk_restricted", "permission", "not_found", "volume", "other"):
    event("error", kind=mode, detail="test unlock diagnostic")
    sys.exit(1)
if mode == "retry":
    assert args[6:] == ["--pim-stdin", "--backup", "--prf", "sha512",
                        "--keyfile", str(source.parent / "key one"), "--keyfile", str(source.parent / "key two")]
    if password != "17\n  süper secret  ".encode():
        event("error", kind="credentials", detail="test password diagnostic")
        sys.exit(1)
if mode == "unexpected":
    print("test helper diagnostic", file=sys.stderr)
    sys.exit(3)
if mode != "cancel-unlock":
    event("attaching")
    if mode == "filesystem":
        event("error", kind=mode, detail="test attach diagnostic")
        sys.exit(1)
    if mode not in ("cancel-attach", "cancel-busy"):
        mounted()
        if mode in ("read-only-source-disconnected", "busy-source-disconnected"):
            event("source_disconnected")
            if mode == "busy-source-disconnected":
                event("error", kind="busy", detail="Disk image in use")
            else:
                stop()
        if mode == "protected-outer":
            event("hidden_protection_triggered")
        if mode == "retry":
            mounted()
if mode in ("release-parent", "release-parent-error"):
    import array
    import socket
    events = socket.socket(fileno=sys.stdout.fileno())
    while True:
        descriptors = array.array("i")
        command, rights, _, _ = events.recvmsg(1, socket.CMSG_SPACE(descriptors.itemsize))
        if not command:
            break
        assert command == b"L" and rights[0][:2] == (socket.SOL_SOCKET, socket.SCM_RIGHTS)
        descriptors.frombytes(rights[0][2])
        source.with_suffix(".requested").touch()
        while not source.with_suffix(".ack").exists():
            time.sleep(0.01)
        with socket.socket(fileno=descriptors[0]) as decision:
            event("parent_release_prepared", ready=True)
            if mode == "release-parent-error":
                source.with_suffix(".prepared").touch()
            committed = decision.recv(1, socket.MSG_PEEK) == b"Q"
            source.with_suffix(".watch").write_text("released" if committed else "watching")
while True:
    signal.pause()
