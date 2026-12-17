#!/usr/bin/env python3
import os
import struct
import sys
import time

hashes = ("sha512", "sha256", "blake2s", "whirlpool", "streebog", "blake2b")
assert sys.argv[1:3] == ["entropy", "--pool-hash"]
initial = current = hashes.index(sys.argv[3])
stream = sys.stdin.buffer
mode = os.path.basename(sys.argv[0])
if mode == "delayed":
    time.sleep(0.5)
if mode == "preview-paused":
    while not os.path.exists(sys.argv[0] + ".resume"):
        time.sleep(0.005)
sample = bytes(24)
events = previews = 0
while op := stream.read(1):
    if op == b"\x01":
        sample = stream.read(24)
        assert len(sample) == 24
        events += 1
    elif op == b"\x02":
        current, = stream.read(1)
    elif op == b"\x03":
        if mode == "preview-paused":
            assert current == hashes.index("streebog")
        previews += 1
        os.write(1, sample[:8])
        os.write(1, sample[8:])
    elif op == b"\x04":
        if mode == "stalled":
            time.sleep(30)
        result = struct.pack("<BBII", initial, current, events, previews) + sample
        result = result.ljust(320, b"\xa5")
        if mode == "oversized":
            result += b"x"
        os.write(1, result)
        break
    else:
        raise ValueError("Unknown operation")
