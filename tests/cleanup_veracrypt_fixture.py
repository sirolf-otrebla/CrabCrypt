"""Release FUSE-T workers left behind by VeraCrypt 1.26.29 on a test fixture."""

import os
from pathlib import Path
import signal
import subprocess
import sys

source, mountpoint = map(Path, sys.argv[1:])
tag = "CRABCRYPT_INTEROP_MOUNT=" + str(mountpoint)


def holding_fixture():
    result = subprocess.run(
        ["/usr/sbin/lsof", "-t", "--", str(source)], capture_output=True, text=True
    )
    if result.returncode == 1 and not result.stderr:
        return []
    result.check_returncode()
    return [int(value) for value in result.stdout.split()]


def private_worker(pid):
    ps = subprocess.run(
        ["/bin/ps", "-wwE", "-p", str(pid), "-o", "command="],
        capture_output=True, text=True,
    )
    if tag not in ps.stdout.split():
        return False
    executable = Path(ps.stdout.split()[0]).name.lower()
    if executable not in {"veracrypt", "go-nfsv4"}:
        return False
    files = subprocess.run(
        ["/usr/sbin/lsof", "-p", str(pid), "-Fn"], capture_output=True, text=True
    )
    volumes = {
        Path(line[1:]).resolve() for line in files.stdout.splitlines()
        if line.startswith(("n/dev/disk", "n/dev/rdisk"))
        or (line.startswith("n/") and line.endswith((".hc", ".img", ".dmg")))
    }
    return volumes == {source.resolve()}


candidates = [pid for pid in holding_fixture() if private_worker(pid)]
if candidates:
    state = subprocess.run(
        ["veracrypt", "-t", "--non-interactive", "--list", str(source)],
        capture_output=True, text=True,
    )
    if "No such volume is mounted" not in state.stderr or os.path.ismount(mountpoint):
        sys.exit("The test volume is still mounted.")
    for pid in candidates:
        if pid in holding_fixture() and private_worker(pid):
            os.kill(pid, signal.SIGKILL)
