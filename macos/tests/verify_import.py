"""Verify one native import by reopening its disposable container with VeraCrypt."""
import fcntl
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory, gettempdir


source, expected = map(Path, sys.argv[1:3])
lock = os.open(Path(gettempdir()) / ".crabcrypt-veracrypt-interop.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
with os.fdopen(lock, "r+") as guard, TemporaryDirectory() as directory:
    fcntl.flock(guard, fcntl.LOCK_EX)
    mountpoint = Path(directory).resolve()
    command = ["veracrypt", "-t", "--non-interactive"]
    subprocess.run(
        command + ["--mount", "--protect-hidden=no", "--mount-options=ro", *sys.argv[3:], source, mountpoint],
        check=True, env=dict(os.environ, CRABCRYPT_INTEROP_MOUNT=str(mountpoint)),
    )
    try:
        if not os.path.ismount(mountpoint):
            raise RuntimeError("VeraCrypt did not mount the test volume")
        if (mountpoint / expected.name).read_bytes() != expected.read_bytes():
            raise RuntimeError("VeraCrypt read different file contents")
    finally:
        subprocess.run(command + ["--unmount", source], check=True)
        subprocess.run([sys.executable, "tests/cleanup_veracrypt_fixture.py", source, mountpoint], check=True)
print(f"VeraCrypt verified the imported file in {source.name} after eject.")
