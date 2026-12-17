"""Compare protected writes and eject warnings, then read the entire hidden volume."""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time


VERACRYPT = "veracrypt"
OUTER = (
    "--hash=sha512", "--pim=1", "--password=crabcrypt-outer-test-password",
    "--protect-hidden=yes", "--protection-hash=sha256", "--protection-pim=2",
    "--protection-keyfiles=", "--protection-password=crabcrypt-hidden-test-password",
)


def vc(image, *args, program=VERACRYPT, check=True):
    flags = ["-t"] if args[0] == "-d" else ["-t", "--non-interactive"]
    # Reference mount workers can inherit output descriptors after their CLI exits.
    with tempfile.TemporaryFile(mode="w+") as stdout, tempfile.TemporaryFile(mode="w+") as stderr:
        result = subprocess.run(
            [program, *flags, *args, str(image)], stdin=subprocess.DEVNULL,
            stdout=stdout, stderr=stderr, env=dict(os.environ, CRABCRYPT_INTEROP_MOUNT=str(image.parent)),
        )
        stdout.seek(0)
        stderr.seek(0)
        result.stdout, result.stderr = stdout.read(), stderr.read()
    if check and result.returncode:
        raise RuntimeError(result.stderr)
    return result


def properties(image, program):
    lines = vc(image, "--volume-properties", program=program).stdout.splitlines()
    fields = dict(line.split(": ", 1) for line in lines if ": " in line)
    assert Path(fields["Volume"]).resolve() == image
    return fields


def assert_eject_output(image, program, eject, warned):
    assert eject.returncode == 0, eject.stderr
    assert eject.stdout == "", repr(eject.stdout)
    if not warned:
        assert eject.stderr == "", repr(eject.stderr)
    elif program == VERACRYPT:
        assert str(image) in eject.stderr, eject.stderr
        assert "VeraCrypt prevented these data from being saved" in eject.stderr, eject.stderr
    else:
        assert eject.stderr == (
            f"Warning: Hidden volume damage was prevented in {image}. "
            "The outer filesystem may have been affected by the refused writes.\n"
        ), eject.stderr


@contextmanager
def volume_image(image, *credentials, program=VERACRYPT, warned=False, public_device=False):
    vc(image, "--mount", "--filesystem=none", "--keyfiles=", *credentials, program=program)
    try:
        # Select only the DiskImages attachment VeraCrypt reports for this fixture.
        device = properties(image, program)["Virtual Device"]
        assert re.fullmatch(r"/dev/disk[0-9]+", device)
        inventory = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))
        backing, = [
            Path(attachment["image-path"])
            for attachment in inventory["images"]
            if any(node.get("dev-entry") == device for node in attachment["system-entities"])
        ]
        assert backing.name == ("volume.dmg" if program == VERACRYPT else "volume.img")
        assert backing.is_file()
        assert os.path.ismount(backing.parent)
        assert properties(image, program)["Virtual Device"] == device
        if public_device:
            raw = Path(device).with_name("r" + Path(device).name)
            descriptor = os.open(raw, os.O_RDWR | os.O_SYNC | os.O_NOFOLLOW)
            try:
                status = os.fstat(descriptor)
                assert stat.S_ISCHR(status.st_mode) and status.st_rdev == raw.stat().st_rdev
                assert properties(image, program)["Virtual Device"] == device
                current = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))
                assert any(
                    attachment["image-path"] == str(backing)
                    and any(node.get("dev-entry") == device for node in attachment["system-entities"])
                    for attachment in current["images"]
                )
                yield MountedFixture(image, program, backing, descriptor)
            finally:
                os.close(descriptor)
        else:
            if program == VERACRYPT:
                # Release only this reference attachment's exclusive open on volume.dmg.
                subprocess.run(["hdiutil", "detach", device], check=True, capture_output=True)
                assert properties(image, program)["Virtual Device"] == ""
            yield backing
            if warned:
                MountedFixture(image, program, backing).wait_for_denial()
    finally:
        eject = vc(image, "-d", program=program, check=False)
        state = vc(image, "--list", program=program, check=False)
        if state.returncode == 0:
            # Keep a failed normal eject observable while releasing this fixture.
            vc(image, "--force", "--dismount", program=program)
        if program == VERACRYPT:
            subprocess.run(
                ["python3", "tests/cleanup_veracrypt_fixture.py", str(image), str(image.parent)],
                check=True,
            )
        assert "No such volume is mounted" in state.stderr, (eject.stderr, state.stdout, state.stderr)
        assert_eject_output(image, program, eject, warned)


def hidden_plaintext(image):
    with volume_image(
        image, "--mount-options=ro", "--protect-hidden=no", "--hash=sha256",
        "--pim=2", "--password=crabcrypt-hidden-test-password",
    ) as backing:
        return backing.read_bytes()


def rejected_write(fd, data, start):
    try:
        size = os.pwrite(fd, data, start)
    except OSError as error:
        # macOS FUSE-T maps VeraCrypt's protection exception to EIO.
        assert error.errno == errno.EIO, error
    else:
        raise AssertionError(f"Unexpectedly accepted {size} bytes at {start}")


def check(image, program):
    original = hidden_plaintext(image)
    assert hashlib.sha256(original).hexdigest() == (
        "5de760e7093933934b3497c5a537a9727020b374cde9bfe5503bf1ea1364a739"
    )
    with volume_image(image, *OUTER, program=program):
        assert properties(image, program)["Hidden Volume Protected"] == "Yes"
    with volume_image(image, *OUTER, program=program) as backing:
        with backing.open("r+b", buffering=0) as handle:
            assert os.pwrite(handle.fileno(), b"Z" * 512, 32 * 1024) == 512
            os.fsync(handle.fileno())
    before_refusal = image.read_bytes()
    with volume_image(image, *OUTER, program=program, warned=True) as backing:
        assert properties(image, program)["Hidden Volume Protected"] == "Yes"
        fd = os.open(backing, os.O_RDWR | os.O_SYNC | os.O_NOFOLLOW)
        try:
            fcntl.fcntl(fd, fcntl.F_NOCACHE, 1)
            assert os.pread(fd, 512, 32 * 1024) == b"Z" * 512
            rejected_write(fd, b"X" * 1024, 128 * 1024 - 512)
            rejected_write(fd, b"Y" * 512, 1024)
        finally:
            os.close(fd)

    assert image.read_bytes() == before_refusal, ("refused write changed the container", program)
    assert hidden_plaintext(image) == original


@dataclass(frozen=True)
class RawWriteResult:
    written: int | None
    write_error: int | None
    sync_error: int | None


@dataclass(frozen=True)
class MountedFixture:
    image: Path
    program: str
    backing: Path
    _descriptor: int | None = None

    def wait_for_denial(self):
        # FUSE-T caches the serialized properties on its private SMB mount.
        deadline = time.monotonic() + 45
        while True:
            if self.program == VERACRYPT:
                with (self.backing.parent / "control").open("rb", buffering=0) as control:
                    fcntl.fcntl(control, fcntl.F_NOCACHE, 1)
                    control.read()
            state = properties(self.image, self.program)["Hidden Volume Protected"]
            if state == "Yes (damage prevented!)":
                return
            assert time.monotonic() < deadline, f"{Path(self.program).name} reported {state!r} after denial"
            time.sleep(0.5)

    def capture_write(self, data, offset):
        written = None
        write_error = None
        sync_error = None
        try:
            written = os.pwrite(self._descriptor, data, offset)
        except OSError as error:
            write_error = error.errno
        try:
            # Darwin DKIOCSYNCHRONIZECACHE, _IO('d', 22).
            fcntl.ioctl(self._descriptor, 0x20006416)
        except OSError as error:
            sync_error = error.errno
        return RawWriteResult(written, write_error, sync_error)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with assertions enabled to verify the disposable disk before writing")
    public_results = []
    fixture_path = Path("tests/fixtures/outer-hidden.hc")
    for image, program in [(Path(sys.argv[1]), VERACRYPT), (Path(sys.argv[2]), sys.argv[3])]:
        image = image.resolve()
        with fixture_path.open("rb") as fixture, image.open("xb") as copy:
            shutil.copyfileobj(fixture, copy)
        check(image, program)
        public = image.with_name(f"{image.stem}-public.hc")
        with fixture_path.open("rb") as fixture, public.open("xb") as copy:
            shutil.copyfileobj(fixture, copy)
        with volume_image(public, *OUTER, program=program, warned=True, public_device=True) as mounted:
            crossing = mounted.capture_write(b"X" * 1024, 128 * 1024 - 512)
            mounted.wait_for_denial()
            subsequent = mounted.capture_write(b"Y" * 512, 1024)
        assert public.read_bytes() == fixture_path.read_bytes(), ("public write modified ciphertext", program)
        public_results.append([crossing, subsequent])
    assert public_results[0] == public_results[1], ("public write or sync results differed", public_results)
