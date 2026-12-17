"""Run with python3 macos/tests/LaunchProbe.py in an isolated GUI session. This test takes keyboard focus."""

import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import time
import unicodedata
import uuid


ROOT = Path(__file__).resolve().parents[2]
MACOS = ROOT / "macos"
TARGET = ROOT / "target"


def run(*args):
    subprocess.run(args, cwd=ROOT, check=True)


def build(directory):
    run("cargo", "build", "--release", "--locked", "--target-dir", TARGET, "--bin", "crabcrypt")
    executable = directory / "CrabCryptUI"
    run("xcrun", "swiftc", "-swift-version", "6", "-warnings-as-errors", "-parse-as-library",
        "-DCRABCRYPT_LAUNCH_PROBE", "-module-cache-path", TARGET / "swift-module-cache",
        *sorted(MACOS.glob("*.swift")), MACOS / "tests/LaunchProbe.swift", "-o", executable)
    return executable


def bundle(executable, directory):
    app = directory / "CrabCrypt Launch Probe.app"
    bin_dir = app / "Contents/MacOS"
    bin_dir.mkdir(parents=True)
    info = plistlib.loads((MACOS / "Info.plist").read_bytes())
    info["CFBundleIdentifier"] = "local.crabcrypt.launchprobe." + uuid.uuid4().hex
    info["CFBundleName"] = "CrabCrypt Launch Probe"
    info["LaunchProbeDirectory"] = str(directory)
    info["LSEnvironment"] = {"CFFIXED_USER_HOME": str(directory), "HOME": str(directory)}
    for document in info["CFBundleDocumentTypes"]:
        document["LSHandlerRank"] = "None"
    (app / "Contents/Info.plist").write_bytes(plistlib.dumps(info))
    shutil.copy2(executable, bin_dir / "CrabCryptUI")
    cli = bin_dir / "launch-cli"
    shutil.copy2(TARGET / "release/crabcrypt", cli)
    worker = bin_dir / "crabcrypt"
    worker.write_text('#!/bin/sh\n[ "$1" = list ] || exit 1\nprintf "[]\\n"\n')
    worker.chmod(0o700)
    run("codesign", "--force", "--sign", "-", worker)
    run("codesign", "--force", "--sign", "-", app)
    return app, cli


def observe(directory, label, matches):
    """Require consecutive live samples after asynchronous LaunchServices delivery."""
    status = directory / "status.json"
    deadline = time.monotonic() + 10
    first = None
    last = None
    while time.monotonic() < deadline:
        if status.exists():
            last = json.loads(status.read_bytes())
            if matches(last):
                if first is None:
                    first = last["sequence"]
                if last["sequence"] - first >= 6:
                    return last
            else:
                first = None
        time.sleep(0.05)
    raise AssertionError(f"{label}: {last}, starts: {list(directory.glob('launch-*'))}")


def check(executable, directory, cold_file):
    app, cli = bundle(executable, directory)
    fixture = directory / "Volume café.hc"
    fixture.write_bytes(b"launch fixture")

    def shows(sample, title):
        titles = [unicodedata.normalize("NFC", window["title"]) for window in sample["windows"]]
        return titles == [unicodedata.normalize("NFC", title)]

    try:
        if cold_file:
            run(cli, fixture)
            observe(directory, "cold document open", lambda s: shows(s, fixture.name))
            return
        run(cli, "--background-task")
        observe(directory, "background startup", lambda s: s["changes"] == 0)
        run("/usr/bin/open", "-a", app)
        blank = observe(directory, "regular reopen", lambda s: shows(s, "CrabCrypt"))
        run("/usr/bin/open", "-a", app, fixture)
        selected = observe(directory, "warm document open", lambda s: shows(s, fixture.name))
        if selected["windows"][0]["number"] != blank["windows"][0]["number"]:
            raise AssertionError("Document open replaced the existing blank window")
        run(cli, "--background-task")
        observe(directory, "background request with a visible document",
                lambda s: s["changes"] == selected["changes"] and s["windows"] == selected["windows"])
        if len(list(directory.glob("launch-*"))) != 1:
            raise AssertionError("Repeated background launch started a second process")
    finally:
        (directory / "stop").touch()
        deadline = time.monotonic() + 5
        while (directory / "status.json").exists() and time.monotonic() < deadline:
            time.sleep(0.05)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="crabcrypt-launch-") as work:
        directory = Path(work).resolve()
        executable = build(directory)
        check(executable, directory / "background", cold_file=False)
        check(executable, directory / "cold-document", cold_file=True)
    print("Background launch, regular reopen, cold and warm document open, and repeated background request passed.")
