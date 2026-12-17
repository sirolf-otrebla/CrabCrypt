# CrabCrypt

CrabCrypt is an independent implementation of VeraCrypt for macOS. You can create encrypted containers, mount existing VeraCrypt volumes and browse their files in Finder. The native app includes the Rust command-line tool. Neither requires VeraCrypt or FUSE.

## Build on macOS

You need macOS 26.6.2 or later, a current stable Rust toolchain with Cargo, and Xcode Command Line Tools with Swift 6. From the repository root, build and launch the app.

```sh
./macos/build-app.sh
open target/release/CrabCrypt.app
```

The build also produces `target/release/crabcrypt`. To build just the CLI, run `cargo build --locked --release --bin crabcrypt`.

## Try the sample volume

### In the app

1. Select **Choose File…** and open `tests/fixtures/test.sha512.hc` from the repository.
2. Select **Read Only**, enter the public password `test` and choose **Unlock and Mount**.
3. Choose **Open in Finder**. Open `Dummy.txt` and check that it contains `Dummy`.
4. Close `Dummy.txt`, return to CrabCrypt and choose **Eject Volume**.

### In Terminal

Run this command and enter `test` when prompted. It prints the volume properties as JSON without mounting the filesystem.

```sh
target/release/crabcrypt inspect tests/fixtures/test.sha512.hc --prf sha512
```

To mount the sample read-only, replace `inspect` with `mount`. Leave the command running while you browse the files. Press Ctrl-C to eject.

## Work with your files

To create a container, open **Tools → Volume Creation Wizard…** and select **Create Container File…**. To open a disk or partition, select **Choose Disk…**. Expand **Unlock options** to enter a custom PIM or select keyfiles.

**Writing to an outer volume can destroy hidden data.** In the app, select **Read & Write**, enable **Protect a hidden volume inside this outer volume** and enter the hidden volume’s credentials before mounting.

| Command | Default access | Override |
| --- | --- | --- |
| Native `crabcrypt mount` | Read-only | `--read-write` allows changes |
| VeraCrypt-compatible `crabcrypt -t` | Requests write access | `-m ro` requests read-only access |

## Known limitations

Ejecting a volume can stall. Testing on physical drives remains incomplete. See the [macOS checklist](MACOS-PARITY.md) for open issues and the [compatibility matrix](PARITY.md) for format and platform coverage.

For backup and recovery instructions, open **Help → CrabCrypt Help** and select **Volume Headers**.
