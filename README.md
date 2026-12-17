# CrabCrypt

CrabCrypt is an independent Rust implementation of VeraCrypt with a native macOS app and a command-line interface. You can create encrypted containers, open existing VeraCrypt files, disks and partitions, and work with their contents in Finder. The Mac app includes everything it needs to mount volumes without installing VeraCrypt or FUSE.

Development focuses on macOS. The [macOS checklist](MACOS-PARITY.md) tracks remaining work, including intermittent delays during eject and testing with physical drives.

## Build on macOS

You need macOS 26.6.2 or later, Rust with Cargo, and Xcode Command Line Tools with Swift 6. From the repository root, build both the app and CLI, then launch the app.

```sh
./macos/build-app.sh
open target/release/CrabCrypt.app
```

The [build script](macos/build-app.sh) signs the local app ad hoc. For the CLI alone, run `cargo build --locked --release --bin crabcrypt`.

## Open a sample volume

The repository includes a small VeraCrypt container with a public password. Try it read-only before opening your own data.

1. Drop [test.sha512.hc](tests/fixtures/test.sha512.hc) from `tests/fixtures/` onto the CrabCrypt window.
2. Select **Read Only**, enter `test` as the password and choose **Unlock and Mount**.
3. Choose **Open in Finder** and open `Dummy.txt`. It should contain the word `Dummy`.
4. Close the file and choose **Eject Volume**. Wait for eject to finish before disconnecting a drive or opening the volume in another app.

### From the terminal

Run the following command from the repository root and enter `test` at the prompt.

```sh
target/release/crabcrypt mount tests/fixtures/test.sha512.hc --prf sha512
```

The CLI mounts read-only by default. It prints the device and mount point as JSON and keeps running while the volume is mounted. Press **Ctrl-C** to eject, or use a second terminal in the same directory to inspect and dismount the volume.

```sh
target/release/crabcrypt list --verbose
target/release/crabcrypt dismount tests/fixtures/test.sha512.hc
```

To check the volume header without mounting the filesystem, run `target/release/crabcrypt inspect tests/fixtures/test.sha512.hc --prf sha512`.

## Work with your own volumes

- **Open an existing volume.** Use **Choose File…** for a container or **Choose Disk…** for a drive or partition. Use the same password, PIM and keyfiles you use in VeraCrypt. Set the PIM and keyfiles under **Unlock options**.
- **Create a container.** Open **Tools → Volume Creation Wizard… → Create Container File…**. Choose a new filename, size and filesystem, then set a password. Choosing **Erase and Create** on an existing file overwrites its contents.
- **Save changes.** Select **Read & Write** in the app or add `--read-write` to the CLI mount command. If the outer volume contains a hidden volume, enable **Protect a hidden volume inside this outer volume** in the app and supply the hidden credentials before writing. Unprotected writes can overwrite hidden data.

For instructions on hidden volumes, header backups and recovery, open **Help → CrabCrypt Help**.

## Compatibility

CrabCrypt reads and writes fully encrypted VeraCrypt v2 normal and hidden data volumes. It supports embedded backup headers, all five VeraCrypt XTS ciphers, ten cascades, PBKDF2 and Argon2id. TrueCrypt mode, RIPEMD-160 and GOST89 are unsupported.

macOS provides the filesystem drivers. Interoperability tests with VeraCrypt 1.26.31 covered FAT, exFAT, HFS+ and APFS. See the [compatibility checklist](PARITY.md) for individual test results, legacy formats and the status of other platforms.

## Tests

Run the Rust and macOS test suites from the repository root.

```sh
cargo test --locked --release
./macos/tests/run.sh
```

The [test volume guide](tests/fixtures/README.md) lists the origin, credentials and expected contents of each fixture.

## Mount performance

<details>
<summary>View macOS benchmarks for unlock, mount, idle use and writes</summary>

On an Apple M5 Pro running macOS 26.6.2, the following medians measure CLI launch through reading `Dummy.txt`. Both programs used read-only mounts, explicit SHA-512, AES-XTS, and default PIM. Runs alternated order with a dismount between trials. The filesystem cache remained warm.

| VeraCrypt container | Trials per tool | CrabCrypt | VeraCrypt 1.26.29 |
| --- | ---: | ---: | ---: |
| 512 KiB upstream FAT fixture | 5 | 0.539 s | 1.522 s |
| 256 MiB FAT container | 3 | 0.577 s | 1.547 s |

Header inspection alone took 0.182 s on the small fixture. An instrumented release build requested 7.0 MiB of plaintext from the 256 MiB container through the first file read. These timings cover this Mac, these filesystems, and this KDF.

Automatic detection now checks single-cipher SHA-512 and SHA-256 headers before deriving their cascade keys. The signed workers were timed before and after the change on the same Mac. Each row is the median of five warm-cache runs per build on matching copies of 512 KiB VeraCrypt FAT containers at default PIM. Runs alternated build order with an eject between runs. Unlock and attach came from the worker's mount events. Usable means the first file read succeeded, or the root directory was readable for the empty cascade fixture.

| Fixture and mode | Unlock before → after | Attach before → after | Launch to usable before → after |
| --- | ---: | ---: | ---: |
| AES-XTS, SHA-256 automatic, read-only | 803 → 301 ms | 245 → 276 ms | 1,090 → 602 ms |
| AES-XTS, SHA-256 explicit, read-only | 129 → 137 ms | 260 → 242 ms | 426 → 429 ms |
| AES-XTS, SHA-512 automatic, read-only | 160 → 161 ms | 282 → 273 ms | 494 → 482 ms |
| AES-XTS, SHA-512 automatic, read/write | 165 → 162 ms | 281 → 281 ms | 488 → 490 ms |
| AES-Twofish-Serpent, SHA-512 automatic, read-only | 651 → 740 ms | 356 → 345 ms | 998 → 1,094 ms |

Batching AES-XTS blocks on Apple silicon raised in-memory AES encryption from 5.01 to 10.12 GB/s and decryption from 5.65 to 10.65 GB/s. These are medians of three runs per build on the same M5 Pro, using a 5 MiB buffer. In a separate warm-cache test, five read-only mounts per build reached the first file read in a median of 472 ms before the change and 470 ms after it. For a full plaintext read and hash of a device-only 128 MiB FAT container, median throughput over five runs per build was 374 MB/s before batching and 377 MB/s after it. Signed VeraCrypt 1.26.31 read the container from the new build and matched its full plaintext digest. [AES-XTS implementation](src/crypto/ciphers/aes_xts.rs)

Device-only mounts check their macOS media identity in-process. In two runs per build and access mode on the same Mac, an idle volume went from 15 `hdiutil info` launches per four seconds to zero. Median launch through reading and hashing 256 KiB of plaintext stayed near 0.59 s read-only and 0.61 s read/write. All eight mounts ejected normally. A disposable detach and reattach also verified that macOS could reuse the BSD device name and CrabCrypt kept the replacement distinct from the original attachment. [Mount implementation and test](src/mount.rs)

Writable mounts now use the private bridge’s advertised 1 MiB transfer size. The previous macOS client default split large writes into 32 KiB requests. Each stable request still flushes before CrabCrypt acknowledges it.

These are medians of five warm runs per build on a 128 MiB FAT container with AES-XTS, SHA-512 and the default PIM. Each run wrote a fresh 32 MiB file and explicitly synced it. VeraCrypt 1.26.31 used text-mode device attachment followed by `diskutil mount` to keep the test in the background. The device lookup and mount are included in its ready time.

| Tool | Filesystem ready | Write 32 MiB | `fsync` after write | Eject |
| --- | ---: | ---: | ---: | ---: |
| CrabCrypt with 32 KiB transfers | 0.452 s | 3.775 s | 0.109 s | 0.689 s |
| CrabCrypt with 1 MiB transfers | 0.527 s | 0.600 s | 0.016 s | 0.643 s |
| VeraCrypt 1.26.31 alongside the 1 MiB build | 1.575 s | 0.135 s | 0.007 s | 0.464 s |

A separate interleaved comparison measured median filesystem readiness at 0.519 s with 32 KiB transfers and 0.524 s with 1 MiB transfers. Each tool reopened the other’s test files through the backup header and matched their SHA-256 digests. In a 512 MiB write, CrabCrypt's worker peaked at 16.1 MiB of sampled resident memory, and VeraCrypt matched the saved file’s digest. [Private bridge](src/mount/writable_bridge.rs) · [Stable write handling](src/mount/writable_bridge/filesystem.rs)

The VeraCrypt timing measures the application’s `fsync` call. Its pinned source registers the FUSE callback that syncs the encrypted host file only on Linux, so backing-device persistence on macOS remains unverified. CrabCrypt uses Rust’s `File::sync_all` on the encrypted host file, which calls `F_FULLFSYNC` on macOS. [VeraCrypt FUSE callback](https://github.com/veracrypt/VeraCrypt/blob/VeraCrypt_1.26.31/src/Driver/Fuse/FuseService.cpp#L1789-L1804) · [Rust Apple file sync](https://doc.rust-lang.org/src/std/sys/fs/unix.rs.html#1264-1271)

</details>
