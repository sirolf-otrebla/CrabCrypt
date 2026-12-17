# CrabCrypt 0.2.0

CrabCrypt opens VeraCrypt containers, disks and partitions on macOS. Open the mounted volume in Finder to browse its files. Use **Copy Files…** to copy files directly into a writable volume. The app and its bundled Rust worker handle encryption and mounting. The [Mac feature checklist](MACOS-PARITY.md) shows which VeraCrypt features you can use and which are still in development.

Choose **Help → CrabCrypt Help** for the offline guide to mounting, creation and recovery.

CrabCrypt follows the macOS per-app language setting under **System Settings → General → Language & Region → Applications**. Italian is available for the main menus and the mount, eject and standard container creation flows. Untranslated screens use English. [Apple’s app language settings](https://support.apple.com/en-gb/guide/mac-help/mh26684/mac)

## Try the local build

1. Open `target/release/CrabCrypt.app` or run the CrabCrypt app configuration in RustRover.
2. Drop a container onto the window, use **Choose File…**, or use **Choose Disk…** for an external drive or partition.
3. Select **Read & Write**, enter your password and choose **Unlock and Mount**. Supply a custom PIM or keyfiles under **Unlock options** if the volume uses them. If macOS prompts for disk access, approve access to the selected device with an administrator account.
4. Choose **Open in Finder** or press Return to open the mounted disk in a new Finder window with the toolbar and sidebar visible. On first use, allow CrabCrypt to control Finder if macOS asks. You can manage this permission in **System Settings → Privacy & Security → Automation**. **Copy Files…** copies selected files into the root of the volume. If a name already exists, CrabCrypt reports it and preserves the existing file.
5. Choose **Eject Volume** when finished. If an application still has a file open, close it and eject again.

For a read-only trial, choose `tests/fixtures/test.sha512.hc`, select **Read Only**, and unlock with the fixture password `test`. Choose **Open in Finder** and open `Dummy.txt`. For a write trial with this fixture, first duplicate the container and open the copy.

In **CrabCrypt → Settings**, you can choose the default access mode and enable **Open Finder after mounting a volume**. With this setting enabled, the button for a filesystem mount reads **Unlock and Open in Finder**. Use **Volumes → Mounted Volumes…** to see all active workers, including CLI mounts.

In **Mounted Volumes**, use **Mount in Slot** to open a volume window with a free slot selected. Double-click a mounted row to open it in Finder. Right-click a row for eject, favorites, filesystem actions and properties.

To rename an existing volume, mount it with **Read & Write**, select the disk in Finder and press Return. Enter the new name and press Return again. [Apple’s guide to renaming disks](https://support.apple.com/en-gu/guide/mac-help/-mchlp1144/mac)

If macOS reports a filesystem in use during eject, CrabCrypt offers **Force Eject** from the volume window, **Mounted Volumes**, or the menu bar. Save any open files before confirming.

Choose **Favorites → Mount All Favorites** to mount saved favorites in order. CrabCrypt tries cached credentials and asks for input one volume at a time. Stopping the batch keeps completed mounts available.

Turn on **Remember recent volumes** in **Settings → Mounting** or while choosing a target for container, disk, or hidden-volume creation. This shows recent sources in the main window and creation workflows. Turning it off clears the saved list and makes volume file pickers start at Home when no folder is specified. **Clear Recent Volumes** clears the list while keeping history enabled.

To migrate, choose **Settings → Mounting → Import VeraCrypt Profile…** and select the folder containing VeraCrypt’s `Configuration.xml`. On macOS, the usual folder is `~/Library/Application Support/VeraCrypt`. Import applies supported preferences, brings in default local and EMV keyfiles, and merges favorites and enabled history. If EMV support was off in VeraCrypt, the imported default keyfiles stay off. For raw disk favorites, select the device again in **Manage Favorites**. For raw disk history, use **Choose Disk…**.

To migrate PKCS#11 defaults, select **Import with Provider** after reviewing the displayed library path. CrabCrypt matches references to connected slots and reads the keyfiles at unlock. If a slot is missing, CrabCrypt saves the reference and pauses automatic use of the list. Reconnect the tokens and open **Settings → Credentials**. Choose **Resolve Imported Token Keyfiles**, or **Choose Provider and Resolve…** if you still need to select the library. CrabCrypt applies the saved default-keyfile setting once every slot is matched.

Under **Settings → Credentials**, choose a default key derivation method or enable a saved keyfile list. Edit the keyfiles and key derivation under **Unlock options** to override them for one volume. When opening a selected volume with a blank password, CrabCrypt tries cached credentials before the saved keyfiles.

On the third failed outer unlock or hidden-protection unlock for a selected volume, CrabCrypt tries its embedded backup header with the same credentials. A successful recovery shows a notice in the mounted view. Use **Tools → Volume Header Tools…** to restore the primary header.

Use **Tools → Back Up Volume Header…** while a file container is mounted, including in **Read & Write** mode. Eject the volume before restoring a header or changing credentials.

If the outer volume contains a hidden volume you want to preserve, enable hidden-volume protection under **Unlock options** and supply the hidden volume’s own credentials. CrabCrypt blocks a write that reaches the hidden volume and rejects further writes until eject.

## Create an encrypted volume

To use an EMV card as a keyfile, turn on **Use EMV cards as keyfiles** in **Settings → Credentials**. Connect a supported card reader and choose **Add keyfiles → Choose EMV Card…** in the credential form. Select the card and choose **Use Keyfile**, or choose **Export…** to save its derived keyfile privately. The card URI identifies a reader slot, so keep the selected card in that slot while creating a volume or changing its credentials.

With EMV enabled, **Tools → Security Token Keyfiles… → EMV Cards** lists connected cards and lets you export their keyfiles.

Choose **Create Container File…** to create a new file. Type a full path or choose **Browse…**. If you have already typed a path, Browse opens at its folder with the filename filled in. Choose **Continue**, set the size, enter and confirm the password, then choose **Create Container**. The creation options include FAT, exFAT, Mac OS Extended, APFS or an unformatted volume, plus the cipher or cascade, key derivation function, PIM and keyfiles.

Choose **Back** from the container form to edit the selected path. The destination field stays filled in. **Continue** restores the volume name, manual size and format settings. Enter the password again and select **Use Maximum** if you want to use the destination’s available space.

Enter a **Volume name** to choose the filesystem name shown by macOS. The field is available for container, disk and hidden-volume creation. FAT stores uppercase labels of up to 11 bytes in the DOS code page that matches this Mac’s text encoding. CrabCrypt checks that the code page preserves the name before creating the volume.

Select **Use Maximum** to set the size from the destination’s reported capacity. Full format can run out of space at this size because the host filesystem also needs space for metadata.

To create a sparse container larger than the reported capacity, close CrabCrypt, run `target/release/crabcrypt --no-size-check` and select **Quick format**. The override applies to that app launch.

If you select an existing file, **Review Erase…** shows its path. **Erase and Create** overwrites that file’s contents, including through any hard links.

Choose **Create Encrypted Disk…** to erase an external disk, a partition or an attached writable disk image you own. File-backed images and sparsebundles are supported. Check the name, capacity and device path on the review screen. **Erase and Create** overwrites the selected target. Erasing a whole physical drive replaces all its partitions. For a disk image that contains partitions, choose the partition to erase. Keep the target connected until creation finishes, then choose **Unlock Volume…** to add files.

When creating a container or encrypted disk, select **Create a hidden volume inside this volume** to set up both volumes. After the full format, choose **Open Outer Volume…** and add the files you want visible with the outer credentials. Select **Eject and Continue…** so CrabCrypt can check the available space and let you choose the size and separate credentials for the hidden volume.

For an existing FAT, exFAT, Mac OS Extended or APFS outer volume, use **File → Create Hidden Volume…** after ejecting it. Choose **Cancel Creation…** to stop before CrabCrypt commits the new headers. If creation has already started writing, a previous hidden volume may have been overwritten. **Tools → Volume Header Tools…** can change credentials or back up and restore volume headers.

## Build and run

The local build uses Rust and Xcode Command Line Tools. The deployment target is macOS 26.6.2, the version installed on the development Mac. The build script signs the app ad hoc. On macOS, CrabCrypt uses DiskImages and a private Unix-domain socket for its writable backing image. No VeraCrypt or FUSE installation is required to mount a volume.

```sh
./macos/build-app.sh
open target/release/CrabCrypt.app
```

The native CLI prompts for credentials in the terminal. It mounts read-only by default. Use `--read-write` for a writable mount. Use `--no-filesystem` to expose a decrypted virtual disk to a disk tool. The worker prints the virtual device and mount point as JSON and stays running until eject. Press Ctrl-C to eject, or use `dismount` in another terminal.

```sh
target/release/crabcrypt mount tests/fixtures/test.sha512.hc --prf sha512
target/release/crabcrypt create "$HOME/Documents/Example.hc" --size 67108864
target/release/crabcrypt mount "$HOME/Documents/Example.hc" --read-write
target/release/crabcrypt list --verbose
target/release/crabcrypt dismount "$HOME/Documents/Example.hc"
```

Run `target/release/crabcrypt --list` for a native mounted-volume report. Use `--volume-properties` or `-lv` for encryption and filesystem details. Give a source path, mount directory, or `--slot` to inspect one volume. Add `-t` for terminal output. On macOS, `--slot` takes precedence over a positional path in the VeraCrypt-compatible `--list`, `--volume-properties`, and `--unmount` commands.

In text mode, `--explore` opens the mounted volume in a new Finder window with the toolbar and sidebar visible. macOS may ask you to allow your terminal app to control Finder.

On macOS, `--load-preferences` applies supported settings such as read-only access and the default key derivation method. Mounting skips legacy `FilesystemOptions` entries. Saving a loaded profile preserves those entries.

Run `target/release/crabcrypt --test` to run the built-in encryption checks and display the result in CrabCrypt. The command returns after you dismiss the result. Add `--background-task` to start or reuse the menu-bar app after a passing result. CrabCrypt follows your **Quit in the background when no volumes are mounted** setting. Use `-t --test` for terminal output.

If a volume is busy, interactive `--unmount` opens the native Force Eject confirmation. Add `-t` for the terminal prompt.

To start the native app with VeraCrypt’s 64-byte legacy password limit, close CrabCrypt and run `target/release/crabcrypt --legacy-password-maxlength`. The limit applies to that launch. Password fields keep what you typed and show an error if its UTF-8 encoding exceeds the limit.

On macOS, the VeraCrypt-compatible text interface (`-t`) applies Unicode NFC to volume password arguments before checking their UTF-8 length. In a UTF-8 locale, use `--stdin` to preserve the UTF-8 bytes of a single-line password.

Run `target/release/crabcrypt --create-keyfile` to open **Keyfile Generator**. Supply an output path to generate directly in the terminal. In VeraCrypt-compatible text mode (`-t --create-keyfile`), omitting the path prompts for a filename even with `--non-interactive`. Press Enter on a blank line to cancel.

Run `target/release/crabcrypt --list-securitytoken-keyfiles --token-lib /path/to/provider.dylib` to open **Security Token Keyfiles** with that provider. An ordinary launch uses the library saved in Settings. Use `--token-lib=` to open the window with the PKCS#11 provider disabled for that invocation.

Run `target/release/crabcrypt --auto-mount=devices` to open **Auto-Mount Devices**. Enter the credentials and select **Scan and Mount**.

Add `--slot 23` to choose a starting slot, `-m ro,headerbak` to use read-only access and the backup header, or `--filesystem=none` to attach decrypted devices without mounting their filesystems. Use `--hash` to select key derivation and `--keyfiles` to supply local keyfiles or folders. Use `--keyfiles=` to clear the default keyfiles for this dialog. The keyfile selection stays in place if you retry the scan.

Run `target/release/crabcrypt --auto-mount=favorites` to start **Mount All Favorites** in the app. It uses each favorite’s saved access and mount location. It tries passwords already cached in memory and prompts when a favorite still needs credentials.

Run `target/release/crabcrypt --auto-mount=devices,favorites` to scan devices before mounting favorites. You can try different credentials if the scan finds no match, or select **Continue to Favorites** to skip the device scan.

Add `--explore` to an automatic mount command to open each mounted filesystem in Finder for that run.

Add `--protect-hidden=yes` to a file, device, or Favorites launch to preselect hidden-volume protection. Enter the hidden volume’s credentials in the unlock form for a writable mount. Use `--protect-hidden=no` to clear the selection for that launch.

Use `--protection-hash` and `--protection-keyfiles` to supply the hidden volume’s key derivation and local keyfiles separately from the outer credentials. A keyfile list enables hidden protection for writable mounts. Use `--protection-keyfiles=` to clear the default hidden keyfiles and enter the hidden password in the app. A writable favorite can mount directly when the supplied hidden credentials open its header and CrabCrypt has the outer credentials.

Use `--pim` for the outer PIM and `--protection-pim` for the hidden PIM. Zero selects the default for the chosen key derivation. The launcher passes these values in an owner-only file that the app consumes once.

Graphical mounts accept `--password` (`-p`) and `--protection-password`. The launcher transfers them through an owner-only pipe. The original command line can still appear in shell history and process listings. Use the app’s credential fields or the terminal’s `-t --non-interactive --stdin` option to enter an outer password without putting it on the command line.

Both commands accept `--hash`, `--keyfiles`, `--filesystem=none` and `-m ro,headerbak`. Use `--keyfiles=` to clear the default keyfiles for the request. Favorites retain their saved slots. In the combined command, `--slot` sets the device scan’s starting slot.

Use `-m timestamp` or `-m ts` to let an auto-mount request update container timestamps. Mounting normally follows the saved timestamp preference.

Add `--load-preferences` to use the VeraCrypt profile for a device scan or Favorites batch. If CrabCrypt has no saved Favorites list, the batch uses VeraCrypt’s Favorites for that run. Disk favorites identified by a device path require identity verification.

Run `target/release/crabcrypt --mount` to choose a container in the native file picker, or supply its path. The command waits for the mount result. You can retry incorrect credentials in the unlock form. Cancel in the picker or unlock form returns exit status 1.

Add `--load-preferences` to use the VeraCrypt profile for that mount. CrabCrypt reads the profile’s access mode, key derivation, local keyfiles, timestamp handling, password caching, AES acceleration and Finder setting. Explicit mount options take precedence.

CrabCrypt uses the profile’s PKCS#11 provider and EMV setting for saved token keyfiles. Add `--token-lib` with an absolute library path to override the saved provider.

Run `target/release/crabcrypt --mount --explore /path/to/volume.hc` to unlock a container in the app and open its filesystem in Finder. If it is already mounted, the app opens its current folder.

Add `--force` or `-f` to a container mount or Favorites request to allow opening a file held by another program’s advisory lock. CrabCrypt limits a forced container mount to one session per file.

Add `--slot 23` to select an exact slot. Add `--filesystem=none` to attach the decrypted device for use without mounting its filesystem. Both options appear in the native unlock form.

For a file container, add `-m ro,headerbak` to preselect Read Only and the embedded backup header. Add `-m timestamp` to allow modification time updates for that mount.

Run `crabcrypt --mount -m ro,system /dev/diskNs1` to open the native unlock form for an inactive system-encrypted partition. The launcher accepts the corresponding `/dev/rdiskNs1` path and remembers the selected device’s identity through unlock.

Add `--hash SHA-256` to select a KDF in the native unlock form. Use `--keyfiles path1,path2` for local files or folders and double a comma inside a filename. Relative paths resolve from your shell’s working directory. Use `--keyfiles=` to skip saved default keyfiles for that form.

Run `crabcrypt --mount volume.hc ./mount-folder` to select an existing empty folder in the native unlock form. Pass an empty second argument (`""`) for device-only mode. For an explicit folder on your shell's `PATH`, `--allow-insecure-mount` permits that folder.

On macOS, `crabcrypt --backup-headers /path/to/volume` and `crabcrypt --restore-headers /path/to/volume` open Header Tools with the volume selected. Omit the path to choose a volume in the app. Add `-t` for the terminal workflow.

To replace a backup in Header Tools, choose the existing file, confirm **Replace** in the save panel and select **Back Up Header**.

To back up a header from the terminal, run `crabcrypt -t --backup-headers /path/to/volume`. Enter the outer credentials first. You can include a hidden header by entering its credentials separately. Choose a new filename or an existing writable regular file.

On filesystems that support atomic exchange, CrabCrypt replaces the selected directory entry after the backup is complete. Other hard links still refer to the previous file. On macOS exFAT, replacement needs read and write access to the selected file and free space to stage the new backup, copy the previous one and grow the selected file if needed. CrabCrypt saves the previous backup to a recovery file before rewriting the selected file. An interrupted replacement can leave a hidden `.CrabCrypt-header-recovery-*` file beside the backup. Choose a new filename on other filesystems. Symlinks and device nodes are unsupported as backup destinations.

Run `crabcrypt -t --restore-headers /path/to/volume` to choose an embedded or external backup. Enter the credentials that were valid when the backup was made. Restoring the header restores those credentials. Legacy V1 normal volumes use an external backup.

## Try the Linux CLI

The local x86-64 Linux build is at `target/linux-x86_64/release/crabcrypt`. On a Linux host, you can also build it with `cargo build --locked --release` and use `target/release/crabcrypt`.

Inspection requires read access to the container or device and its keyfiles. Filesystem mounts require root privileges, kernel FUSE and loop support, and the `mount` and `blkid` programs from util-linux. CrabCrypt uses the kernel's atomic loop configuration interface, available since Linux 5.8. A default mount under `sudo` uses a private directory on an ACL-capable `/tmp` or `/var/tmp`.

From the repository root, copy the public fixture and mount the copy. Enter `test` at the password prompt.

```sh
trial=$(mktemp --suffix=.hc)
cp tests/fixtures/test.sha512.hc "$trial"
sudo target/linux-x86_64/release/crabcrypt mount "$trial" --read-write --prf sha512
```

The command prints the mount directory and keeps serving the disk. Open that directory in another terminal, read `Dummy.txt`, and save a file. Close any open files and press Ctrl-C in the mount terminal to eject the volume. Run the mount command again without `--read-write` to reopen it read-only.

## Compatibility and verification

CrabCrypt reads and writes fully encrypted VeraCrypt v2 normal and hidden data volumes, including their embedded backup headers. The core supports the five XTS ciphers and ten cascades, the five VeraCrypt PBKDF2 hash choices and Argon2id. macOS supplies the filesystem driver. The legacy V1 normal layout has separate read/write and header-recovery tests. VeraCrypt 1.26.31 exchanged files with CrabCrypt on FAT, exFAT, HFS+ and APFS, including a disposable 4 KiB-sector exFAT disk. Full replacement work, physical hardware qualification and each independently tested reference version are tracked in the [parity checklist](PARITY.md).

The offline suite uses known plaintext hashes and published test vectors. The live file tests mount disposable media, make changes in CrabCrypt, eject, then check the resulting files with an independent VeraCrypt CLI. See the [fixture provenance](tests/fixtures/README.md).

The AppKit window tests keep their windows offscreen and check that the app is inactive and its windows are hidden. The standalone launch probe tests foreground activation and requires an isolated macOS GUI session.

```sh
cargo test --locked --release
./macos/tests/run.sh
./macos/tests/run.sh --live
# These comparisons require a working VeraCrypt CLI on PATH.
cargo test --locked --release --test write_mount -- --ignored --test-threads=1
cargo test --locked --release --test write_lifecycle -- --ignored
cargo test --locked --release --test create -- --ignored --test-threads=1
cargo test --locked --release --test header_management -- --ignored --test-threads=1
```

## Mount performance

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
