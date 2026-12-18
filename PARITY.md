# VeraCrypt compatibility

CrabCrypt targets the macOS app and CLI in [VeraCrypt 1.26.31](https://github.com/veracrypt/VeraCrypt/tree/7afc449f2bc69366e8b67b82ad66201325d318c3). The [macOS backlog](MACOS-PARITY.md) lists the next checks in priority order.

Mac tests ran on Apple silicon with macOS 26.6.2 (25G83). Mac comparisons used VeraCrypt 1.26.29 and 1.26.31. Disk images establish behavior on virtual devices only.

A dash in **Verified** means no recorded result. A dash in **Still open** means the checks for that workflow passed within the stated scope.

## Mounting and ejecting volumes

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| M01 | Read a volume | CrabCrypt read normal and hidden V2 [containers](tests/interop.rs) and [virtual disks](tests/raw_disk.rs) in read-only mode. | Test physical disks and partitions. |
| M02 | Write files | [Copy Files…](macos/tests/SessionTests.swift) preserved existing files. After eject, VeraCrypt verified the copied bytes on FAT, exFAT, HFS+ and APFS. | Test writes on physical media. |
| M03 | Protect a hidden volume | Both tools blocked the tested [write across the hidden boundary](tests/hidden_protection_interop.rs) in full and refused later writes. Earlier edits and hidden data survived. The app warned on eject only when protection triggered. | — |
| M04 | Select a volume | The app resolved Finder aliases, handled document opens and preserved timestamps by default. | Drag files from Finder onto the window, keyfile picker and Dock icon. Compare alternate mount options. |
| M05 | Find mounts | [Session discovery](tests/session_management.rs) distinguished simultaneous mounts by slot. Reusing an ejected slot left the other volume readable. The Mac text CLI rejected duplicate mounts through hard links before asking for credentials. Device scans found encrypted partitions. | Compare partition selection, retries and cancellation. Check exclusive access when older workers race to open a file. |
| M06 | Eject a volume | [Lifecycle tests](tests/write_lifecycle.rs) covered busy files, failed flushes and cleanup retries. | The private NFS mount can stall during eject after macOS detaches the decrypted disk. Test physical removal and recovery. |
| M07 | Inspect and repair | [Properties](tests/properties.rs) reported the cipher and activity counters. macOS repaired a damaged FAT12 fixture. | Compare filesystem checks and repairs on other platforms. |
| M08 | Mount an inactive Windows partition | [Disk images](tests/system_partition.rs) covered GPT and EFI Streebog headers. Fully encrypted partitions accepted writes. Partially encrypted partitions mounted read-only. | Test Windows-created UEFI/GPT disks through the app and CLI. |

## Creating and recovering volumes

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| C01 | Format a disk or partition | The [Mac wizard](tests/create.rs) checked device identity and performed a full exFAT format on a virtual disk with 4 KiB sectors. CrabCrypt read a file VeraCrypt wrote. | Repeat on physical media. |
| C02 | Create a container | The wizard accepted a typed path. Browse prefilled the folder and filename. Cancel preserved both. [Cancellation](tests/creation_cancel.rs) removed the partial file. | Click **Choose** in the live save panel, finish creation and reopen the container. |
| C03 | Choose encryption settings | The [Rust writer](tests/writer_matrix.rs) seeded filesystems in unformatted containers and exchanged files with VeraCrypt across all 90 combinations of cipher suite and KDF. | Repeat with formatted containers and raw disks through the app and CLI. |
| C04 | Create a hidden volume | [Tests](tests/hidden_create.rs) preserved outer files on FAT, exFAT, HFS+ and single-device APFS with contiguous checkpoint rings. | Test physical disks, APFS checkpoint trees, Fusion drives and native APFS encryption. |
| C05 | Choose a filesystem | [Mac creation](tests/create_filesystems.rs) covered FAT, exFAT, HFS+, APFS and unformatted volumes. | Check size limits across disk geometries and test other platforms’ formatters. |
| C06 | Supply randomness | The app collected mouse and keyboard input. [CLI tests](tests/unix_text.rs) covered entropy files and errors. | Check platform-specific wizard screens and native Windows controls. |
| C07 | Change credentials | [Header changes](tests/header_management.rs) covered passwords, keyfiles, KDFs and PIM. VeraCrypt reopened the volumes. The [Mac session](macos/tests/HeaderToolsTests.swift) added, replaced and removed keyfiles. The packaged CLI read the original file after changing the password and keyfiles. | Check foreground menu actions, physical media and other platforms. |
| C08 | Recover headers | Both tools exchanged [backups](tests/header_management.rs) for normal and hidden volumes. CrabCrypt repaired a hidden header independently and reported when a backup used the embedded copy. [Wrong credentials and interrupted input](tests/text_headers.rs) left the volume and backup unchanged. The Mac worker rejected a replaced backup file. | Check cancellation in the foreground app and repeat on physical media. |
| C09 | Open older volumes | Both tools exchanged files on a [V1 AES volume](tests/legacy_volume.rs) without a working embedded backup. Recovery used external backups (C08). | Check other V1 layouts and physical disks. Document migration for unsupported TrueCrypt, RIPEMD-160 and GOST89 volumes. |
| C10 | Enforce creation limits | [Mac text mode](tests/unix_text.rs) matched VeraCrypt on maximum size, sector rounding and free-space errors. | Verify invalid passwords, PIMs and alignment leave existing data intact and interrupted formats report failure. |

## Ciphers and credentials

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| K01 | Read data volumes | CrabCrypt read VeraCrypt volumes encrypted with [all 15 XTS suites](tests/interop.rs). The six key derivation functions (KDFs) are Argon2id and PBKDF2 with SHA-512, SHA-256, BLAKE2s-256, Whirlpool or Streebog. | — |
| K02 | Write data volumes | Both apps edited the same files across [15 suites × 6 KDFs](tests/writer_matrix.rs) at PIM 1. Software AES also passed all six KDFs at the default PIM. | Repeat on physical media and other architectures. |
| K03 | Use local keyfiles | CrabCrypt on macOS accepts [files and directories](src/keyfiles.rs) with or without a password. A keyfile alone unlocked [both headers](tests/keyfiles.rs). | — |
| K04 | Choose or generate keyfiles | The Mac app accepts [file and folder aliases](macos/tests/DiskPickerTests.swift). CrabCrypt opened both headers of a volume VeraCrypt created with a [generated keyfile](tests/generated_keyfiles.rs). | Check Finder drops, default selections and focus after background launch. |
| K05 | Use PKCS#11 tokens | [SoftHSM tests](tests/security_tokens.rs) cover PIN prompts, keyfile management and unlocking both headers. | Test PIN entry, removal and login cancellation on physical readers. |
| K06 | Use EMV cards | Both apps exported identical keyfiles from [simulated cards](tests/emv_keyfiles.rs). | Use the native picker with a physical card and compare exports with VeraCrypt. |
| K07 | Enter and cache credentials | Mac tests cover [masked and visible input](macos/tests/CredentialFieldTests.swift), the 64-byte legacy limit and [cache clearing](tests/password_cache.rs). | Retest Edit, Tab and Return interactively. Check cache reuse across favorites and isolation between processes in the packaged app. |

## Sessions and settings

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| U01 | Mount favorites | macOS mounts [individual favorites and groups](tests/favorite_mounts.rs), including an [inactive system partition](macos/tests/FavoritesTests.swift). Reconnecting a GPT image triggered one mount request for the opted-in partition. | Compare system favorites with VeraCrypt and test physical drive arrival and removal. |
| U02 | Save preferences | [Mac profile tests](macos/tests/VeraCryptProfileTests.swift) cover exchanging settings, history, favorites and keyfile references with VeraCrypt. | Finish mount defaults and history controls outside macOS. Compare fresh and migrated profiles. |
| U03 | Run in the background | Mac tests cover [menu bar settings and idle eject](macos/tests/BackgroundTests.swift) and [blocked quits](macos/tests/AppSessionsTests.swift). A busy volume stayed mounted until retry. Saved edits survived remount after simulated sleep and idle events on live mounts. | Verify physical sleep, logout, shutdown and menu bar interaction after the last eject. See M06 for intermittent delays. |
| U04 | Use Windows shortcuts | — | Check drive assignments, mounting at logon, hotkeys and cache controls. |
| U05 | Run diagnostics | [Self-tests, vectors and benchmarks](tests/diagnostics.rs) ran with hardware and software AES on Apple silicon. | Compare timing and units across architectures and test Windows commands. |
| U06 | Use Help and translations | The Mac app includes [offline Help](macos/HelpGuide.swift). Choosing Italian in macOS app language settings translates the main menus, mounting, eject and standard creation screens. | Translate advanced screens and Help, add remaining languages and test keyboard and VoiceOver access. |
| U07 | Control window sharing | Mac settings and launch options change AppKit sharing flags. ScreenCaptureKit can still capture windows. | Check Windows secure desktop, memory protection and cache controls. |

## Command-line interfaces and SDK

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| A01 | Run VeraCrypt scripts | [Unix text tests](tests/unix_text.rs) cover EOF on stdin and doubled quotes in paths. For missing mounts, list, properties and unmount report errors on stderr and exit with status 1. | Compare prompts, output and argument handling on macOS, Linux and BSD. |
| A02 | Mount and eject | On macOS, `crabcrypt mount` defaults to read-only. VeraCrypt-compatible text mode (`-t`) requests write access by default. Use [`-t -m ro`](tests/unix_text.rs) for read-only access in text mode. | Check GUI launch options with saved preferences, Linux selectors and BSD mounts. |
| A03 | Create and maintain volumes | Mac tests cover [normal and hidden volumes](tests/unix_interactive_create.rs), credential changes and [header recovery](tests/text_headers.rs). | Run VeraCrypt as administrator to compare raw device creation and check password length limits. |
| A04 | List token keyfiles | [ASCII listings](tests/security_tokens.rs) match VeraCrypt. CrabCrypt prints complete UTF-8 token URIs. VeraCrypt 1.26.31 can truncate non-ASCII text. | Some PKCS#11 and EMV errors differ. Check Linux emergency unmount and privilege options. |
| A05 | Run Windows commands | — | Compare mount and format options, aliases, silent mode, cancellation and exit codes. |
| A06 | Call the Windows Format SDK | — | Build a client against the published C header. Check progress, cancellation, concurrent calls and return codes. Open its output in VeraCrypt. |

## Windows

System encryption targets Windows 10 (1809+) and Windows 11 on x64 clients. ARM64 and Server targets cover data volumes only.

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| W01 | Mount Windows volumes | The Windows x64 build passed 25 file-container tests under Wine 10. | Test native drivers, partitions, Explorer mounts and shared access. |
| W02 | Expand volumes | On macOS, VeraCrypt 1.26.31 reopened [expanded V1 and V2 containers](tests/expansion.rs). | Test Windows sparse files, device expansion and NTFS resizing. |
| W03 | Convert partitions in place | — | Encrypt and decrypt a data partition, interrupt each operation and verify files after resuming. |
| W04 | Encrypt the system disk | — | Run the boot pretest and resume interrupted encryption and decryption on BIOS/MBR and UEFI/GPT systems. |
| W05 | Authenticate before boot | — | Check US keyboard input, passwords, PIM, caching and cancellation. |
| W06 | Recover a system | — | Verify bootloader repair, key recovery, Secure Boot and system upgrades. |
| W07 | Run a hidden OS | — | Boot hidden and decoy systems separately and check write restrictions. |
| W08 | Mount system favorites | — | Verify mount order before login, service restarts and non-admin restrictions. |
| W09 | Configure the driver | — | Check acceleration, CPU limits, RAM key encryption, TRIM and hibernation. |
| W10 | Distribute Windows builds | — | Test installation, repair, upgrades, removal and portable media. |

## Platform integration

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| P01 | Use the Mac app’s worker | In CLI tests, the [bundled worker](macos/build-app.sh) wrote, synced and ejected FAT, exFAT, HFS+ and APFS volumes. VeraCrypt 1.26.31 matched each file’s SHA-256 digest after reopening via the backup header. | Check installation, upgrades and first-use permissions on a clean Mac. |
| P02 | Mount on Linux | The [CLI](tests/linux_mount.rs) mounted a writable FAT container via FUSE and a loop device, wrote a file and ejected the volume on Debian x86-64. | Compare desktop mounts, permissions and cleanup across architectures. |
| P03 | Install Linux packages | — | Test the mount helper, `fstab`, unmount, failure codes and package removal. |
| P04 | Mount on BSD | The CLI cross-linked for FreeBSD 14.5 x86-64. | Run native CLI and GUI mount tests on FreeBSD 14+ and OpenBSD 7.8+ (x86-64). |
| P05 | Disconnect or share hosts | On macOS, the worker released decrypted disks after a [simulated IOMedia ID change](src/source.rs) or forced unmount of an HFS+ host image. | Test physical removal, sleep, shared access and network loss. |

## Release checks

| ID | Workflow | Verified | Still open |
| --- | --- | --- | --- |
| T01 | Check hardware | — | Test empty removable disks, partitions and hardware tokens on each target system. |
| T02 | Exchange volumes | VeraCrypt 1.26.31 and CrabCrypt exchanged [file edits](tests/writer_matrix.rs) and [volume headers](tests/header_management.rs) on macOS. | Repeat across remaining cipher combinations, formats and platforms, including rejected operations. |
| T03 | Check interfaces | — | Match each menu action, dialog, preference, command and SDK call to tests for success and failure. |
| T04 | Compare write speed | On an M5 Pro, a 32 MiB file write to a 128 MiB FAT container took 0.600 s in CrabCrypt (1 MiB transfers) and 0.135 s in VeraCrypt 1.26.31. These medians exclude the final `fsync` and cover five warm runs per build. | Measure cold mounts and match VeraCrypt’s write speed while preserving full sync on the encrypted file. |
| T05 | Install CrabCrypt alone | — | Install on clean systems and run GUI workflows and scripts without VeraCrypt. |

**T04.** CrabCrypt flushes the encrypted file on each stable write. The reference [FUSE callback](https://github.com/veracrypt/VeraCrypt/blob/VeraCrypt_1.26.31/src/Driver/Fuse/FuseService.cpp#L1789-L1804) registers backing file sync only on Linux. The Mac timings cannot establish equivalent durability.
