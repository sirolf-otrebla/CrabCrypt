# CrabCrypt implementation plan

## Current goal

Make the features that VeraCrypt 1.26.31 exposes on Mac available in CrabCrypt. Work on the Mac app and its CLI until the [Mac feature checklist](MACOS-PARITY.md) is complete. Keep CrabCrypt compatible with the installed Apple silicon Mac running macOS 26.6.2 (25G83) and current macOS releases. Resume other platforms after the Mac milestone.

The checklist records what works, what differs and which Mac features remain to implement. Prioritize closing those gaps and verifying VeraCrypt interoperability. Resume work on mount latency and write throughput after macOS feature parity. The [cross-platform inventory](PARITY.md) tracks the performance target and the remaining platforms.

## What the reference reader does

VeraCrypt reads a 64-byte salt and a 448-byte encrypted header. The header has no cleartext algorithm identifier. The reader tries a password-derived key against candidate ciphers and checks the decrypted signature, version, and checksums. Normal and hidden volumes have separate headers. Each embedded backup has its own salt. [VolumeHeader.cpp](https://github.com/veracrypt/VeraCrypt/blob/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Volume/VolumeHeader.cpp) and [VolumeLayout.cpp](https://github.com/veracrypt/VeraCrypt/blob/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Volume/VolumeLayout.cpp)

The decrypted header supplies the data offset, length, sector size, and master keys. Reads translate a filesystem offset to its position in the encrypted host. XTS uses the absolute 512-byte data-unit number, including for filesystems with larger logical sectors. On macOS, VeraCrypt presents a virtual image to DiskImages, which attaches the filesystem. [Volume.cpp](https://github.com/veracrypt/VeraCrypt/blob/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Volume/Volume.cpp), [EncryptionModeXTS.cpp](https://github.com/veracrypt/VeraCrypt/blob/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Volume/EncryptionModeXTS.cpp), and [CoreMacOSX.cpp](https://github.com/veracrypt/VeraCrypt/blob/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Core/Unix/MacOSX/CoreMacOSX.cpp)

## Delivery sequence

1. **Crypto and storage.** Implement header unlocking, keyfiles, and random-access decryption in Rust. Match upstream PIM and KDF parameters. Probe the common single-cipher case first and reuse the resulting key schedule for sector reads.
2. **macOS mount.** Provide DiskImages with a seekable read-only source. Decrypt requested ranges on demand so mount time is independent of a full-volume copy. Keep the bridge alive until dismount and verify cleanup after Finder ejects the disk.
3. **User interface.** Bundle the Rust worker with a native macOS app. Support choosing a container or typing a device path, entering credentials, opening the mounted filesystem, and dismounting. Keep password entry out of process arguments.
4. **Interoperability.** Compare decrypted bytes with VeraCrypt's upstream plaintext hashes. Test wrong credentials, custom PIM, keyfiles, hidden volumes, backup headers, and unaligned reads. Mount a reference fixture read-only, check its known file in the mounted filesystem, and verify the encrypted source is unchanged.
5. **Performance and handoff.** Measure password unlock separately from filesystem attachment in release mode. Compare repeatable runs with the installed VeraCrypt when its mount path works. Ship the tested app, the fixture password, and the measured scope.

## External disk creation

1. Show the selected external disk or partition and its capacity. Confirm the new password and erase scope before requesting write access.
2. Bind the write handle to the selected disk’s I/O Registry identity. Unmount the target and acquire exclusive access.
3. Create an empty exFAT filesystem, initialize the data area, and finish with independently salted VeraCrypt primary and backup headers.
4. Verify a disposable disk with VeraCrypt. Write a file through VeraCrypt and read it back through CrabCrypt. Exercise backup-header recovery separately.

## Writable mounting and subsequent milestones

1. Open the selected container or device exclusively and encrypt each modified sector in place. Exercise unaligned edits, flush and hidden-volume protection.
2. Attach a private writable backing image to DiskImages. Test busy eject, normal eject and worker shutdown with pending file changes.
3. Import files from CrabCrypt and run normal Finder operations. Eject and compare file contents in VeraCrypt using both a file container and a disposable disk.
4. Deliver the remaining authoring, recovery and platform workflows in the [replacement checklist](PARITY.md). An item is complete when its documented platform acceptance tests pass.
