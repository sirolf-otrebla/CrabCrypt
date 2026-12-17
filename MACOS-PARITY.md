# macOS backlog

Work through these checks in order with the packaged app and CLI. Use disposable volumes and drives. Compare results with VeraCrypt 1.26.31. The IDs refer to the [compatibility matrix](PARITY.md).

## 1. Choose a container destination

In **Create Container File…**, click **Browse…**, change the filename and manually confirm with **Choose** in the macOS save panel. Create the container at that path. Mount it, save a file and eject. Reopen the file in each app through both the primary and backup headers, ejecting between mounts. (C01–C03)

## 2. Finish ejecting a volume

The disk sometimes disappears from Finder while the worker waits for the private mount to detach. After fixing the stall, save a file and eject from Finder. Verify that the private mount disappears, the worker exits and VeraCrypt reads the saved file. (M02, M06)

On a disposable physical drive, check the access prompt and unlock in both read-only and writable modes. Unplug the drive while mounted. Verify that CrabCrypt releases the decrypted disk and reports the disconnect. (M01, M04, P05)

## 3. Recover existing volumes

Repeat the recovery checks in the foreground app and on disposable physical media. Cancel before confirming changes. Replace a selected drive before confirming and verify that the replacement remains unchanged. The automated checks used simulated device IDs and disk images. After repair or credential changes, reopen the original files in both apps. Include inactive Windows partitions. (M07, M08, C07–C10)

Check hidden volume creation on APFS containers with tree-backed checkpoints and on Fusion drives. Compare which layouts each app accepts and verify that the outer files survive. (C04)

## 4. Manage concurrent sessions

Exercise Quit from the menu bar with a busy file, close the file and retry. Check actual Mac sleep, logout and shutdown with each automatic eject setting. The controller checks used live mounts with simulated idle and sleep events. (M06, U03)

Enable **Mount when this drive is connected** for a physical favorite and verify the volume that opens after reconnection. A GPT disk image exercised the arrival callback. Compare concurrent access with older workers and VeraCrypt. CrabCrypt requires exclusive write access. (M04, M05, U01)

## 5. Open files from Finder and restore settings

On a clean installation, check first-use permissions. With CrabCrypt set as the default, double-click a container. Test **Open With → CrabCrypt**, a drop onto the Dock icon and a drop onto the app window separately. Each action should select the intended volume without replacing another unlock form. (M04, P01)

Import VeraCrypt preferences into a fresh profile. Check default keyfiles, key derivation, history and window sharing after relaunch. Test password cache clearing and keyboard shortcuts in password fields. (U02, U07, K07)

Measure the time from unlock to filesystem access in both apps. Use identical credentials and report key derivation time separately. (T04)

## 6. Use physical tokens and cards

Drag keyfiles from Finder into the outer and hidden volume fields. Check that each set unlocks only its intended volume. Select a physical token, enter a PIN on its keypad and remove the token. Check that authentication works again after reinsertion. Use the same EMV card to unlock the same volume in both apps. (K04–K07)

## 7. Run existing scripts

Run the same VeraCrypt scripts unchanged in both CLIs under identical terminal conditions. Compare prompts, standard output, errors and exit codes for token commands, app launch and background operation. With administrator access, compare raw device creation on disposable media. (A01–A04)

## 8. Complete translations and accessibility checks

Italian covers mounting, ejecting and standard container creation. Translate advanced screens and Help, then cover the remaining VeraCrypt languages. Check that support and legal links reach CrabCrypt’s own pages. (U06)

Use the keyboard and VoiceOver to create, unlock and recover a volume. Check focus order and where focus returns after cancellation. Compare diagnostics with VeraCrypt and confirm that VoiceOver announces the error and how to proceed. (U05, U06)
