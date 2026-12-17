# VeraCrypt compatibility fixtures

All passwords and keyfiles here are public test inputs.

## Upstream FAT volumes

The five `test.*.hc` files are byte-for-byte copies from the upstream VeraCrypt test suite at commit `f38c80905e0adb484fb32cb9d188c07bbc10c2ad`. The password is `test` and the PIM is 0. Each volume contains a FAT file named `Dummy.txt` with the five bytes `Dummy`. The expected full plaintext hashes in `tests/interop.rs` come from upstream. [VeraCrypt fixtures and reference reader](https://github.com/veracrypt/VeraCrypt/tree/f38c80905e0adb484fb32cb9d188c07bbc10c2ad/Tests)

## Fixtures created with VeraCrypt 1.26.29

| File | VeraCrypt settings | Password |
| --- | --- | --- |
| `outer-hidden.hc`, outer | 512 KiB host, AES, SHA-512, PIM 1, FAT | `crabcrypt-outer-test-password` |
| `outer-hidden.hc`, hidden | 128 KiB requested inside the outer volume, AES, SHA-256, PIM 2, FAT | `crabcrypt-hidden-test-password` |
| `cascade-argon2.hc` | 304 KiB host, Kuznyechik-Serpent-Camellia, Argon2id, PIM 1, FAT | `crabcrypt-cascade-test-password` |
| `keyfile.hc` | 512 KiB host, AES, SHA-512, PIM 1, FAT, keyfile `example.key` | Empty |

VeraCrypt's text-mode `--create` command generated these files on macOS with `--random-source=/dev/urandom`. The normal and hidden filesystems were created in that order in the same container. To establish the expected plaintext for both filesystems and the Argon2id cascade, VeraCrypt attached each image with `--mount-options=ro --filesystem=none`. The test hashes cover every byte read from the virtual device reported by `--volume-properties`. The keyfile plaintext hash was calculated separately using PBKDF2-HMAC-SHA-512 and OpenSSL AES-XTS.

## Legacy V1 normal volume

`legacy-v1-aes.hc` is a 160 KiB AES-XTS normal volume with a FAT12 filesystem containing `LEGACY.TXT`. Its public password is `crabcrypt-legacy-layout-password`, with SHA-512 and PIM 1. The header requires VeraCrypt version `0x010A`. Its 512-byte primary header is followed immediately by encrypted filesystem data through the end of the host. The complete plaintext SHA-256 is `effba44cba8316da63ca7626d81867b095681c290c800b4f5b69be01f884e91e`. [Fixture generator](generate_legacy.py) · [Reference layout](https://github.com/veracrypt/VeraCrypt/blob/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Volume/VolumeLayout.cpp)

To reproduce the fixture independently of CrabCrypt, run `uv run --no-project --with cryptography python tests/fixtures/generate_legacy.py /tmp/legacy-v1.hc`. Use the ignored reference test to mount a disposable copy with the VeraCrypt CLI on your PATH. [V1 interoperability tests](../legacy_volume.rs)

## Fresh cipher suite interoperability test

Run `cargo test --release --test interop read_every_cipher_suite_created_by_veracrypt -- --ignored` with the VeraCrypt CLI on your PATH. It creates a temporary FAT container for each of VeraCrypt's fifteen cipher suites and reads each with CrabCrypt. The default integration tests use the checked-in fixtures and work offline.

On macOS, run `cargo test --release --test writer_matrix -- --ignored --nocapture` with VeraCrypt 1.26.31 on your PATH. It exchanges overlapping file edits in both directions for every cipher and KDF at PIM 1 and checks automatic KDF selection at the default PIM for each KDF with AES. VeraCrypt reports the cipher and KDF for each mount. To repeat the default-PIM test with software AES, run `RUSTFLAGS='--cfg aes_backend="soft"' cargo test --release --test writer_matrix bidirectional_writes_with_default_pim_and_kdf_autodetection -- --ignored`.

The optional exFAT/HFS+ test mounts its temporary volumes in VeraCrypt to write the reference files. On the test Mac, VeraCrypt 1.26.29 with FUSE-T 1.2.7 left helper processes running after successful dismounts. CrabCrypt mounts volumes directly through macOS DiskImages.

## Inactive system encryption

The two 512-byte `system-*.header` files use the AES-XTS data key of the upstream SHA-512 FAT fixture. OpenSSL decrypted the upstream header, then encrypted each new system header with PBKDF2-HMAC-SHA-256, PIM 7, password `public-inactive-system-fixture` and a separate deterministic test salt. The encrypted area begins at 64 KiB and the test partition begins at 128 KiB. One header covers the entire partition and the other covers its first half. The disposable MBR disk in `tests/system_partition.rs` reuses the upstream ciphertext and plaintext so its expected FAT filesystem digest is independently known.

`system-prfs.headers` contains four independently salted versions of the full header in SHA-512, BLAKE2s-256, Whirlpool and Streebog order. Libgcrypt derived the header keys and OpenSSL encrypted the header bodies. These cover the Unix inactive-system KDF choices at PIM 7. The Windows EFI preboot environment has a separate Streebog iteration rule.

`system-efi-streebog.header` uses the Windows EFI Streebog rule. The unmodified `get_pkcs5_iteration_count(STREEBOG, 7, TRUE, ...)` and `derive_key_streebog` functions from VeraCrypt 1.26.31 produced the 64-byte header key in a standalone C harness. Libgcrypt independently matched all 64 bytes. The test opens the encrypted header and checks the complete upstream FAT volume digest. This fixture exercises the Windows KDF and header layout. A boot of a Windows installation requires separate verification.

`system.gpt` stores the four nonempty metadata sectors of a disposable 4 MiB GPT disk, including a Microsoft basic data partition at LBA 256. The acceptance test writes a file through VeraCrypt using the SHA-256 system header, swaps in the independently generated EFI Streebog header for the same data key, and reads that file through CrabCrypt.

The native 4096-byte host uses `system-partial-4k.header`. It declares 4096-byte VeraCrypt sectors and retains the original FAT sector size inside the partition. VeraCrypt checks the host device sector size against the encrypted header before mounting.
