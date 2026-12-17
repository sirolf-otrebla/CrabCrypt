# VeraCrypt test volumes

All credentials below are public. Use a copy for write tests. Run commands from the repository root.

## Container credentials

PIM 0 selects the default iteration count. All rows use PBKDF2 with the listed hash unless marked Argon2id.

| File | Password and keyfile | PIM | Cipher and hash or KDF |
| --- | --- | --- | --- |
| `test.*.hc` | `test` | 0 | Kuznyechik for Streebog, AES otherwise. The filename gives the hash. |
| `outer-hidden.hc` (outer) | `crabcrypt-outer-test-password` | 1 | AES, SHA-512 |
| `outer-hidden.hc` (hidden) | `crabcrypt-hidden-test-password` | 2 | AES, SHA-256 |
| `cascade-argon2.hc` | `crabcrypt-cascade-test-password` | 1 | Kuznyechik-Serpent-Camellia, Argon2id |
| `keyfile.hc` | Empty password with [example.key](example.key) | 1 | AES, SHA-512 |
| `legacy-v1-aes.hc` | `crabcrypt-legacy-layout-password` | 1 | AES, SHA-512 |

The five `test.*.hc` files are byte-for-byte copies from [VeraCrypt’s test suite](https://github.com/veracrypt/VeraCrypt/tree/f38c80905e0adb484fb32cb9d188c07bbc10c2ad/Tests). Each FAT volume contains `Dummy.txt` with exactly five bytes, `Dummy`. [The reader tests](../interop.rs) compare the SHA-256 digest of each decrypted volume with its upstream value.

## Verify the fixtures

Run the offline checks against the files in this directory.

```sh
cargo test --release --test interop --test legacy_volume
```

### FAT containers

VeraCrypt 1.26.29 on macOS created `outer-hidden.hc`, `keyfile.hc` and `cascade-argon2.hc` with `-t --create --random-source=/dev/urandom`. The outer and keyfile containers each occupy 512 KiB. Create the outer volume first, then request a 128 KiB hidden volume inside it. The cascade container occupies 304 KiB.

For the outer, hidden and cascade volumes, attach each with `--mount-options=ro --filesystem=none` and compute SHA-256 over the full device listed by `--volume-properties`. The keyfile digest came from independent decryption with PBKDF2-HMAC-SHA-512 and OpenSSL AES-XTS.

### Legacy layout

The [V1 generator](generate_legacy.py) builds a 160 KiB container with a 512-byte header followed by encrypted FAT12 data through the end of the file. The version 4 header specifies minimum reader version `0x010A`. Fixed keys and salt make the output reproducible. Expect `LEGACY.TXT` and a plaintext SHA-256 digest of `effba44cba8316da63ca7626d81867b095681c290c800b4f5b69be01f884e91e`.

```sh
uv run --no-project --with cryptography python tests/fixtures/generate_legacy.py /tmp/legacy-v1.hc
cmp /tmp/legacy-v1.hc tests/fixtures/legacy-v1-aes.hc
```

### Inactive Windows partitions

[Partition tests](../system_partition.rs) reuse the AES-XTS data key and known FAT contents of `test.sha512.hc`. Use `public-inactive-system-fixture` with PIM 7. The tests assemble disk images from the files below and read them without booting Windows.

| File | What it exercises |
| --- | --- |
| `system-full.header` | SHA-256, entire partition encrypted |
| `system-partial.header` | SHA-256, first half encrypted |
| `system-partial-4k.header` | Partial encryption with 4 KiB device sectors and the original FAT sector size |
| `system-prfs.headers` | Full headers using SHA-512, BLAKE2s-256, Whirlpool and Streebog in that order |
| `system-efi-streebog.header` | Windows EFI iteration count for Streebog |
| `system.gpt` | Four metadata sectors for a 4 MiB disk with a partition at LBA 256 |

OpenSSL encrypted `system-full.header` and `system-partial.header` with distinct deterministic salts. The encrypted area starts at 64 KiB and the partition at 128 KiB. Libgcrypt derived the keys for the four additional headers and independently matched the EFI key from VeraCrypt 1.26.31. The GPT test replaces the SHA-256 header with the EFI header and checks that CrabCrypt reads the file written by VeraCrypt.

## Compare with VeraCrypt on macOS

The `veracrypt` executable on `PATH` must support FAT mounts. The reference version is 1.26.31.

1. Read fresh FAT volumes for all 15 cipher suites with SHA-512 at PIM 1.
2. [Exchange edits](../writer_matrix.rs) across 90 cipher suite and KDF combinations at PIM 1, then check KDF detection in six AES cases at PIM 0.
3. Repeat the six detection cases with software AES.

```sh
cargo test --release --test interop read_every_cipher_suite_created_by_veracrypt -- --ignored
cargo test --release --test writer_matrix -- --ignored --nocapture
RUSTFLAGS='--cfg aes_backend="soft"' cargo test --release --test writer_matrix bidirectional_writes_with_default_pim_and_kdf_autodetection -- --ignored
```
