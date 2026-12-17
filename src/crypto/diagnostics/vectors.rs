// Known answers from VeraCrypt 1.26.31 EncryptionTest and IEEE 1619 vectors 10–14.
pub(super) const BLOCKS: &[(&str, &str, &str, &str)] = &[
    (
        "AES",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "00112233445566778899aabbccddeeff",
        "8ea2b7ca516745bfeafc49904b496089",
    ),
    (
        "Serpent",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "000102030405060708090a0b0c0d0e0f",
        "de269ff833e432b85b2e88d2701ce75c",
    ),
    (
        "Twofish",
        "d43bb7556ea32e46f2a282b7d45b4e0d57ff739d4dc92c1bd7fc01700cc8216f",
        "90afe91bb288544f2c32dc239b2635e6",
        "6cb4561c40bf0a9705931cb6d408e7fa",
    ),
    (
        "Camellia",
        "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
        "0123456789abcdeffedcba9876543210",
        "9acc237dff16d76c20ef7c919e3a7509",
    ),
    (
        "Camellia",
        "2bd6459f82c5b300952c49104881ff482bd6459f82c5b300952c49104881ff48",
        "e684421716fc0b01aeb5c6765120f95f",
        "ea024714ad5c4d84ea024714ad5c4d84",
    ),
    (
        "Kuznyechik",
        "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef",
        "1122334455667700ffeeddccbbaa9988",
        "7f679d90bebc24305a468d42b9d4edcd",
    ),
    (
        "Kuznyechik",
        "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef",
        "00112233445566778899aabbcceeff0a",
        "b429912c6e0032f9285452d76718d08b",
    ),
];

pub(super) const CASCADE_KEY: &str = "27182818284590452353602874713526624977572470936999595749669676273141592653589793238462643383279502884197169399375105820974944592000000ffffffffff00000000000102030405060708090a0b0c0d0e0f10111213";
pub(super) const CASCADE_CHECKSUMS: &[(&str, [u32; 4])] = &[
    ("AES", [0x888f2990, 0xea28ea34, 0xe058f5a2, 0x10473dc9]),
    ("Serpent", [0x7edfecb3, 0x357baaaa, 0xc7b9fca5, 0xb5263e0c]),
    ("Twofish", [0x91525124, 0x2895cc47, 0x6bee346d, 0xb1c45759]),
    ("Camellia", [0x2436badb, 0x247d2272, 0x72b49cde, 0xb838d2c1]),
    (
        "Kuznyechik",
        [0x6b86e72e, 0xa4f8637d, 0xfd83e76d, 0xb24fc47b],
    ),
    (
        "AES-Twofish",
        [0x6cea7fa2, 0x69052c4c, 0x88db8de5, 0xf16fd8c5],
    ),
    (
        "AES-Twofish-Serpent",
        [0xa2d7d82a, 0xdbf76412, 0xdf0ea03e, 0xdadedff7],
    ),
    (
        "Serpent-AES",
        [0x6dd133b3, 0x0e5717d2, 0x39f83cd9, 0x8a79fa2c],
    ),
    (
        "Serpent-Twofish-AES",
        [0xe536daf8, 0x3ae89e7f, 0x2cc1301a, 0xcac7bdc7],
    ),
    (
        "Twofish-Serpent",
        [0x2686c859, 0x8a201780, 0x8dd13796, 0xe95196cb],
    ),
    (
        "Camellia-Kuznyechik",
        [0x4ea34e89, 0xb3ad8559, 0xde361313, 0x519d2bf9],
    ),
    (
        "Kuznyechik-Twofish",
        [0x748f8631, 0x8a4b0888, 0xe0310188, 0xfc2b6b45],
    ),
    (
        "Camellia-Serpent",
        [0x10569a42, 0x4de95152, 0xe17b5fe7, 0xdbf993fa],
    ),
    (
        "Kuznyechik-AES",
        [0xc479f95d, 0x58eaf88d, 0xbe300cc2, 0x9b681c2e],
    ),
    (
        "Kuznyechik-Serpent-Camellia",
        [0x9d8ac7ee, 0x5d7d347f, 0x884b62ee, 0x5c6c3997],
    ),
];

// SHA-256 of each complete 512-byte reference ciphertext.
pub(super) const IEEE_XTS: &[(u64, &str)] = &[
    (
        0xff,
        "e97e974fa393af794f7a4684395814cf820de60a01eaec677d87b452e316b364",
    ),
    (
        0xffff,
        "def4fad29e95dfe1a24b1ad4620f86d7be094cced5b19e0b121aa82d9e6baf98",
    ),
    (
        0xffffff,
        "8bf44861a081dd660d91ce615b5cdfb4d5df9d72c3025c12e67cc0ae097fa5d5",
    ),
    (
        0xffffffff,
        "c706140a11affda7402234f5e6331eacbfeb687d8e80d83962691823bb3636f0",
    ),
    (
        0xffffffffff,
        "afba71abc4e95b186d89a63a5437c1bafcfd1a18ca273970c534aba4f8d05282",
    ),
];

// SHA-256 of the complete 192-byte reference derivations.
pub(super) const PBKDF2: &[(&str, &str)] = &[
    (
        "sha512",
        "3d025a2449d6f4b6fdb315e6fa3249b6cdc6aa65ee837ead37f27024cb861863",
    ),
    (
        "sha256",
        "8172b5724417331152b80cc4a94125e55dbf2c36fa8e1ec4c7717363ea816188",
    ),
    (
        "blake2s",
        "835546d57c8be80e288f761f4ff8276630548057285e5d3072bbc7500385fb50",
    ),
    (
        "whirlpool",
        "7665f61c35bf1705c5f7bfbb84152ed4e6fcc958fec2c271262e3387e51b88ac",
    ),
    (
        "streebog",
        "3e7054f6f1d9c5022561a8e8f199f0da6f7795f333ef7339cf4303d2cb5293e8",
    ),
];
