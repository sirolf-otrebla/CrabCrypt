"""Reproduce the public V1 layout fixture with Python cryptography (OpenSSL)."""

import hashlib
import struct
import sys
import zlib
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SECTOR = 512
SECTORS = 319
MESSAGE = b"Legacy VeraCrypt file.\n"


def filesystem():
    """A FAT12 superfloppy with one root entry and one allocated data cluster."""
    image = bytearray(SECTORS * SECTOR)
    image[:11] = b"\xeb\x3c\x90MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", image, 11,
                     SECTOR, 1, 1, 2, 16, SECTORS, 0xf8, 1, 1, 1, 0, 0)
    image[36:39] = b"\x80\x00\x29"
    struct.pack_into("<I", image, 39, 0x12345678)
    image[43:62] = b"NO NAME    FAT12   "
    image[510:512] = b"\x55\xaa"
    for sector in (1, 2):
        image[sector * SECTOR:sector * SECTOR + 5] = b"\xf8\xff\xff\xff\x0f"
    root = 3 * SECTOR
    image[root:root + 12] = b"LEGACY  TXT\x20"
    struct.pack_into("<HI", image, root + 26, 2, len(MESSAGE))
    image[4 * SECTOR:4 * SECTOR + len(MESSAGE)] = MESSAGE
    image[-16:] = b"final V1 sector!"
    return bytes(image)


def encrypt(key, unit, data):
    cipher = Cipher(algorithms.AES(key), modes.XTS(unit.to_bytes(16, "little")))
    operation = cipher.encryptor()
    return operation.update(data) + operation.finalize()


def build():
    salt = hashlib.sha512(b"public legacy fixture header salt").digest()
    key_area = hashlib.shake_256(b"public legacy fixture volume keys").digest(256)
    password = b"crabcrypt-legacy-layout-password"
    header_key = hashlib.pbkdf2_hmac("sha512", password, salt, 16_000, dklen=64)
    header = bytearray(448)
    struct.pack_into(">4sHHI", header, 0, b"VERA", 4, 0x010A, zlib.crc32(key_area))
    header[192:] = key_area
    struct.pack_into(">I", header, 188, zlib.crc32(header[:188]))
    volume = bytearray(salt + encrypt(header_key, 0, bytes(header)))
    data = filesystem()
    for offset in range(0, len(data), SECTOR):
        volume.extend(encrypt(key_area[:64], 1 + offset // SECTOR, data[offset:offset + SECTOR]))
    return bytes(volume)


if __name__ == "__main__":
    Path(sys.argv[1]).write_bytes(build())
