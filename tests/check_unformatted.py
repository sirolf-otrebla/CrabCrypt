"""Read a CrabCrypt raw-volume marker through VeraCrypt's standalone volume image."""

from pathlib import Path
import sys

from veracrypt_protected_outer import volume_image

image = Path(sys.argv[1]).resolve(strict=True)
with volume_image(
    image, "--hash=sha512", "--pim=1", "--password=disposable filesystem test password",
    "--protect-hidden=no", "--mount-options=ro,headerbak",
) as backing:
    with backing.open("rb") as stream:
        stream.seek(4096)
        assert stream.read(20) == b"raw volume plaintext"
