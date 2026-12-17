"""Compare both unlocked volume streams against CrabCrypt's SHA-256 digests."""

import hashlib
from pathlib import Path
import sys

from veracrypt_protected_outer import volume_image

image = Path(sys.argv[1]).resolve(strict=True)
for password, prf, expected in (
    ("disposable outer credential (text test)", "sha512", sys.argv[2]),
    ("disposable hidden credential (text test)", "sha256", sys.argv[3]),
):
    for header in ("ro", "ro,headerbak"):
        with volume_image(
            image, f"--password={password}", f"--hash={prf}", "--pim=1",
            "--protect-hidden=no", f"--mount-options={header}",
        ) as backing:
            assert hashlib.sha256(backing.read_bytes()).hexdigest() == expected
