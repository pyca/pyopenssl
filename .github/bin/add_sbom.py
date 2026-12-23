"""
Add an SBOM to a wheel, in the place specified by PEP 770.

Usage: add_sbom.py <sbom> <wheel>...
"""

from __future__ import annotations

import base64
import hashlib
import os
import pathlib
import sys
import zipfile


def add_sbom(sbom: pathlib.Path, wheel: pathlib.Path) -> None:
    data = sbom.read_bytes()
    tmp = wheel.with_suffix(".tmp")
    with zipfile.ZipFile(wheel) as src:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as dst:
            (record,) = (
                i
                for i in src.infolist()
                if i.filename.endswith(".dist-info/RECORD")
            )
            name = f"{record.filename.rpartition('/')[0]}/sboms/{sbom.name}"
            for info in src.infolist():
                if info is not record:
                    dst.writestr(info, src.read(info))
            dst.writestr(name, data)

            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
            line = (
                f"{name},sha256={digest.rstrip(b'=').decode()},{len(data)}\n"
            )
            dst.writestr(record, src.read(record) + line.encode())
    os.replace(tmp, wheel)


if __name__ == "__main__":
    for wheel in sys.argv[2:]:
        add_sbom(pathlib.Path(sys.argv[1]), pathlib.Path(wheel))
