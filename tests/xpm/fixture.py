#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
import hashlib
import pathlib
import struct
import zipfile


def sha(data):
    return hashlib.sha256(data).digest()


def formatted(suffix, expected):
    data = pathlib.Path("owned." + suffix).read_bytes()
    assert 4096 < len(data) <= 128 * 4096
    hashes = b"".join(sha(data[i:i + 4096].ljust(4096, b"\0"))
                      for i in range(0, len(data), 4096))
    root = sha(hashes.ljust(4096, b"\0"))
    desc = struct.pack("<BBBBIQ64s32s144s", 1, 1, 12, 0, 0, len(data), root, b"", b"")
    digest = sha(desc)
    print(suffix, len(data), digest.hex())
    if digest.hex() != expected:
        raise ValueError("fixture does not match isolated kernel policy")
    pathlib.Path(suffix + ".formatted").write_bytes(
        b"FSVerity" + struct.pack("<HH", 1, 32) + digest)


# A deterministic stored entry crossing a page, with signed ZIP metadata.
abc = b"PANDA\0\0\0" + bytes(range(256)) * 16
info = zipfile.ZipInfo("ets/modules.abc")
with zipfile.ZipFile("owned.hap", "w") as package:
    package.writestr(info, abc)
assert pathlib.Path("owned.hap").read_bytes()[45:45 + len(abc)] == abc
formatted("hap", "550f7e6bab70089086fce32b4e4a55222b0ad913480c67096f415b456ce6f9ef")
formatted("elf", "2ebbe307af96802b79006a1e27c8b5ea432bf63050386c4f398202e3fb2ed20e")
