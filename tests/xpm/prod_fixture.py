#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Generate ephemeral ECDSA P-384/P-256 + RSA fixtures for ARM64 QEMU production XPM tests."""
import datetime
import hashlib
import pathlib
import struct
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(enc)]) + enc


def der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def der_int(v: int) -> bytes:
    if v == 0:
        b = b"\x00"
    else:
        b = v.to_bytes((v.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
    return der_tlv(0x02, b)


def der_oid(arcs) -> bytes:
    out = bytearray([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        if a < 0x80:
            out.append(a)
        else:
            parts = []
            while a:
                parts.append(a & 0x7F)
                a >>= 7
            for p in reversed(parts[1:]):
                out.append(p | 0x80)
            out.append(parts[0])
    return der_tlv(0x06, bytes(out))


def der_set_of(items) -> bytes:
    # Canonical DER SET OF sorts elements lexicographically by full encoding
    return der_tlv(0x31, b"".join(sorted(items)))


def make_ca_and_leaf_ecdsa():
    now = datetime.datetime.now(datetime.timezone.utc)
    # Root CA: ECDSA NIST P-384 + SHA-384 (mirrors Huawei CBG Root CA G2)
    root_key = ec.generate_private_key(ec.SECP384R1())
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-XPM-EC384-ROOT")])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA384())
    )

    # Leaf cert: ECDSA NIST P-256 signed by P-384 root with SHA-384 (mirrors AppGallery leaf)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-XPM-EC256-LEAF")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(root_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), critical=False)
        .sign(root_key, hashes.SHA384())
    )

    # Local code-sign CA: ECDSA P-256 self-signed (loaded ONLY via /dev/code_sign -> .hmos_code_sign)
    local_key = ec.generate_private_key(ec.SECP256R1())
    local_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-HMOS-LOCAL-P256")])
    local_cert = (
        x509.CertificateBuilder()
        .subject_name(local_name)
        .issuer_name(local_name)
        .public_key(local_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(local_key.public_key()), critical=False)
        .sign(local_key, hashes.SHA256())
    )

    # Enterprise resign CA: ECDSA P-256 self-signed (bridged by non-root installs via 0x40406b04)
    enp_key = ec.generate_private_key(ec.SECP256R1())
    enp_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-HMOS-ENP-RESIGN-P256")])
    enp_cert = (
        x509.CertificateBuilder()
        .subject_name(enp_name)
        .issuer_name(enp_name)
        .public_key(enp_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(enp_key.public_key()), critical=False)
        .sign(enp_key, hashes.SHA256())
    )

    # Blocked CA: ECDSA P-256 self-signed (registered as RELEASE_BLOCK_CODE; MUST NOT be bridged!)
    blk_key = ec.generate_private_key(ec.SECP256R1())
    blk_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-HMOS-BLOCKED-P256")])
    blk_cert = (
        x509.CertificateBuilder()
        .subject_name(blk_name)
        .issuer_name(blk_name)
        .public_key(blk_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(blk_key.public_key()), critical=False)
        .sign(blk_key, hashes.SHA256())
    )

    # RSA-2048 self-signed CA (also verify RSA alongside ECDSA)
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-XPM-RSA2048-ROOT")])
    rsa_cert = (
        x509.CertificateBuilder()
        .subject_name(rsa_name)
        .issuer_name(rsa_name)
        .public_key(rsa_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(rsa_key.public_key()), critical=False)
        .sign(rsa_key, hashes.SHA256())
    )

    return (
        (root_cert, leaf_cert, leaf_key),
        (local_cert, local_key),
        (rsa_cert, rsa_key),
        (enp_cert, enp_key),
        (blk_cert, blk_key),
    )


def build_cms_ecdsa_sha256(content: bytes, signer_cert: x509.Certificate,
                           signer_key, owner_id: str | None,
                           embed_certs=()) -> bytes:
    """Build canonical DER CMS SignedData with optional Huawei OwnerId signedAttr."""
    oid_data = der_oid((1, 2, 840, 113549, 1, 7, 1))
    oid_signed_data = der_oid((1, 2, 840, 113549, 1, 7, 2))
    oid_content_type = der_oid((1, 2, 840, 113549, 1, 9, 3))
    oid_msg_digest = der_oid((1, 2, 840, 113549, 1, 9, 4))
    oid_ownerid = der_oid((1, 3, 6, 1, 4, 1, 2011, 2, 376, 1, 4, 1))
    oid_sha256 = der_oid((2, 16, 840, 1, 101, 3, 4, 2, 1))
    oid_ecdsa_sha256 = der_oid((1, 2, 840, 10045, 4, 3, 2))

    alg_sha256 = der_tlv(0x30, oid_sha256)
    alg_ecdsa_sha256 = der_tlv(0x30, oid_ecdsa_sha256)

    digest = sha256(content)
    attrs = [
        der_tlv(0x30, oid_content_type + der_tlv(0x31, oid_data)),
        der_tlv(0x30, oid_msg_digest + der_tlv(0x31, der_tlv(0x04, digest))),
    ]
    if owner_id is not None:
        attrs.append(
            der_tlv(0x30, oid_ownerid + der_tlv(0x31, der_tlv(0x0C, owner_id.encode("ascii"))))
        )

    signed_attrs_set = der_set_of(attrs)
    sig_bytes = signer_key.sign(signed_attrs_set, ec.ECDSA(hashes.SHA256()))
    # Replace outer SET tag 0x31 with [0] IMPLICIT 0xa0 inside SignerInfo
    signed_attrs_imp = b"\xa0" + signed_attrs_set[1:]

    issuer_der = signer_cert.issuer.public_bytes()
    sid = der_tlv(0x30, issuer_der + der_int(signer_cert.serial_number))
    signer_info = der_tlv(
        0x30,
        der_int(1) + sid + alg_sha256 + signed_attrs_imp + alg_ecdsa_sha256 + der_tlv(0x04, sig_bytes),
    )

    certs_block = b""
    if embed_certs:
        certs_block = der_tlv(
            0xA0,
            b"".join(c.public_bytes(serialization.Encoding.DER) for c in embed_certs),
        )

    encap = der_tlv(0x30, oid_data)
    signed_data = der_tlv(
        0x30,
        der_int(1) + der_tlv(0x31, alg_sha256) + encap + certs_block + der_tlv(0x31, signer_info),
    )
    return der_tlv(0x30, oid_signed_data + der_tlv(0xA0, signed_data))


def merkle_tree_single_level(data: bytes):
    """Build 1-level Merkle tree for <= 128*4096 bytes data."""
    assert 0 < len(data) <= 128 * 4096
    leaves = b"".join(sha256(data[i:i + 4096].ljust(4096, b"\x00"))
                      for i in range(0, len(data), 4096))
    tree_blk = leaves.ljust(4096, b"\x00")
    root = sha256(tree_blk)
    return tree_blk, root


def make_fsv_formatted(data_size: int, root: bytes, flags: int = 0,
                       pgtype_sz: int = 0, tree_off: int = 0,
                       pgtype_off: int = 0, cs_ver: int = 0) -> bytes:
    ext = bytearray(144)
    struct.pack_into("<IIQQ", ext, 0, flags, pgtype_sz, tree_off, pgtype_off)
    ext[0x8F] = cs_ver
    desc = struct.pack("<BBBBIQ64s32s144s", 1, 1, 12, 0, 0, data_size, root, b"", bytes(ext))
    assert len(desc) == 256
    return b"FSVerity" + struct.pack("<HH", 1, 32) + sha256(desc)


def verify_cms_openssl(p7_der: bytes, content: bytes, ca_cert: x509.Certificate, tag: str):
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    p_ca = pathlib.Path(f"../verify_{tag}_ca.pem")
    p_p7 = pathlib.Path(f"../verify_{tag}.p7")
    p_ct = pathlib.Path(f"../verify_{tag}.bin")
    p_ca.write_bytes(ca_pem)
    p_p7.write_bytes(p7_der)
    p_ct.write_bytes(content)
    subprocess.check_call(
        [
            "openssl", "cms", "-verify", "-binary", "-purpose", "any",
            "-inform", "DER", "-in", str(p_p7), "-content", str(p_ct),
            "-CAfile", str(p_ca), "-out", "/dev/null",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def main():
    (
        (root_cert, leaf_cert, leaf_key),
        (local_cert, local_key),
        (rsa_cert, rsa_key),
        (enp_cert, enp_key),
        (blk_cert, blk_key),
    ) = make_ca_and_leaf_ecdsa()

    # Export public DER certificates only (private keys discarded at process exit!)
    pathlib.Path("ec384_root.der").write_bytes(root_cert.public_bytes(serialization.Encoding.DER))
    pathlib.Path("local_p256.der").write_bytes(local_cert.public_bytes(serialization.Encoding.DER))
    pathlib.Path("rsa2048_root.der").write_bytes(rsa_cert.public_bytes(serialization.Encoding.DER))
    pathlib.Path("enp_p256.der").write_bytes(enp_cert.public_bytes(serialization.Encoding.DER))
    pathlib.Path("blk_p256.der").write_bytes(blk_cert.public_bytes(serialization.Encoding.DER))

    # 1. cs_v1.hap: 16384B (8192B signed prefix + 4096B inlined Merkle tree + 4096B ZIP trailer)
    #    Signed by ECDSA P-256 leaf -> ECDSA P-384 root with OwnerId "5765880207854347801"
    v1_data = b"PANDA\x00\x00\x00" + bytes((i * 7) & 0xFF for i in range(8192 - 8))
    v1_tree, v1_root = merkle_tree_single_level(v1_data)
    v1_trailer = b"ZIPTRAIL" + b"\xAB" * (4096 - 8)
    pathlib.Path("cs_v1.hap").write_bytes(v1_data + v1_tree + v1_trailer)
    pathlib.Path("cs_v1.root").write_bytes(v1_root)
    v1_fsv = make_fsv_formatted(8192, v1_root, flags=1, tree_off=8192, cs_ver=0)
    v1_sig = build_cms_ecdsa_sha256(v1_fsv, leaf_cert, leaf_key, "5765880207854347801",
                                    embed_certs=(leaf_cert,))
    verify_cms_openssl(v1_sig, v1_fsv, root_cert, "cs_v1")
    pathlib.Path("cs_v1.p7").write_bytes(v1_sig)

    # 2. cs_v2.hap: 20480B (8192B signed prefix + 4096B pgtypeinfo + 4096B tree + 4096B trailer)
    #    Signed by local_p256 (bridged ONLY via /dev/code_sign -> .hmos_code_sign!) with SHARED_LIB_ID
    v2_data = b"PANDA2\x00\x00" + bytes((i * 13) & 0xFF for i in range(8192 - 8))
    v2_pg = b"PGTYPE\x00\x00" + b"\x11" * (4096 - 8)
    v2_tree, v2_root = merkle_tree_single_level(v2_data)
    v2_trailer = b"TRAIL2\x00\x00" + b"\xCD" * (4096 - 8)
    pathlib.Path("cs_v2.hap").write_bytes(v2_data + v2_pg + v2_tree + v2_trailer)
    pathlib.Path("cs_v2.root").write_bytes(v2_root)
    v2_fsv = make_fsv_formatted(8192, v2_root, flags=9, pgtype_sz=4096,
                                tree_off=12288, pgtype_off=8192, cs_ver=2)
    v2_sig = build_cms_ecdsa_sha256(v2_fsv, local_cert, local_key, "SHARED_LIB_ID",
                                    embed_certs=(local_cert,))
    verify_cms_openssl(v2_sig, v2_fsv, local_cert, "cs_v2")
    pathlib.Path("cs_v2.p7").write_bytes(v2_sig)

    # 3. other_app.hap: 8192B validly signed under EC384 root with DIFFERENT OwnerId "9999999999999999999"
    other_data = b"OTHERAPP" + b"\x42" * (8192 - 8)
    _, other_root = merkle_tree_single_level(other_data)
    pathlib.Path("other_app.hap").write_bytes(other_data)
    other_fsv = make_fsv_formatted(8192, other_root)
    other_sig = build_cms_ecdsa_sha256(other_fsv, leaf_cert, leaf_key, "9999999999999999999",
                                       embed_certs=(leaf_cert,))
    verify_cms_openssl(other_sig, other_fsv, root_cert, "other")
    pathlib.Path("other_app.p7").write_bytes(other_sig)

    # 4. debug_pkg.hap: 8192B validly signed under EC384 root with OwnerId "DEBUG_LIB_ID"
    dbg_data = b"DEBUGPKG" + b"\x77" * (8192 - 8)
    _, dbg_root = merkle_tree_single_level(dbg_data)
    pathlib.Path("debug_pkg.hap").write_bytes(dbg_data)
    dbg_fsv = make_fsv_formatted(8192, dbg_root)
    dbg_sig = build_cms_ecdsa_sha256(dbg_fsv, leaf_cert, leaf_key, "DEBUG_LIB_ID",
                                     embed_certs=(leaf_cert,))
    verify_cms_openssl(dbg_sig, dbg_fsv, root_cert, "debug")
    pathlib.Path("debug_pkg.p7").write_bytes(dbg_sig)

    # 5. prod_elf.bin (compiled owned.elf returning 173): signed with ECDSA (ownerless) AND RSA
    elf_bytes = pathlib.Path("owned.elf").read_bytes()
    _, elf_root = merkle_tree_single_level(elf_bytes)
    elf_fsv = make_fsv_formatted(len(elf_bytes), elf_root)
    elf_sig = build_cms_ecdsa_sha256(elf_fsv, leaf_cert, leaf_key, None,
                                     embed_certs=(leaf_cert,))
    verify_cms_openssl(elf_sig, elf_fsv, root_cert, "elf")
    pathlib.Path("prod_elf.p7").write_bytes(elf_sig)

    # 6. rsa_sample.bin: 8192B signed with RSA-2048 via openssl cms
    rsa_data = b"RSADATA\x00" + b"\x33" * (8192 - 8)
    _, rsa_root = merkle_tree_single_level(rsa_data)
    pathlib.Path("rsa_sample.bin").write_bytes(rsa_data)
    rsa_fsv = make_fsv_formatted(8192, rsa_root)
    pathlib.Path("../rsa.fsv").write_bytes(rsa_fsv)
    pathlib.Path("../rsa.pem").write_bytes(rsa_cert.public_bytes(serialization.Encoding.PEM))
    pathlib.Path("../rsa.key").write_bytes(
        rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    )
    subprocess.check_call(
        [
            "openssl", "cms", "-sign", "-binary", "-nocerts", "-noattr", "-md", "sha256",
            "-signer", "../rsa.pem", "-inkey", "../rsa.key", "-in", "../rsa.fsv",
            "-outform", "DER", "-out", "rsa_sample.p7",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    pathlib.Path("../rsa.key").unlink()

    # 7. enp_app.hap: signed ONLY by enp_p256 (enterprise resign CA), OwnerId "8888888888888888888"
    enp_data = b"ENPAPP25" + b"\x61" * (8192 - 8)
    _, enp_root = merkle_tree_single_level(enp_data)
    pathlib.Path("enp_app.hap").write_bytes(enp_data)
    enp_fsv = make_fsv_formatted(8192, enp_root)
    enp_sig = build_cms_ecdsa_sha256(enp_fsv, enp_cert, enp_key, "8888888888888888888",
                                     embed_certs=(enp_cert,))
    verify_cms_openssl(enp_sig, enp_fsv, enp_cert, "enp")
    pathlib.Path("enp_app.p7").write_bytes(enp_sig)

    # 8. blk_app.hap: signed ONLY by blk_p256 (RELEASE_BLOCK_CODE CA; MUST fail -ENOKEY)
    blk_data = b"BLKAPP25" + b"\x71" * (8192 - 8)
    _, blk_root = merkle_tree_single_level(blk_data)
    pathlib.Path("blk_app.hap").write_bytes(blk_data)
    blk_fsv = make_fsv_formatted(8192, blk_root)
    blk_sig = build_cms_ecdsa_sha256(blk_fsv, blk_cert, blk_key, "7777777777777777777",
                                     embed_certs=(blk_cert,))
    verify_cms_openssl(blk_sig, blk_fsv, blk_cert, "blk")
    pathlib.Path("blk_app.p7").write_bytes(blk_sig)

    # 9. multi_atk.hap + multi_atk.p7: adversarial 2-SignerInfo CMS SignedData
    #    SignerInfo #0 = validly signed by trusted leaf_cert->ec384_root (NO OwnerId),
    #    SignerInfo #1 = validly signed by untrusted attacker self-signed cert WITH
    #    OwnerId="FORGED_BY_ATTACKER". Kernel MUST reject signer_count != 1 with -EBADMSG!
    now = datetime.datetime.now(datetime.timezone.utc)
    atk_key = ec.generate_private_key(ec.SECP256R1())
    atk_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-UNTRUSTED-COSIGNER")])
    atk_cert = (
        x509.CertificateBuilder()
        .subject_name(atk_name)
        .issuer_name(atk_name)
        .public_key(atk_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(atk_key.public_key()), critical=False)
        .sign(atk_key, hashes.SHA256())
    )
    multi_data = b"MULTIATK" + b"\x99" * (8192 - 8)
    _, multi_root = merkle_tree_single_level(multi_data)
    pathlib.Path("multi_atk.hap").write_bytes(multi_data)
    multi_fsv = make_fsv_formatted(8192, multi_root)

    def _make_si(content: bytes, scert: x509.Certificate, skey, owner_id: str | None) -> bytes:
        oid_data = der_oid((1, 2, 840, 113549, 1, 7, 1))
        oid_ct = der_oid((1, 2, 840, 113549, 1, 9, 3))
        oid_md = der_oid((1, 2, 840, 113549, 1, 9, 4))
        oid_own = der_oid((1, 3, 6, 1, 4, 1, 2011, 2, 376, 1, 4, 1))
        alg_s256 = der_tlv(0x30, der_oid((2, 16, 840, 1, 101, 3, 4, 2, 1)))
        alg_e256 = der_tlv(0x30, der_oid((1, 2, 840, 10045, 4, 3, 2)))
        attrs = [
            der_tlv(0x30, oid_ct + der_tlv(0x31, oid_data)),
            der_tlv(0x30, oid_md + der_tlv(0x31, der_tlv(0x04, sha256(content)))),
        ]
        if owner_id is not None:
            attrs.append(der_tlv(0x30, oid_own + der_tlv(0x31, der_tlv(0x0C, owner_id.encode("ascii")))))
        sa_set = der_set_of(attrs)
        sig_b = skey.sign(sa_set, ec.ECDSA(hashes.SHA256()))
        sa_imp = b"\xa0" + sa_set[1:]
        sid = der_tlv(0x30, scert.issuer.public_bytes() + der_int(scert.serial_number))
        return der_tlv(0x30, der_int(1) + sid + alg_s256 + sa_imp + alg_e256 + der_tlv(0x04, sig_b))

    oid_data = der_oid((1, 2, 840, 113549, 1, 7, 1))
    oid_sd = der_oid((1, 2, 840, 113549, 1, 7, 2))
    alg_s256 = der_tlv(0x30, der_oid((2, 16, 840, 1, 101, 3, 4, 2, 1)))
    si_trust = _make_si(multi_fsv, leaf_cert, leaf_key, None)
    si_atk = _make_si(multi_fsv, atk_cert, atk_key, "FORGED_BY_ATTACKER")
    certs_blk = der_tlv(
        0xA0,
        leaf_cert.public_bytes(serialization.Encoding.DER)
        + atk_cert.public_bytes(serialization.Encoding.DER),
    )
    multi_sd = der_tlv(
        0x30,
        der_int(1) + der_tlv(0x31, alg_s256) + der_tlv(0x30, oid_data)
        + certs_blk + der_tlv(0x31, si_trust + si_atk),
    )
    pathlib.Path("multi_atk.p7").write_bytes(der_tlv(0x30, oid_sd + der_tlv(0xA0, multi_sd)))

    # 10. dup_chain_p256.der + dup_chain.hap: test metadata-first then DER-second
    #     CODESIGN_ADD_CERT_CHAIN_CMD upgrade bridging into .hmos_code_sign
    dup_key = ec.generate_private_key(ec.SECP256R1())
    dup_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QEMU-HMOS-DUP-CHAIN-P256")])
    dup_cert = (
        x509.CertificateBuilder()
        .subject_name(dup_name)
        .issuer_name(dup_name)
        .public_key(dup_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(dup_key.public_key()), critical=False)
        .sign(dup_key, hashes.SHA256())
    )
    pathlib.Path("dup_chain_p256.der").write_bytes(dup_cert.public_bytes(serialization.Encoding.DER))
    dup_data = b"DUPCHAIN" + b"\x5a" * (8192 - 8)
    _, dup_root = merkle_tree_single_level(dup_data)
    pathlib.Path("dup_chain.hap").write_bytes(dup_data)
    dup_fsv = make_fsv_formatted(8192, dup_root)
    dup_sig = build_cms_ecdsa_sha256(dup_fsv, dup_cert, dup_key, "5765880207854347801",
                                     embed_certs=(dup_cert,))
    verify_cms_openssl(dup_sig, dup_fsv, dup_cert, "dup_chain")
    pathlib.Path("dup_chain.p7").write_bytes(dup_sig)
    print("PROD_FIXTURES_OK")


if __name__ == "__main__":
    main()
