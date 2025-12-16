from __future__ import annotations

import base64, json, os
from pathlib import Path
from typing import Literal, Optional

from cryptography.hazmat.primitives import hashes, hmac, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from config import GCM_NONCE_LEN, CBC_IV_LEN
from logger_setup import log_event

Mode = Literal["gcm", "cbc"]

class CryptoError(Exception): ...
class BadFormat(CryptoError): ...
class IntegrityError(CryptoError): ...

def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def write_container(path_out: Path, header: dict, ciphertext: bytes) -> None:
    path_out.parent.mkdir(parents=True, exist_ok=True)
    path_out.write_bytes(json.dumps(header, ensure_ascii=False).encode("utf-8") + b"\n" + ciphertext)

def read_container(path_in: Path) -> tuple[dict, bytes]:
    raw = path_in.read_bytes()
    if b"\n" not in raw:
        raise BadFormat("Missing header delimiter")
    line, body = raw.split(b"\n", 1)
    try:
        header = json.loads(line.decode("utf-8"))
    except Exception as e:
        raise BadFormat("Invalid JSON header") from e
    return header, body

def encrypt_bytes(plain: bytes, *, mode: Mode, enc_key: bytes, mac_key: bytes, aad: Optional[bytes] = None) -> tuple[dict, bytes]:
    if mode == "gcm":
        nonce = os.urandom(GCM_NONCE_LEN)
        a = AESGCM(enc_key)
        ct_tag = a.encrypt(nonce, plain, aad)
        ciphertext, tag = ct_tag[:-16], ct_tag[-16:]
        header = {
            "mode": "gcm",
            "nonce_b64": _b64e(nonce),
            "tag_b64": _b64e(tag),
            "aad_b64": _b64e(aad) if aad else None,
        }
        return header, ciphertext

    if mode == "cbc":
        iv = os.urandom(CBC_IV_LEN)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plain) + padder.finalize()
        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
        enc = cipher.encryptor()
        ciphertext = enc.update(padded) + enc.finalize()

        h = hmac.HMAC(mac_key, hashes.SHA256())
        h.update(iv + ciphertext)
        if aad:
            h.update(aad)
        tag = h.finalize()

        header = {
            "mode": "cbc",
            "iv_b64": _b64e(iv),
            "hmac_b64": _b64e(tag),
            "aad_b64": _b64e(aad) if aad else None,
        }
        return header, ciphertext

    raise BadFormat(f"Unknown mode: {mode}")

def decrypt_bytes(header: dict, ciphertext: bytes, *, enc_key: bytes, mac_key: bytes) -> bytes:
    mode = header.get("mode")
    aad = None
    if header.get("aad_b64"):
        aad = _b64d(header["aad_b64"])

    if mode == "gcm":
        nonce = _b64d(header["nonce_b64"])
        tag = _b64d(header["tag_b64"])
        a = AESGCM(enc_key)
        try:
            return a.decrypt(nonce, ciphertext + tag, aad)
        except Exception as e:
            raise IntegrityError("GCM authentication failed") from e

    if mode == "cbc":
        iv = _b64d(header["iv_b64"])
        tag = _b64d(header["hmac_b64"])

        h = hmac.HMAC(mac_key, hashes.SHA256())
        h.update(iv + ciphertext)
        if aad:
            h.update(aad)
        try:
            h.verify(tag)
        except Exception as e:
            raise IntegrityError("HMAC verification failed") from e

        cipher = Cipher(algorithms.AES(enc_key), modes.CBC(iv))
        dec = cipher.decryptor()
        padded = dec.update(ciphertext) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        try:
            return unpadder.update(padded) + unpadder.finalize()
        except Exception as e:
            raise BadFormat("Bad padding (corrupted ciphertext)") from e

    raise BadFormat(f"Unknown mode: {mode}")
