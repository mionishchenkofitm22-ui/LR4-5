from __future__ import annotations

import base64, json, os, time, secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from config import PBKDF2_ITERATIONS_DEFAULT, PBKDF2_KEY_LEN, MAX_USES_DEFAULT, ROTATE_AFTER_DAYS_DEFAULT
from logger_setup import log_event

KEYSTORE_PATH = Path("keys/keystore.json")

class KeyManagerError(Exception): ...
class KeyNotFound(KeyManagerError): ...
class PolicyError(KeyManagerError): ...

def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")

def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))

def _now() -> int:
    return int(time.time())

@dataclass
class KeyRecord:
    label: str
    version: int
    key_id: str
    salt: bytes
    iterations: int
    key_len: int
    created_at: int
    uses: int
    max_uses: int
    rotate_after_days: int

class KeyManager:
    def __init__(self, path: Path = KEYSTORE_PATH):
        self.path = path

    def _load(self) -> dict:
        if not self.path.exists():
            return {"labels": {}}
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.path)
        try:
            os.chmod(self.path, 0o600)
        except Exception:
            pass

    def _make_key_id(self) -> str:
        # compact random id for logs/containers (not secret)
        return secrets.token_hex(8)

    def create(self, label: str,
               iterations: int = PBKDF2_ITERATIONS_DEFAULT,
               key_len: int = PBKDF2_KEY_LEN,
               max_uses: int = MAX_USES_DEFAULT,
               rotate_after_days: int = ROTATE_AFTER_DAYS_DEFAULT) -> KeyRecord:
        data = self._load()
        labels = data.setdefault("labels", {})
        entry = labels.setdefault(label, {"versions": []})
        version = len(entry["versions"]) + 1

        salt = os.urandom(16)
        key_id = self._make_key_id()
        rec = {
            "version": version,
            "key_id": key_id,
            "salt_b64": _b64e(salt),
            "iterations": int(iterations),
            "key_len": int(key_len),
            "created_at": _now(),
            "uses": 0,
            "max_uses": int(max_uses),
            "rotate_after_days": int(rotate_after_days),
        }
        entry["versions"].append(rec)
        self._save(data)
        log_event("key_created", label=label, version=version, key_id=key_id, iterations=iterations, key_len=key_len)
        return self._to_record(label, rec)

    def rotate(self, label: str, **kwargs) -> KeyRecord:
        # create new version for same label
        return self.create(label, **kwargs)

    def list(self) -> list[KeyRecord]:
        data = self._load()
        out: list[KeyRecord] = []
        for label, entry in data.get("labels", {}).items():
            for rec in entry.get("versions", []):
                out.append(self._to_record(label, rec))
        out.sort(key=lambda r: (r.label, r.version))
        return out

    def get(self, label: str, version: Optional[int] = None) -> KeyRecord:
        data = self._load()
        labels = data.get("labels", {})
        if label not in labels or not labels[label].get("versions"):
            raise KeyNotFound(f"Label not found: {label}")
        versions = labels[label]["versions"]
        rec = None
        if version is None:
            rec = versions[-1]
        else:
            for v in versions:
                if int(v["version"]) == int(version):
                    rec = v
                    break
        if not rec:
            raise KeyNotFound(f"Version not found: {label} v{version}")
        return self._to_record(label, rec)

    def bump_use(self, label: str, version: int) -> None:
        data = self._load()
        rec = None
        for v in data["labels"][label]["versions"]:
            if int(v["version"]) == int(version):
                rec = v
                break
        if not rec:
            return
        rec["uses"] = int(rec.get("uses", 0)) + 1
        self._save(data)

    def enforce_policy(self, rec: KeyRecord) -> None:
        # Soft policy: warn via exception if limits exceeded
        age_days = (_now() - rec.created_at) / 86400.0
        if rec.uses >= rec.max_uses:
            raise PolicyError(f"Key use limit exceeded for {rec.label} v{rec.version} (uses={rec.uses}, max={rec.max_uses}). Rotate key.")
        if age_days >= rec.rotate_after_days:
            raise PolicyError(f"Key age exceeded for {rec.label} v{rec.version} (age_days={age_days:.1f}, limit={rec.rotate_after_days}). Rotate key.")

    def derive_key_material(self, rec: KeyRecord, passphrase: str) -> tuple[bytes, bytes]:
        # derive 64 bytes and split: enc_key (32) + mac_key (32)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=64,
            salt=rec.salt,
            iterations=rec.iterations,
        )
        okm = kdf.derive(passphrase.encode("utf-8"))
        return okm[:32], okm[32:]

    def _to_record(self, label: str, d: dict) -> KeyRecord:
        return KeyRecord(
            label=label,
            version=int(d["version"]),
            key_id=str(d["key_id"]),
            salt=_b64d(d["salt_b64"]),
            iterations=int(d["iterations"]),
            key_len=int(d.get("key_len", PBKDF2_KEY_LEN)),
            created_at=int(d["created_at"]),
            uses=int(d.get("uses", 0)),
            max_uses=int(d.get("max_uses", MAX_USES_DEFAULT)),
            rotate_after_days=int(d.get("rotate_after_days", ROTATE_AFTER_DAYS_DEFAULT)),
        )
