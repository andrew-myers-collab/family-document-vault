"""The vault: an envelope-encrypted folder of documents with an encrypted index."""
import base64
import binascii
import hashlib
import json
import os
import re
import unicodedata
from datetime import date
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import crypto

FORMAT = 1
CLI_SCRYPT_N = 2**17  # the CLI always uses this; tests pass a smaller n through the API
SCRYPT_R = 8
SCRYPT_P = 1
MAX_N = 2**20
MAX_RP = 16
MAX_FILE_BYTES = 100 * 1024 * 1024
CATEGORIES = ("identity", "insurance", "property", "medical", "financial", "legal", "other")

_HEX32 = re.compile(r"[0-9a-f]{32}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class VaultError(Exception):
    """An error with a VLT code and a process exit code."""

    def __init__(self, code: str, text: str, exit_code: int = 2):
        super().__init__(f"{code}: {text}")
        self.code = code
        self.text = text
        self.exit_code = exit_code


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text) -> bytes:
    if not isinstance(text, str):
        raise ValueError("not a string")
    return base64.b64decode(text.encode("ascii"), validate=True)


def _aad_key(vault_id: str) -> bytes:
    return b"fdv1|key|" + vault_id.encode("ascii")


def _aad_idx(vault_id: str) -> bytes:
    return b"fdv1|idx|" + vault_id.encode("ascii")


def _aad_obj(vault_id: str, file_id: str) -> bytes:
    return b"fdv1|obj|" + vault_id.encode("ascii") + b"|" + file_id.encode("ascii")


def atomic_write(path: Path, data: bytes) -> None:
    """Write to path + '.tmp', flush to disk, then os.replace over the target."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def parse_date(text: str) -> date:
    """Parse a strict YYYY-MM-DD date or raise VLT009."""
    try:
        if not _DATE.fullmatch(text):
            raise ValueError
        return date.fromisoformat(text)
    except (TypeError, ValueError):
        raise VaultError("VLT009", "date must be YYYY-MM-DD") from None


def check_passphrase(passphrase: str, force_weak: bool = False) -> None:
    """Apply the length policy. This is a minimum, not a strength claim."""
    if not passphrase:
        raise VaultError("VLT001", "the passphrase is empty")
    norm = unicodedata.normalize("NFKC", passphrase)
    ok = len(norm) >= 12 and (len(set(norm.split())) >= 3 or len(norm) >= 16)
    if not ok and not force_weak:
        raise VaultError(
            "VLT001",
            "passphrase too short: use at least 12 characters and 3 distinct words, "
            "or at least 16 characters",
        )


def check_kdf_params(n, r, p) -> None:
    """Reject scrypt parameters that are wrong or too costly, before any derivation."""
    def is_int(x):
        return isinstance(x, int) and not isinstance(x, bool)

    if not (is_int(n) and is_int(r) and is_int(p)):
        raise VaultError("VLT012", "bad KDF parameters in vault.json", 3)
    if n < 2 or n > MAX_N or (n & (n - 1)) != 0 or not 1 <= r <= MAX_RP or not 1 <= p <= MAX_RP:
        raise VaultError("VLT012", "bad KDF parameters in vault.json", 3)


class Vault:
    """An open vault. It holds the data key in memory until the object is dropped."""

    def __init__(self, root: Path, meta: dict, key: bytes, index: dict):
        self.root = Path(root)
        self.meta = meta
        self._key = key
        self.index = index

    # ---- paths -----------------------------------------------------------
    @property
    def vault_id(self) -> str:
        return self.meta["vault_id"]

    @property
    def objects_dir(self) -> Path:
        return self.root / "objects"

    def object_path(self, file_id: str) -> Path:
        return self.objects_dir / f"{file_id}.bin"

    # ---- create and open -------------------------------------------------
    @classmethod
    def create(cls, root, passphrase: str, n: int = CLI_SCRYPT_N, force_weak: bool = False) -> "Vault":
        root = Path(root)
        if (root / "vault.json").exists():
            raise VaultError("VLT002", "a vault already exists in this folder")
        check_passphrase(passphrase, force_weak)
        check_kdf_params(n, SCRYPT_R, SCRYPT_P)
        root.mkdir(parents=True, exist_ok=True)
        (root / "objects").mkdir(exist_ok=True)
        vault_id = os.urandom(16).hex()
        salt = os.urandom(crypto.SALT_LEN)
        key = crypto.new_data_key()
        kek = crypto.derive_kek(passphrase, salt, n, SCRYPT_R, SCRYPT_P)
        meta = {
            "format": FORMAT,
            "vault_id": vault_id,
            "kdf": "scrypt",
            "n": n,
            "r": SCRYPT_R,
            "p": SCRYPT_P,
            "salt": _b64(salt),
            "wrapped_key": _b64(crypto.seal(kek, key, _aad_key(vault_id))),
        }
        vault = cls(root, meta, key, {"entries": []})
        vault.save_index()
        vault._save_meta()  # vault.json last: its presence marks a complete vault
        return vault

    @classmethod
    def open(cls, root, passphrase: str) -> "Vault":
        root = Path(root)
        path = root / "vault.json"
        if not path.is_file():
            raise VaultError("VLT003", "no vault found in this folder")
        if not passphrase:
            raise VaultError("VLT001", "the passphrase is empty")
        try:
            meta = json.loads(path.read_text("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise VaultError("VLT011", "cannot open the vault: wrong passphrase or damaged vault.json", 3) from None
        if not isinstance(meta, dict) or meta.get("format") != FORMAT or meta.get("kdf") != "scrypt":
            raise VaultError("VLT013", "unsupported vault format")
        check_kdf_params(meta.get("n"), meta.get("r"), meta.get("p"))
        try:
            vault_id = meta["vault_id"]
            if not isinstance(vault_id, str) or not _HEX32.fullmatch(vault_id):
                raise ValueError
            salt = _unb64(meta["salt"])
            wrapped = _unb64(meta["wrapped_key"])
            if len(salt) != crypto.SALT_LEN:
                raise ValueError
            kek = crypto.derive_kek(passphrase, salt, meta["n"], meta["r"], meta["p"])
            key = crypto.unseal(kek, wrapped, _aad_key(vault_id))
            if len(key) != crypto.KEY_LEN:
                raise ValueError
        except (KeyError, ValueError, binascii.Error, InvalidTag):
            # One message for both causes: the tool cannot tell them apart.
            raise VaultError("VLT011", "cannot open the vault: wrong passphrase or damaged vault.json", 3) from None
        vault = cls(root, meta, key, {"entries": []})
        vault.index = vault._load_index()
        return vault

    # ---- index -----------------------------------------------------------
    def _load_index(self) -> dict:
        try:
            blob = (self.root / "index.enc").read_bytes()
            index = json.loads(crypto.unseal(self._key, blob, _aad_idx(self.vault_id)).decode("utf-8"))
            if not isinstance(index, dict) or not isinstance(index.get("entries"), list):
                raise ValueError
            return index
        except (OSError, ValueError, InvalidTag):
            raise VaultError("VLT010", "the index is missing, tampered, or wrong", 3) from None

    def save_index(self) -> None:
        data = json.dumps(self.index, ensure_ascii=False, sort_keys=True).encode("utf-8")
        atomic_write(self.root / "index.enc", crypto.seal(self._key, data, _aad_idx(self.vault_id)))

    def _save_meta(self) -> None:
        atomic_write(self.root / "vault.json", (json.dumps(self.meta, indent=2) + "\n").encode("utf-8"))

    def entries(self, category: str | None = None) -> list:
        return [e for e in self.index["entries"] if category is None or e["category"] == category]

    def find(self, file_id: str) -> dict:
        """Find an entry by full ID or by a unique prefix of 8 or more characters."""
        hits = [e for e in self.index["entries"] if e["id"] == file_id]
        if not hits and len(file_id) >= 8:
            hits = [e for e in self.index["entries"] if e["id"].startswith(file_id)]
        if len(hits) != 1:
            raise VaultError("VLT006", "no single file matches this ID")
        return hits[0]

    # ---- documents -------------------------------------------------------
    def add(self, path, category: str = "other", expires: str | None = None, note: str = "") -> str:
        path = Path(path)
        if category not in CATEGORIES:
            raise VaultError("VLT009", "category must be one of: " + ", ".join(CATEGORIES))
        if expires is not None:
            expires = parse_date(expires).isoformat()
        if not path.is_file():
            raise VaultError("VLT008", "the input file does not exist")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise VaultError("VLT030", "the file is larger than 100 MB")
        data = path.read_bytes()
        file_id = os.urandom(16).hex()
        # Object first, then the index: a crash leaves an orphan, never a dangling entry.
        atomic_write(self.object_path(file_id), crypto.seal(self._key, data, _aad_obj(self.vault_id, file_id)))
        self.index["entries"].append({
            "id": file_id,
            "name": path.name,
            "category": category,
            "added": date.today().isoformat(),
            "expires": expires,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "note": note or "",
        })
        self.save_index()
        return file_id

    def read(self, file_id: str) -> bytes:
        """Decrypt one document and check its SHA-256 against the index."""
        entry = self.find(file_id)
        try:
            blob = self.object_path(entry["id"]).read_bytes()
        except FileNotFoundError:
            raise VaultError("VLT021", f"object {entry['id']} is missing", 3) from None
        try:
            data = crypto.unseal(self._key, blob, _aad_obj(self.vault_id, entry["id"]))
        except InvalidTag:
            raise VaultError("VLT010", f"object {entry['id']} is tampered or wrong", 3) from None
        if hashlib.sha256(data).hexdigest() != entry["sha256"]:
            raise VaultError("VLT022", f"object {entry['id']} does not match its stored SHA-256", 3)
        return data

    def get(self, file_id: str, out, overwrite: bool = False) -> int:
        data = self.read(file_id)
        try:
            # Write straight to the user's path: no temp copy of plaintext.
            with open(out, "wb" if overwrite else "xb") as f:
                f.write(data)
        except FileExistsError:
            raise VaultError("VLT004", "the output file exists; use --overwrite") from None
        return len(data)

    def export_all(self, outdir) -> list:
        """Decrypt every document to outdir/<name>; collisions get -2, -3, ..."""
        outdir = Path(outdir)
        outdir.mkdir(parents=True, exist_ok=True)
        written = []
        for entry in self.index["entries"]:
            data = self.read(entry["id"])
            name = Path(entry["name"]).name or "unnamed"
            if name in (".", ".."):
                name = "unnamed"
            stem, suffix = Path(name).stem, Path(name).suffix
            target, k = outdir / name, 1
            while True:
                try:
                    with open(target, "xb") as f:
                        f.write(data)
                    break
                except FileExistsError:
                    k += 1
                    target = outdir / f"{stem}-{k}{suffix}"
            written.append((entry["id"], target))
        return written

    def remove(self, file_id: str) -> str:
        entry = self.find(file_id)
        self.index["entries"].remove(entry)
        self.save_index()
        try:
            self.object_path(entry["id"]).unlink()
        except FileNotFoundError:
            pass
        return entry["id"]

    def change_passphrase(self, new_passphrase: str, force_weak: bool = False) -> None:
        """Re-wrap the same data key under a new KEK with a new salt. Objects stay unchanged."""
        check_passphrase(new_passphrase, force_weak)
        salt = os.urandom(crypto.SALT_LEN)
        n, r, p = self.meta["n"], self.meta["r"], self.meta["p"]
        kek = crypto.derive_kek(new_passphrase, salt, n, r, p)
        self.meta["salt"] = _b64(salt)
        self.meta["wrapped_key"] = _b64(crypto.seal(kek, self._key, _aad_key(self.vault_id)))
        self._save_meta()

    def verify(self) -> list:
        """Return (code, text) problems. Texts carry file IDs only, never names."""
        problems = []
        ids = set()
        for entry in self.index["entries"]:
            fid = entry["id"]
            ids.add(fid)
            try:
                blob = self.object_path(fid).read_bytes()
            except FileNotFoundError:
                problems.append(("VLT021", f"index entry {fid} has no object"))
                continue
            try:
                data = crypto.unseal(self._key, blob, _aad_obj(self.vault_id, fid))
            except InvalidTag:
                problems.append(("VLT010", f"object {fid} is tampered or wrong"))
                continue
            if len(data) != entry["size"]:
                problems.append(("VLT023", f"object {fid} size differs from the index"))
            if hashlib.sha256(data).hexdigest() != entry["sha256"]:
                problems.append(("VLT022", f"object {fid} SHA-256 differs from the index"))
        if self.objects_dir.is_dir():
            for obj in sorted(self.objects_dir.glob("*.bin")):
                if obj.stem not in ids:
                    problems.append(("VLT020", f"orphan object {obj.stem} has no index entry"))
        return problems
