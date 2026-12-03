"""Source scan: only cryptography, the standard library, and docvault itself."""
import ast
import re
import sys
from pathlib import Path
import unittest

SRC = Path(__file__).resolve().parent.parent / "docvault"


def sources():
    return {p: p.read_text("utf-8") for p in sorted(SRC.glob("*.py"))}


def imported_modules(text):
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, [alias.name]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                yield "docvault", [a.name for a in node.names]
            else:
                yield node.module, [a.name for a in node.names]


class PrimitiveTests(unittest.TestCase):
    def test_imports_only_cryptography_stdlib_and_self(self):
        for path, text in sources().items():
            for module, _ in imported_modules(text):
                top = module.split(".")[0]
                self.assertTrue(
                    top in ("cryptography", "docvault") or top in sys.stdlib_module_names,
                    f"{path.name} imports {module}",
                )
                self.assertNotEqual(top, "Crypto")
                self.assertNotEqual(top, "random", f"{path.name} uses the random module")

    def test_no_hashlib_key_derivation_or_homemade_cipher(self):
        for path, text in sources().items():
            self.assertNotRegex(text, r"hashlib\.(pbkdf2_hmac|scrypt)", path.name)
            self.assertNotRegex(text, r"\bFernet\b|MODE_ECB|modes\.(ECB|CBC)", path.name)
            # No byte-wise XOR over data (the demo flips one bit of a copy, with ^= 0x01).
            for line in text.splitlines():
                if "^" in line and "^= 0x01" not in line:
                    self.fail(f"{path.name}: XOR found: {line.strip()}")

    def test_aesgcm_and_scrypt_come_from_cryptography_hazmat(self):
        joined = "\n".join(sources().values())
        self.assertIn("AESGCM", joined)
        self.assertIn("Scrypt", joined)
        for path, text in sources().items():
            for module, names in imported_modules(text):
                if "AESGCM" in names or "Scrypt" in names:
                    self.assertTrue(module.startswith("cryptography.hazmat."), f"{path.name}: {module}")
        self.assertTrue(re.search(r"from cryptography\.hazmat\.primitives\.ciphers\.aead import AESGCM", joined))
        self.assertTrue(re.search(r"from cryptography\.hazmat\.primitives\.kdf\.scrypt import Scrypt", joined))
