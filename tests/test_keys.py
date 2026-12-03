import json

from cryptography.exceptions import InvalidTag

from docvault import crypto
from docvault.vault import Vault, VaultError
from tests.helpers import PASS, VaultTestCase


class NonceAndKeyTests(VaultTestCase):
    def test_nonces_differ_across_50_encryptions(self):
        key = crypto.new_data_key()
        blobs = [crypto.seal(key, b"same data", b"aad") for _ in range(50)]
        self.assertEqual(len({b[:12] for b in blobs}), 50)
        self.assertEqual(len(set(blobs)), 50)

    def test_two_vaults_have_different_salt_and_key(self):
        va = self.make_vault(vdir=self.tmp / "a.vault")
        vb = self.make_vault(vdir=self.tmp / "b.vault")
        self.assertNotEqual(va.meta["salt"], vb.meta["salt"])
        self.assertNotEqual(va._key, vb._key)
        fid = vb.add(self.write("b.txt", b"vault B data"))
        blob = vb.object_path(fid).read_bytes()
        aad = b"fdv1|obj|" + vb.vault_id.encode() + b"|" + fid.encode()
        with self.assertRaises(InvalidTag):
            crypto.unseal(va._key, blob, aad)

    def test_passwd_keeps_objects_byte_identical(self):
        v = self.make_vault()
        fid = v.add(self.write("x.txt", b"keep me"))
        before = v.object_path(fid).read_bytes()
        index_before = (self.vdir / "index.enc").read_bytes()
        salt_before = v.meta["salt"]
        v.change_passphrase("a brand new passphrase for tests")
        self.assertEqual(v.object_path(fid).read_bytes(), before)
        self.assertEqual((self.vdir / "index.enc").read_bytes(), index_before)
        meta = json.loads((self.vdir / "vault.json").read_text("utf-8"))
        self.assertNotEqual(meta["salt"], salt_before)
        self.assertFalse((self.vdir / "vault.json.tmp").exists())
        self.assertEqual(Vault.open(self.vdir, "a brand new passphrase for tests").read(fid), b"keep me")

    def test_old_passphrase_fails_after_passwd(self):
        v = self.make_vault()
        v.change_passphrase("a brand new passphrase for tests")
        with self.assertRaises(VaultError) as ctx:
            Vault.open(self.vdir, PASS)
        self.assertEqual(ctx.exception.code, "VLT011")
