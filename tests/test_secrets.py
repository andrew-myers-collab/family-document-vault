import unicodedata

from docvault.vault import Vault, VaultError
from tests.helpers import FAST_N, PASS, SECRET_NAME, VaultTestCase, run_cli


class WrongSecretTests(VaultTestCase):
    def setUp(self):
        super().setUp()
        v = self.make_vault()
        v.add(self.write(SECRET_NAME, b"DEMO-0001"), category="identity")
        self.bad = self.tmp / "bad.txt"
        self.bad.write_text("wrong but long enough passphrase here", "utf-8")

    def test_wrong_passphrase_exits_3(self):
        code, out, err = run_cli("list", self.vdir, "--passphrase-file", self.bad)
        self.assertEqual(code, 3)
        self.assertEqual(out, "")

    def test_unwrap_failure_is_vlt011(self):
        with self.assertRaises(VaultError) as ctx:
            Vault.open(self.vdir, "wrong but long enough passphrase here")
        self.assertEqual(ctx.exception.code, "VLT011")
        self.assertEqual(ctx.exception.exit_code, 3)

    def test_no_passphrase_leak_in_stderr(self):
        code, out, err = run_cli("list", self.vdir, "--passphrase-file", self.bad)
        self.assertTrue(err.startswith("VLT011: "))
        for secret in ("wrong but long", PASS, SECRET_NAME):
            self.assertNotIn(secret, err)
            self.assertNotIn(secret, out)

    def test_empty_passphrase_refused(self):
        with self.assertRaises(VaultError) as ctx:
            Vault.create(self.tmp / "e.vault", "", n=FAST_N, force_weak=True)
        self.assertEqual(ctx.exception.code, "VLT001")
        empty = self.tmp / "empty.txt"
        empty.write_text("", "utf-8")
        code, _, err = run_cli("list", self.vdir, "--passphrase-file", empty)
        self.assertEqual(code, 2)
        self.assertIn("VLT001", err)

    def test_unicode_passphrase_nfc_and_nfd_open_same_vault(self):
        phrase = "café crème brûlée naïve"
        nfc = unicodedata.normalize("NFC", phrase)
        nfd = unicodedata.normalize("NFD", phrase)
        self.assertNotEqual(nfc, nfd)
        v = Vault.create(self.tmp / "u.vault", nfc, n=FAST_N)
        fid = v.add(self.write("u.txt", b"unicode"))
        self.assertEqual(Vault.open(self.tmp / "u.vault", nfd).read(fid), b"unicode")
