import json

from docvault import cli
from tests.helpers import SECRET_NAME, VaultTestCase, run_cli


class CliTests(VaultTestCase):
    def test_exit_codes_0_2_3(self):
        self.make_vault()
        self.assertEqual(self.cli("list")[0], 0)
        code, _, err = run_cli("list", self.tmp / "nowhere", "--passphrase-file", self.pfile)
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("VLT003: "))
        code, _, err = run_cli("frobnicate")
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("VLT009: "))
        bad = self.tmp / "bad.txt"
        bad.write_text("not the right passphrase at all", "utf-8")
        self.assertEqual(run_cli("list", self.vdir, "--passphrase-file", bad)[0], 3)

    def test_passphrase_file_works(self):
        self.make_vault()
        src = self.write(SECRET_NAME, b"DEMO-0001")
        code, out, _ = self.cli("add", src, "--category", "identity", "--expires", "2030-01-01")
        self.assertEqual(code, 0)
        fid = out.strip()
        self.assertRegex(fid, r"^[0-9a-f]{32}$")
        code, out, _ = self.cli("list", "--format", "json")
        self.assertEqual(json.loads(out)[0]["name"], SECRET_NAME)
        # A trailing newline in the file is not part of the passphrase.
        self.pfile.write_bytes(self.pfile.read_bytes() + b"\r\n")
        self.assertEqual(self.cli("list")[0], 0)

    def test_get_refuses_overwrite_without_flag(self):
        v = self.make_vault()
        fid = v.add(self.write("a.txt", b"new data"))
        out = self.tmp / "exists.txt"
        out.write_bytes(b"old data")
        code, _, err = self.cli("get", fid, "--out", out)
        self.assertEqual(code, 2)
        self.assertIn("VLT004", err)
        self.assertEqual(out.read_bytes(), b"old data")
        self.assertEqual(self.cli("get", fid, "--out", out, "--overwrite")[0], 0)
        self.assertEqual(out.read_bytes(), b"new data")

    def test_cli_scrypt_constant_and_init(self):
        self.assertEqual(cli.SCRYPT_N, 2**17)
        code, _, _ = run_cli("init", self.vdir, "--passphrase-file", self.pfile)
        self.assertEqual(code, 0)
        meta = json.loads((self.vdir / "vault.json").read_text("utf-8"))
        self.assertEqual((meta["kdf"], meta["n"], meta["r"], meta["p"]), ("scrypt", 131072, 8, 1))
        self.assertEqual(sorted(meta), ["format", "kdf", "n", "p", "r", "salt", "vault_id", "wrapped_key"])
        # init refuses an existing vault
        code, _, err = run_cli("init", self.vdir, "--passphrase-file", self.pfile)
        self.assertEqual(code, 2)
        self.assertIn("VLT002", err)

    def test_weak_passphrase_refused_unless_forced(self):
        weak = self.tmp / "weak.txt"
        weak.write_text("short pass", "utf-8")
        code, _, err = run_cli("init", self.vdir, "--passphrase-file", weak)
        self.assertEqual(code, 2)
        self.assertIn("VLT001", err)
        self.assertNotIn("short pass", err)
        self.assertFalse((self.vdir / "vault.json").exists())

    def test_remove_and_export_all(self):
        v = self.make_vault()
        a = v.add(self.write("a.txt", b"A"))
        v.add(self.write("b.txt", b"B"))
        code, out, _ = self.cli("remove", a[:8])
        self.assertEqual((code, out.strip()), (0, f"removed {a}"))
        self.assertFalse((self.vdir / "objects" / f"{a}.bin").exists())
        code, out, _ = self.cli("export-all", "--out", self.tmp / "exp")
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in (self.tmp / "exp").iterdir()), ["b.txt"])
