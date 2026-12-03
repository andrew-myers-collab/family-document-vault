"""Nine tamper cases. Each must exit 3 (or give its listed VLT code) and leak no document name."""
import base64
import json
import os

from tests.helpers import SECRET_NAME, VaultTestCase

OTHER_NAME = "secret-deed-of-pat.txt"


class TamperTests(VaultTestCase):
    def setUp(self):
        super().setUp()
        v = self.make_vault()
        self.a = v.add(self.write(SECRET_NAME, b"PASSPORT DEMO-0001"), category="identity")
        self.b = v.add(self.write(OTHER_NAME, b"DEED DEMO-0003"), category="property")
        self.objects = self.vdir / "objects"

    def obj(self, fid):
        return self.objects / f"{fid}.bin"

    def assert_fails(self, result, vlt, exit_code=3):
        code, out, err = result
        self.assertEqual(code, exit_code)
        self.assertIn(vlt, err)
        for name in (SECRET_NAME, OTHER_NAME, "secret-"):
            self.assertNotIn(name, err)
            self.assertNotIn(name, out)

    def get_a(self):
        return self.cli("get", self.a, "--out", self.tmp / "out.txt")

    def edit_meta(self, change):
        path = self.vdir / "vault.json"
        meta = json.loads(path.read_text("utf-8"))
        change(meta)
        path.write_text(json.dumps(meta), "utf-8")

    def test_flip_one_byte_in_object(self):
        data = bytearray(self.obj(self.a).read_bytes())
        data[20] ^= 0x01
        self.obj(self.a).write_bytes(bytes(data))
        self.assert_fails(self.get_a(), "VLT010")
        self.assertFalse((self.tmp / "out.txt").exists())

    def test_truncate_object(self):
        data = self.obj(self.a).read_bytes()
        self.obj(self.a).write_bytes(data[:-5])
        self.assert_fails(self.get_a(), "VLT010")
        self.obj(self.a).write_bytes(data[:5])
        self.assert_fails(self.get_a(), "VLT010")

    def test_flip_byte_in_index(self):
        path = self.vdir / "index.enc"
        data = bytearray(path.read_bytes())
        data[15] ^= 0x80
        path.write_bytes(bytes(data))
        self.assert_fails(self.cli("list"), "VLT010")

    def test_swap_two_object_files(self):
        pa, pb = self.obj(self.a), self.obj(self.b)
        tmp = pa.with_name("swap.tmp")
        os.replace(pa, tmp)
        os.replace(pb, pa)
        os.replace(tmp, pb)
        self.assert_fails(self.get_a(), "VLT010")
        self.assert_fails(self.cli("get", self.b, "--out", self.tmp / "b.txt"), "VLT010")

    def test_rename_object_to_another_id(self):
        os.replace(self.obj(self.a), self.obj(self.b))
        self.assert_fails(self.cli("get", self.b, "--out", self.tmp / "b.txt"), "VLT010")

    def test_edit_salt(self):
        self.edit_meta(lambda m: m.update(salt=base64.b64encode(os.urandom(16)).decode()))
        self.assert_fails(self.cli("list"), "VLT011")

    def test_edit_n_to_bad_value(self):
        for bad in (2**21, 1000, 0, "131072"):
            self.edit_meta(lambda m: m.update(n=bad))
            self.assert_fails(self.cli("list"), "VLT012")

    def test_remove_wrapped_key(self):
        self.edit_meta(lambda m: m.pop("wrapped_key"))
        self.assert_fails(self.cli("list"), "VLT011")

    def test_delete_object(self):
        self.obj(self.a).unlink()
        self.assert_fails(self.get_a(), "VLT021")
        code, out, err = self.cli("verify")
        self.assertEqual(code, 1)
        self.assertIn(f"VLT021: index entry {self.a} has no object", out)
        self.assertNotIn(SECRET_NAME, out + err)
