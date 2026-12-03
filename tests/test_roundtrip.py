import os

from tests.helpers import VaultTestCase


class RoundTripTests(VaultTestCase):
    def roundtrip(self, name, data):
        v = self.make_vault()
        fid = v.add(self.write(name, data), category="identity")
        out = self.tmp / "out.bin"
        v.get(fid, out)
        self.assertEqual(out.read_bytes(), data)
        return v, fid

    def test_add_then_get_equals_source(self):
        self.roundtrip("passport.txt", b"SYNTHETIC passport DEMO-0001\n")

    def test_empty_file(self):
        v, fid = self.roundtrip("empty.txt", b"")
        self.assertEqual(v.find(fid)["size"], 0)

    def test_three_mb_file(self):
        self.roundtrip("big.bin", os.urandom(3 * 1024 * 1024))

    def test_unicode_file_name(self):
        name = "päss-ünïcöde-文件.txt"
        v, fid = self.roundtrip(name, b"unicode name")
        self.assertEqual(v.find(fid)["name"], name)

    def test_two_files(self):
        v = self.make_vault()
        a = v.add(self.write("a.txt", b"first"), category="medical")
        b = v.add(self.write("b.txt", b"second"), category="financial")
        self.assertNotEqual(a, b)
        self.assertEqual(v.read(a), b"first")
        self.assertEqual(v.read(b), b"second")
        self.assertEqual(len(v.entries()), 2)

    def test_export_all_collision_names(self):
        v = self.make_vault()
        for i, sub in enumerate(("x", "y", "z")):
            path = self.tmp / sub / "card.txt"
            path.parent.mkdir()
            path.write_bytes(f"card {i}".encode())
            v.add(path)
        written = v.export_all(self.tmp / "export")
        names = sorted(p.name for _, p in written)
        self.assertEqual(names, ["card-2.txt", "card-3.txt", "card.txt"])
        self.assertEqual((self.tmp / "export" / "card.txt").read_bytes(), b"card 0")
        self.assertEqual((self.tmp / "export" / "card-3.txt").read_bytes(), b"card 2")
