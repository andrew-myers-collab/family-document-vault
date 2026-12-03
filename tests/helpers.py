"""Shared test helpers. Tests use n=2**10 through the API so they run fast."""
import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path

from docvault.cli import main
from docvault.vault import Vault

FAST_N = 2**10
PASS = "test only orange cedar whistle nine"
SECRET_NAME = "secret-passport-of-pat.txt"


def run_cli(*argv):
    """Run the CLI in-process; return (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([str(a) for a in argv])
    return code, out.getvalue(), err.getvalue()


class VaultTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="docvault-test-"))
        self.vdir = self.tmp / "v.vault"
        self.pfile = self.tmp / "pass.txt"
        self.pfile.write_text(PASS, "utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def make_vault(self, passphrase=PASS, vdir=None):
        return Vault.create(vdir or self.vdir, passphrase, n=FAST_N)

    def write(self, name, data: bytes) -> Path:
        path = self.tmp / "src" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def cli(self, cmd, *rest):
        return run_cli(cmd, self.vdir, *rest, "--passphrase-file", self.pfile)
