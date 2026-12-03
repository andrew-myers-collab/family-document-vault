"""Command line: python -m docvault <command>."""
import argparse
import contextlib
import getpass
import io
import json
import shutil
import sys
import tempfile
from datetime import date
from pathlib import Path

from .checklist import run_checklist
from .sample import write_sample
from .vault import CATEGORIES, CLI_SCRYPT_N, Vault, VaultError, parse_date

SCRYPT_N = CLI_SCRYPT_N
DEMO_PASSPHRASE_FILE = Path(__file__).resolve().parent.parent / "sample" / "demo-passphrase.txt"


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise VaultError("VLT009", f"usage: {message}")


def _read_passphrase_file(path) -> str:
    try:
        text = Path(path).read_text("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise VaultError("VLT007", "cannot read the passphrase file") from None
    lines = text.splitlines()
    return lines[0] if lines else ""


def _passphrase(args, confirm: bool = False, prompt: str = "Passphrase: ") -> str:
    if args.passphrase_file:
        return _read_passphrase_file(args.passphrase_file)
    first = getpass.getpass(prompt)
    if confirm and getpass.getpass("Repeat passphrase: ") != first:
        raise VaultError("VLT005", "the two passphrases are not the same")
    return first


def _open(args) -> Vault:
    return Vault.open(args.dir, _passphrase(args))


def cmd_init(args):
    Vault.create(args.dir, _passphrase(args, confirm=True), n=SCRYPT_N, force_weak=args.force_weak)
    print(f"created vault in {args.dir}")
    return 0


def cmd_add(args):
    print(_open(args).add(args.file, category=args.category, expires=args.expires, note=args.note))
    return 0


def cmd_list(args):
    entries = _open(args).entries(args.category)
    if args.format == "json":
        print(json.dumps(entries, indent=2, ensure_ascii=False))
        return 0
    print(f"{'ID':<8}  {'CATEGORY':<9}  {'SIZE':>9}  {'EXPIRES':<10}  NAME")
    for e in entries:
        print(f"{e['id'][:8]:<8}  {e['category']:<9}  {e['size']:>9}  {e['expires'] or '-':<10}  {e['name']}")
    print(f"{len(entries)} files")
    return 0


def cmd_get(args):
    size = _open(args).get(args.id, args.out, overwrite=args.overwrite)
    print(f"wrote {size} bytes to {args.out}")
    return 0


def cmd_export_all(args):
    written = _open(args).export_all(args.out)
    for file_id, target in written:
        print(f"{file_id[:8]}  {target}")
    print(f"exported {len(written)} files")
    return 0


def cmd_remove(args):
    print(f"removed {_open(args).remove(args.id)}")
    return 0


def cmd_passwd(args):
    vault = Vault.open(args.dir, _passphrase(args, prompt="Current passphrase: "))
    if args.new_passphrase_file:
        new = _read_passphrase_file(args.new_passphrase_file)
    else:
        new = getpass.getpass("New passphrase: ")
        if getpass.getpass("Repeat new passphrase: ") != new:
            raise VaultError("VLT005", "the two passphrases are not the same")
    vault.change_passphrase(new, force_weak=args.force_weak)
    print("passphrase changed")
    return 0


def cmd_verify(args):
    problems = _open(args).verify()
    for code, text in problems:
        print(f"{code}: {text}")
    print(f"{len(problems)} problems")
    return 1 if problems else 0


def cmd_checklist(args):
    today = parse_date(args.today) if args.today else date.today()
    if args.window < 0:
        raise VaultError("VLT009", "window must be 0 or more days")
    findings = run_checklist(_open(args).entries(), today, args.window)
    for _, line in findings:
        print(line)
    print(f"{len(findings)} findings (today {today.isoformat()}, window {args.window} days)")
    return 1 if any(code in ("CHK001", "CHK002") for code, _ in findings) else 0


def cmd_sample(args):
    manifest = write_sample(args.out)
    print(f"wrote {len(manifest)} synthetic files to {args.out}")
    return 0


def _quiet(argv):
    """Run a command and drop its stdout; errors still go to stderr."""
    with contextlib.redirect_stdout(io.StringIO()):
        return main(argv)


def cmd_demo(args):
    pf = str(DEMO_PASSPHRASE_FILE)
    if not DEMO_PASSPHRASE_FILE.is_file():
        raise VaultError("VLT007", "cannot find sample/demo-passphrase.txt; run the demo from the repository")
    tmp = Path(tempfile.mkdtemp(prefix="docvault-demo-"))
    try:
        scans, vdir = tmp / "scans", tmp / "family.vault"
        print(f"vault location: {vdir}")
        print("\n$ docvault sample")
        manifest = write_sample(scans)
        print(f"wrote {len(manifest)} synthetic files")
        print("\n$ docvault init")
        main(["init", str(vdir), "--passphrase-file", pf])
        ids = {}
        for m in manifest:
            argv = ["add", str(vdir), str(scans / m["file"]), "--category", m["category"], "--passphrase-file", pf]
            if m["expires"]:
                argv += ["--expires", m["expires"]]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                if main(argv) != 0:
                    raise VaultError("VLT008", "demo add failed")
            ids[m["file"]] = out.getvalue().strip()
        print(f"added {len(ids)} files")
        print("\n$ docvault list")
        main(["list", str(vdir), "--passphrase-file", pf])
        print("\n$ docvault remove <deed>  (to show a missing category)")
        main(["remove", str(vdir), ids["deed-summary.txt"], "--passphrase-file", pf])
        print("\n$ docvault checklist --today 2026-03-01 --window 90")
        checklist_code = main(["checklist", str(vdir), "--today", "2026-03-01", "--window", "90", "--passphrase-file", pf])
        print(f"checklist exit code {checklist_code}")
        print("\n$ docvault get <passport>")
        out_file = tmp / "restored-passport.txt"
        main(["get", str(vdir), ids["passport-page.txt"], "--out", str(out_file), "--passphrase-file", pf])
        same = out_file.read_bytes() == (scans / "passport-page.txt").read_bytes()
        print(f"bytes equal: {'yes' if same else 'no'}")
        print("\n$ tamper: flip one byte of one object in a COPY of the vault, then get")
        copy = tmp / "tampered.vault"
        shutil.copytree(vdir, copy)
        obj = copy / "objects" / f"{ids['passport-page.txt']}.bin"
        data = bytearray(obj.read_bytes())
        data[len(data) // 2] ^= 0x01
        obj.write_bytes(bytes(data))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = _quiet(["get", str(copy), ids["passport-page.txt"], "--out", str(tmp / "never.txt"), "--passphrase-file", pf])
        print(err.getvalue().strip())
        print(f"exit code {code}")
        print("\n$ docvault verify  (clean vault)")
        main(["verify", str(vdir), "--passphrase-file", pf])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\ntemp folder removed")
    print(f"exit code {checklist_code}")
    return checklist_code


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="docvault", description="Offline encrypted family document vault.")
    sub = parser.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def vault_cmd(name, func, help_text):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("dir", help="vault folder")
        p.add_argument("--passphrase-file", help="read the passphrase from the first line of this file")
        p.set_defaults(func=func)
        return p

    p = vault_cmd("init", cmd_init, "create a new vault")
    p.add_argument("--force-weak", action="store_true", help="accept a short passphrase (not advised)")
    p = vault_cmd("add", cmd_add, "encrypt and add one file")
    p.add_argument("file")
    p.add_argument("--category", default="other", choices=CATEGORIES)
    p.add_argument("--expires", help="YYYY-MM-DD")
    p.add_argument("--note", default="")
    p = vault_cmd("list", cmd_list, "list documents")
    p.add_argument("--category", choices=CATEGORIES)
    p.add_argument("--format", choices=("text", "json"), default="text")
    p = vault_cmd("get", cmd_get, "decrypt one document")
    p.add_argument("id")
    p.add_argument("--out", required=True)
    p.add_argument("--overwrite", action="store_true")
    p = vault_cmd("export-all", cmd_export_all, "decrypt all documents to a folder")
    p.add_argument("--out", required=True)
    p = vault_cmd("remove", cmd_remove, "delete one document")
    p.add_argument("id")
    p = vault_cmd("passwd", cmd_passwd, "change the passphrase")
    p.add_argument("--new-passphrase-file", help="read the new passphrase from this file")
    p.add_argument("--force-weak", action="store_true")
    vault_cmd("verify", cmd_verify, "decrypt and check every object")
    p = vault_cmd("checklist", cmd_checklist, "print the evacuation checklist")
    p.add_argument("--today", help="YYYY-MM-DD (default: today)")
    p.add_argument("--window", type=int, default=90, help="days ahead for EXPIRING (default 90)")
    p = sub.add_parser("sample", help="write synthetic scans")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_sample)
    p = sub.add_parser("demo", help="run the full demo in a temp folder")
    p.set_defaults(func=cmd_demo)
    return parser


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        args = build_parser().parse_args(argv)
        return args.func(args)
    except VaultError as e:
        print(f"{e.code}: {e.text}", file=sys.stderr)
        return e.exit_code
    except OSError as e:
        # strerror only: never echo a document name from the vault.
        print(f"VLT008: file system error: {e.strerror or type(e).__name__}", file=sys.stderr)
        return 2
