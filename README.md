# family-document-vault

[![ci](https://github.com/andrew-myers-collab/family-document-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/andrew-myers-collab/family-document-vault/actions/workflows/ci.yml)

> **WARNING**
> - **There is no recovery if you lose the passphrase.** No reset, no back door, no "forgot passphrase". Write it on paper and keep the paper apart from the vault.
> - This tool is an aid, not a security audit. It makes no compliance claim and no claim to resist any named attacker.
> - Keep the original papers. The vault holds copies of scans only.

## Problem

Families who must leave home fast need copies of IDs, insurance papers, deeds, and medical papers. A loose folder of scans on a USB stick is a risk if the stick is lost. `docvault` keeps the scans in an offline, encrypted folder that a passphrase protects, and prints an evacuation checklist of what is present, missing, or about to expire.

## Quick start (30 seconds)

```sh
python -m pip install -r requirements.txt     # cryptography only
python -m docvault demo                       # full demo in a temp folder; exits 1 on purpose
```

Real use (the tool asks for the passphrase; `init` and `passwd` ask twice):

```sh
python -m docvault init family.vault
python -m docvault add family.vault passport.pdf --category identity --expires 2031-05-01
python -m docvault list family.vault
python -m docvault checklist family.vault
python -m docvault get family.vault 12615dbd --out passport.pdf
python -m docvault export-all family.vault --out restored/
```

Commands: `init DIR [--force-weak]`, `add DIR FILE [--category C] [--expires YYYY-MM-DD] [--note TEXT]`, `list DIR [--category C] [--format text|json]`, `get DIR ID --out PATH [--overwrite]`, `export-all DIR --out OUTDIR`, `remove DIR ID`, `passwd DIR`, `verify DIR`, `checklist DIR [--today YYYY-MM-DD] [--window 90]`, `sample --out DIR`, `demo`.
An `ID` can be the full 32-character ID or a unique prefix of 8 or more characters.
Categories: `identity`, `insurance`, `property`, `medical`, `financial`, `legal`, `other`.

The passphrase comes from a `getpass` prompt or from `--passphrase-file FILE` (first line; the line end is not part of it). `passwd` also takes `--new-passphrase-file`. The tool never takes a passphrase as an argument or from an environment variable.

Exit codes: `0` ok; `1` `verify` found a problem, or `checklist` found a missing or expired item; `2` usage, path, or format error; `3` crypto failure (wrong passphrase or tampered data). Errors go to stderr as `VLTnnn: <text>`.

| Code | Meaning |
|---|---|
| VLT001 | passphrase empty or below the length policy |
| VLT002 | a vault already exists in this folder |
| VLT003 | no vault in this folder |
| VLT004 | output file exists; use `--overwrite` |
| VLT005 | the two typed passphrases differ |
| VLT006 | no single file matches this ID |
| VLT007 | cannot read the passphrase file |
| VLT008 | input file missing or file system error |
| VLT009 | usage error (bad argument, bad date) |
| VLT010 | tampered or wrong data (object or index), exit 3 |
| VLT011 | wrong passphrase or damaged `vault.json`, exit 3 |
| VLT012 | scrypt parameters in `vault.json` out of range, exit 3 |
| VLT013 | unsupported vault format |
| VLT020 | orphan object (no index entry) |
| VLT021 | index entry with no object |
| VLT022 | SHA-256 of the plaintext differs from the index |
| VLT023 | size differs from the index |
| VLT030 | file larger than 100 MB |

## Sample output (real)

Output of `python -m docvault demo` (the temp path is shortened to `<temp>`; IDs are random on each run):

```text
vault location: <temp>\docvault-demo-jmbkmhvd\family.vault

$ docvault sample
wrote 8 synthetic files

$ docvault init
created vault in <temp>\docvault-demo-jmbkmhvd\family.vault
added 8 files

$ docvault list
ID        CATEGORY        SIZE  EXPIRES     NAME
12615dbd  identity         100  2031-05-01  passport-page.txt
70307918  insurance        131  2027-01-31  insurance-card.png
9ce9745a  property          95  -           deed-summary.txt
de1abaad  medical           99  -           medication-list.txt
f4a38e50  financial        104  -           bank-contacts.txt
38900cd4  insurance        116  2026-03-20  insurance-policy-2.txt
bcfc695b  identity          79  2025-12-31  old-id-card.txt
37fc0f12  other        3145728  -           large-scan.bin
8 files

$ docvault remove <deed>  (to show a missing category)
removed 9ce9745a232de2c964bf328b22b8581f

$ docvault checklist --today 2026-03-01 --window 90
CHK001 MISSING property
CHK002 EXPIRED identity old-id-card.txt (expired 2025-12-31, 60 days ago)
CHK003 EXPIRING insurance insurance-policy-2.txt (expires 2026-03-20, in 19 days)
3 findings (today 2026-03-01, window 90 days)
checklist exit code 1

$ docvault get <passport>
wrote 100 bytes to <temp>\docvault-demo-jmbkmhvd\restored-passport.txt
bytes equal: yes

$ tamper: flip one byte of one object in a COPY of the vault, then get
VLT010: object 12615dbd9e902a666dcba859ba7f10a6 is tampered or wrong
exit code 3

$ docvault verify  (clean vault)
0 problems

temp folder removed
exit code 1
```

## What is encrypted and what is not

Encrypted: the document contents, and the index with every file name, category, date, size, SHA-256, and note.

Not hidden: the number of files (one object file each), the approximate size of each file (ciphertext is plaintext size + 28 bytes), file times on disk, and the scrypt parameters and salt in `vault.json`. Object file names are 32 random hex characters and tell nothing about the document.

Vault folder:

```text
family.vault/
  vault.json          plain JSON, no secrets: format, vault_id, kdf, n, r, p, salt, wrapped_key
  index.enc           nonce12 + ciphertext + tag16 of the JSON index
  objects/<id>.bin    nonce12 + ciphertext + tag16 of one document
```

## The primitives

All cryptography comes from the [`cryptography`](https://cryptography.io) package. The project writes no cipher, mode, padding, KDF, MAC, or random generator of its own.

- **KDF: scrypt** (`cryptography.hazmat.primitives.kdf.scrypt.Scrypt`, RFC 7914). `n = 2**17` (131072), `r = 8`, `p = 1`, 16-byte random salt, 32-byte output. The passphrase is NFKC-normalized and UTF-8 encoded first. The parameters are stored in `vault.json`; on open, `n` above `2**20` or `r`/`p` above 16 is refused (VLT012) before any derivation. `N=2^17, r=8, p=1` is one minimum configuration that the OWASP Password Storage Cheat Sheet lists.
- **AEAD: AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`). 256-bit keys, a fresh 12-byte nonce from `os.urandom(12)` for every encryption, 16-byte tag. Random 96-bit nonces stay far below the NIST SP 800-38D limit of 2^32 encryptions per key at this scale.
- **Data key**: `AESGCM.generate_key(bit_length=256)`, made once at `init`.
- **Integrity record**: `hashlib.sha256` of each plaintext, kept in the encrypted index for `verify`. It is not used to derive any key.

## Passphrase policy

`init` and `passwd` need at least 12 characters and either 3 distinct words or 16 characters. Otherwise they stop with VLT001. `--force-weak` skips the length policy (an empty passphrase is always refused). Do not use `--force-weak` for real papers. Passing the policy does not make a passphrase strong; a long phrase of random words is a better choice.

## Evacuation guide

1. Create the vault and add the scans. Run `checklist` and fill the gaps.
2. Copy the whole vault folder to a USB stick and to a second place (for example a cloud drive). Copy the folder; do not copy single files.
3. Write the passphrase on paper. Keep the paper apart from the USB stick.
4. Once a year: run `verify`, run `checklist`, and test a restore with `get` or `export-all` on a different computer.
5. When you need the papers: run `export-all` to a folder you control. Delete the restored copies when you are done.

The required categories in `checklist` (`identity`, `insurance`, `property`, `medical`, `financial`) are only an example. Each family decides its own list (see `docvault/checklist.py`).

## Design notes

- **Envelope key.** A random data key encrypts the index and every object. The scrypt-derived key-encryption key (KEK) only wraps the data key. `passwd` derives a new KEK with a new salt and re-wraps the same data key, so no object changes.
- **AAD binding.** The wrapped key uses AAD `fdv1|key|<vault_id>`, the index uses `fdv1|idx|<vault_id>`, and each object uses `fdv1|obj|<vault_id>|<file_id>`. A swapped, renamed, or copied object, or an object from another vault, fails to decrypt.
- **One error for two causes.** A failed unwrap gives VLT011 "wrong passphrase or damaged vault.json", because the tool cannot tell which. Error text never holds a passphrase, a key, or a document name; problem lines name file IDs only.
- **Atomic writes.** `vault.json`, `index.enc`, and each object are written to `<name>.tmp`, flushed, then moved into place with `os.replace`. `add` writes the object first and the index second, so a crash can leave an orphan (VLT020), not a lost document.
- **No plaintext temp files.** `get` and `export-all` write plaintext only to the `--out` path you give. `get` refuses to overwrite a file unless `--overwrite` is set.
- **No network.** The tool makes no network call.

## Tests

```sh
python -m unittest discover -s tests -t .
```

41 tests: round trip, wrong secrets, nine tamper cases, nonce and key checks, a source scan of the imports and primitives, `verify`, `checklist`, and CLI exit codes. The tests use `n = 2**10` through the Python API so they run fast; one test checks that the CLI constant stays `2**17`.

## Limits

- Python cannot wipe keys or plaintext from memory.
- No secure delete: `remove` deletes the file normally, and the tool does not wipe the source scans you added.
- 100 MB per file; the whole file is read into memory.
- No rotation of the data key. `passwd` changes only the passphrase; anyone who once had the data key keeps access to old copies.
- File count and approximate file sizes are visible.
- No GUI, no OCR, no cloud sync, no sharing between users, no key files.

All data is synthetic. "Pat Sample", "Acme Demo Bank", "Acme Demo Mutual", and every `DEMO-` number are made up.

## License

MIT. See [LICENSE](LICENSE).
