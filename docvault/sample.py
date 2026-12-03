"""Write 8 synthetic scans for the fake person "Pat Sample". No real data."""
import json
import os
import struct
import zlib
from pathlib import Path

PERSON = "Pat Sample"

TEXT_DOCS = [
    ("passport-page.txt", "identity", "2031-05-01",
     "SYNTHETIC PASSPORT PAGE\nName: Pat Sample\nNumber: DEMO-0001\nCountry: Exampleland\nExpires: 2031-05-01\n"),
    ("deed-summary.txt", "property", None,
     "SYNTHETIC DEED SUMMARY\nOwner: Pat Sample\nParcel: DEMO-0003\nAddress: 1 Example Lane, Sampletown\n"),
    ("medication-list.txt", "medical", None,
     "SYNTHETIC MEDICATION LIST\nPatient: Pat Sample\nRecord: DEMO-0004\n- Example tablet 10 mg, once a day\n"),
    ("bank-contacts.txt", "financial", None,
     "SYNTHETIC BANK CONTACT SHEET\nHolder: Pat Sample\nBank: Acme Demo Bank\nAccount: DEMO-0005\nPhone: 555-0100\n"),
    ("insurance-policy-2.txt", "insurance", "2026-03-20",
     "SYNTHETIC HOME INSURANCE POLICY\nInsured: Pat Sample\nPolicy: DEMO-0006\nInsurer: Acme Demo Mutual\nExpires: 2026-03-20\n"),
    ("old-id-card.txt", "identity", "2025-12-31",
     "SYNTHETIC ID CARD (OLD)\nName: Pat Sample\nNumber: DEMO-0007\nExpires: 2025-12-31\n"),
]


def tiny_png(width: int = 16, height: int = 10) -> bytes:
    """Build a small grayscale PNG from bytes (stdlib zlib + struct only)."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    rows = b"".join(b"\x00" + bytes((x * 16 + y * 8) % 256 for x in range(width)) for y in range(height))
    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def write_sample(out) -> list:
    """Write the scans and manifest.json; return the manifest entries."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name, category, expires, text in TEXT_DOCS:
        (out / name).write_bytes(text.encode("utf-8"))
        manifest.append({"file": name, "category": category, "expires": expires, "note": "synthetic"})
    (out / "insurance-card.png").write_bytes(tiny_png())
    manifest.insert(1, {"file": "insurance-card.png", "category": "insurance", "expires": "2027-01-31", "note": "synthetic"})
    # 3 MB of random bytes stands in for a large scan.
    (out / "large-scan.bin").write_bytes(os.urandom(3 * 1024 * 1024))
    manifest.append({"file": "large-scan.bin", "category": "other", "expires": None, "note": "synthetic 3 MB"})
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", "utf-8")
    return manifest
