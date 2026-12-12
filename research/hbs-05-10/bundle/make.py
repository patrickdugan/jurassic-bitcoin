"""Deterministic source/receipt archive. Only selected public files are included."""

from pathlib import Path
import hashlib, zipfile, sys, io

root = Path(__file__).resolve().parents[1]
base = root.parents[1]
research = root.parent


def inputs():
    yield from (
        root / f
        for f in [
            ".gitignore",
            "Bounds.lean",
            "README.md",
            "PAPER.md",
            "pins.json",
            "bundle/make.py",
        ]
    )
    for f in (
        "batch frontier gym leases live recovery replay restricted settlement test_gym variants"
    ).split():
        yield root / (f + ".py")
    for f in ("study.py", "joint.json", "direct.py", "direct.json"):
        yield root / "joint" / f
    for f in (
        "batch-timing batches core-timing core frontier historical leases live recovery restricted samples timing variants wrapper"
    ).split():
        yield root / "results" / (f + ".json")
    yield root / "results/axioms.txt"
    yield research / "utxo-hbs-04/compact_cached.py"
    for f in ["cached_signer", "compact_frontier", "parameter_probe"]:
        yield research / "utxo-hbs-03" / (f + ".py")


def pack():
    buf = io.BytesIO()
    files = {
        p.relative_to(base).as_posix(): p.read_bytes().replace(b"\r\n", b"\n")
        for p in inputs()
    }
    manifest = "".join(
        hashlib.sha256(data).hexdigest() + "  " + k + "\n"
        for k, data in sorted(files.items())
    )
    files["SHA256SUMS"] = manifest.encode()
    with zipfile.ZipFile(buf, "w") as z:
        for k, v in sorted(files.items()):
            info = zipfile.ZipInfo(k)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            z.writestr(info, v)
    return buf.getvalue()


if __name__ == "__main__":
    blob = pack()
    file = root / "bundle/hbs-05-10.zip"
    if "--write" in sys.argv:
        file.write_bytes(blob)
    else:
        assert file.read_bytes() == blob
    with zipfile.ZipFile(file) as z:
        assert z.testzip() is None
        for line in z.read("SHA256SUMS").decode().splitlines():
            sha, k = line.split("  ")
            assert sha == hashlib.sha256(z.read(k)).hexdigest()
    print(len(blob), hashlib.sha256(blob).hexdigest())
