"""Build a deterministic, uncompressed Python zip application from this checkout."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo

root = Path(__file__).resolve().parents[1]
out = root / "dist" / "oneclick-drift.pyz"
out.parent.mkdir(exist_ok=True)
files = [root / "LICENSE", root / "oneclick_drift.py"]
with ZipFile(out, "w") as app:
    app.writestr(
        ZipInfo("__main__.py"),
        "from oneclick_drift import main\nraise SystemExit(main())\n",
    )
    for file in files:
        app.writestr(
            ZipInfo(file.relative_to(root).as_posix()),
            file.read_bytes().replace(b"\r\n", b"\n"),
        )
print(out)
