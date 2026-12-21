"""A deterministic large synthetic case for CI. Run from the project root."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import oneclick_drift as drift


def capture(i):
    base = f"List-Unsubscribe: <https://mail.example.test/out?key={i}>\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\nDKIM-Signature: h=list-unsubscribe:list-unsubscribe-post\n".encode()
    return base + b"X: " + b"a" * (drift.LIMIT - 4 - len(base)) + b"\n"


r = drift.trace([capture(i) for i in range(32)])
assert r["review"] and all(h["changed"] == ["query"] for h in r["hops"])
assert len(r["hops"]) == 31
assert "example.test" not in str(r)
print("32 captures of 256 KiB each, 31 query rewrites detected")
