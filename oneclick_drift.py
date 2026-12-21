"""Check for structural drift in one-click unsubscribe headers without opening URLs."""

import argparse
import json
import re
import sys
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path
from urllib.parse import urlsplit

LIST = "list-unsubscribe"
POST = "list-unsubscribe-post"
LIMIT = 256 * 1024


def headers(stream):
    buf = bytearray()
    while True:
        line = stream.readline(LIMIT + 1)
        if not line or line in (b"\n", b"\r\n"):
            break
        buf.extend(line)
        if len(buf) > LIMIT:
            raise ValueError("Header block exceeds 256 KiB")
    return bytes(buf)


def covers(signature):
    # Only inspect the declaration of which fields were signed.
    values = []
    for part in signature.split(";"):
        tag, sep, val = part.partition("=")
        if tag.strip() == "h" and sep:
            values.append([s.strip().lower() for s in val.split(":")])
    return len(values) == 1 and all(k in values[0] for k in (LIST, POST))


def endpoints(value):
    if not re.fullmatch(r"<[^<>\s]+>(?:[ \t]*,[ \t]*<[^<>\s]+>)*", value):
        raise ValueError("Invalid list syntax")
    urls = re.findall(r"<([^<>]+)>", value)
    https = []
    mail = []
    order = []
    for raw in urls:
        if (
            not raw.isascii()
            or re.search(r'[\x00-\x20\x7f\\"]|%(?![0-9a-fA-F]{2})', raw)
            or "#" in raw
        ):
            raise ValueError("Unsafe characters")
        u = urlsplit(raw)
        order.append(u.scheme)
        if (
            u.scheme == "https"
            and u.hostname
            and u.username is None
            and not u.netloc.endswith(":")
        ):
            if not re.fullmatch(r"[a-z0-9.-]+", u.hostname) or any(
                not s or s.startswith("-") or s.endswith("-") or len(s) > 63
                for s in u.hostname.split(".")
            ):
                raise ValueError("Invalid hostname")
            https.append((u.hostname, u.port, u.path, u.query, "?" in raw))
        elif (
            u.scheme == "mailto"
            and not u.netloc
            and re.fullmatch(r"[^@]+@[^@]+", u.path)
        ):
            mail.append(raw)
        else:
            raise ValueError("Unsupported URI")
    if len(https) != 1:
        raise ValueError("Expected one HTTPS endpoint")
    host, port, path, query, marker = https[0]
    return {
        "host": host,
        "port": port,
        "path": path,
        "query": (marker, query),
        "mailto": mail,
        "scheme_order": order,
    }


def inspect(data, require_coverage):
    if len(data) > LIMIT:
        raise ValueError("Header block exceeds 256 KiB")
    msg = BytesHeaderParser(policy=policy.default).parsebytes(data)
    errors = []
    if msg.defects:
        errors.append("malformed_headers")
    fields = {}
    for key, value in msg.raw_items():
        fields.setdefault(key.lower(), []).append(
            re.sub(r"\r?\n[ \t]+", " ", value).strip(" \t")
        )
    for key in (LIST, POST):
        if len(fields.get(key, [])) != 1:
            errors.append(("missing_" if key not in fields else "duplicate_") + key)
    endpoint = None
    if len(fields.get(LIST, [])) == 1:
        try:
            endpoint = endpoints(fields[LIST][0])
        except ValueError:
            errors.append("invalid_unsubscribe_uris")
    if (
        len(fields.get(POST, [])) == 1
        and fields[POST][0].lower() != "list-unsubscribe=one-click"
    ):
        errors.append("invalid_one_click_value")
    covered = any(covers(s) for s in fields.get("dkim-signature", []))
    if require_coverage and not covered:
        errors.append("missing_joint_h_declaration")
    return {"errors": errors, "joint_h_declaration": covered}, endpoint


def compare(before, after):
    draft, a = inspect(before, False)
    received, b = inspect(after, True)
    changes = [key for key in a if a[key] != b[key]] if a and b else []
    return {
        "before": draft,
        "after": received,
        "compared": bool(a and b),
        "changed": changes,
        "review": bool(changes or draft["errors"] or received["errors"]),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("before", type=Path)
    p.add_argument("after", type=Path)
    a = p.parse_args()
    try:
        with a.before.open("rb") as b, a.after.open("rb") as c:
            result = compare(headers(b), headers(c))
    except (OSError, ValueError):
        p.error("Could not read header blocks. Limit is 256 KiB per message.")
    print(json.dumps(result, indent=2))
    return int(result["review"])


if __name__ == "__main__":
    sys.exit(main())
