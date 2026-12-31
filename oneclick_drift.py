"""Check for structural drift in one-click unsubscribe headers without opening URLs."""

import argparse
import json
import re
import sys
from collections import Counter
from email import policy
from email.parser import BytesHeaderParser
from pathlib import Path
from urllib.parse import urlsplit

__version__ = "0.3.0"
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


def valid_host(name):
    return bool(
        name
        and len(name) <= 253
        and all(
            re.fullmatch(r"(?!-)[a-z0-9-]{1,63}(?<!-)", label)
            for label in name.split(".")
        )
    )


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
            or re.search(r'[\x00-\x20\x7f\\"{}|^`\[\]]|%(?![0-9a-fA-F]{2})', raw)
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
            if not valid_host(u.hostname) or u.port == 0:
                raise ValueError("Invalid hostname")
            https.append((u.hostname, u.port, u.path, u.query, "?" in raw))
        elif (
            u.scheme == "mailto"
            and not u.netloc
            and re.fullmatch(r"[a-zA-Z0-9.!$%&'*+/=?^_`{|}~-]+@[^@]+", u.path)
            and valid_host(u.path.partition("@")[2].lower())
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
    if msg.defects or re.search(
        rb"\r(?!\n)|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]",
        data.partition(b"\r\n\r\n")[0].partition(b"\n\n")[0],
    ):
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


def difference(a, b):
    changes = [key for key in a if a[key] != b[key]] if a and b else []
    info = {"compared": bool(a and b), "changed": changes}
    if "query" in changes:
        # Keep raw parameter names private, including keys without an equals sign.
        def keys(endpoint):
            query = endpoint["query"][1]
            return (
                [item.partition("=")[0] for item in query.split("&")] if query else []
            )

        old, new = keys(a), keys(b)
        info["query_detail"] = {
            "keys_added": sum((Counter(new) - Counter(old)).values()),
            "keys_removed": sum((Counter(old) - Counter(new)).values()),
            "same_key_sequence": old == new,
            "marker_changed": a["query"][0] != b["query"][0],
        }
    return info


def trace(messages, expected_hosts=(), *, hop_hosts=()):
    """Return positions and categories only. Positions are one-based."""
    if not 1 <= len(messages) <= 32:
        raise ValueError("Use 1 to 32 messages")
    allowed = {h.lower() for h in expected_hosts}
    permitted = {h.lower() for h in hop_hosts}
    if not all(valid_host(h) for h in allowed | permitted):
        raise ValueError("Invalid host policy")
    captures = []
    endpoints_seen = []
    hops = []
    first = None
    for i, message in enumerate(messages, 1):
        final = i == len(messages)
        status, endpoint = inspect(message, final)
        if permitted and endpoint and endpoint["host"] not in permitted:
            status["errors"].append("unexpected_hop_host")
        if final and allowed and endpoint and endpoint["host"] not in allowed:
            status["errors"].append("unexpected_final_host")
        if i > 1:
            hop = difference(endpoints_seen[-1], endpoint)
            hop.update({"from": i - 1, "to": i})
            hops.append(hop)
            if hop["changed"] and first is None:
                first = i
        captures.append(status)
        endpoints_seen.append(endpoint)
    overall = (
        difference(endpoints_seen[0], endpoints_seen[-1])
        if hops
        else {"changed": [], "compared": False}
    )
    return {
        "schema_version": 1,
        **overall,
        "before": captures[0] if hops else None,
        "after": captures[-1],
        "captures": captures,
        "hops": hops,
        "first_change_at": first,
        "review": first is not None or any(c["errors"] for c in captures),
    }


def compare(before, after):
    return trace([before, after])


def describe(report):
    yield "REVIEW" if report["review"] else "PASS"
    for i, capture in enumerate(report["captures"], 1):
        declaration = "present" if capture["joint_h_declaration"] else "absent"
        yield f"capture {i}  joint h= {declaration}  " + (
            ", ".join(capture["errors"]) or "no structural errors"
        )
    for hop in report["hops"]:
        details = ", ".join(hop["changed"]) or (
            "unchanged" if hop["compared"] else "inconclusive"
        )
        yield f"{hop['from']} -> {hop['to']}  {details}"
        if "query_detail" in hop:
            q = hop["query_detail"]
            yield f"  query keys added {q['keys_added']}, removed {q['keys_removed']}, same order {q['same_key_sequence']}"


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument(
        "captures", nargs="*", type=Path, help="Raw EML files in delivery order"
    )
    p.add_argument("--version", action="version", version=__version__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", type=Path, help="Check just the final message")
    mode.add_argument(
        "--demo", action="store_true", help="Check a synthetic draft and final capture"
    )
    p.add_argument(
        "--expect-host",
        action="append",
        default=[],
        help="Allowed final HTTPS hostname, repeatable",
    )
    p.add_argument("--format", choices=("text", "json"), default="json")
    p.add_argument(
        "--allow-hop-host",
        action="append",
        default=[],
        help="Allowed hostname at every stage, repeatable",
    )
    a = p.parse_args(argv)
    if (a.check or a.demo) and a.captures:
        p.error("Do not mix modes")
    if a.demo:
        draft = b"List-Unsubscribe: <https://mail.example.test/leave?t=demo>\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\n"
        messages = [
            draft,
            b"DKIM-Signature: h=List-Unsubscribe:List-Unsubscribe-Post; b=placeholder\n"
            + draft,
        ]
    else:
        if not a.check and not 2 <= len(a.captures) <= 32:
            p.error("Use 2 to 32 captures or --check FILE")
        messages = []
        for i, path in enumerate([a.check] if a.check else a.captures, 1):
            try:
                with path.open("rb") as stream:
                    messages.append(headers(stream))
            except (OSError, ValueError):
                p.error(
                    f"Cannot read capture {i}. Limit is 256 KiB of headers per message."
                )
    try:
        report = trace(messages, a.expect_host, hop_hosts=a.allow_hop_host)
    except ValueError:
        p.error("Invalid hostname policy or capture")
    print(
        json.dumps(report, indent=2)
        if a.format == "json"
        else "\n".join(describe(report))
    )
    return int(report["review"])


if __name__ == "__main__":
    sys.exit(main())
