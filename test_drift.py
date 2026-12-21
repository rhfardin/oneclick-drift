import unittest
from io import BytesIO
from pathlib import Path

from oneclick_drift import LIMIT, compare, headers


def sample(name):
    return (Path(__file__).parent / "examples" / f"{name}.eml").read_bytes()


draft = sample("draft")
signed = (
    b"DKIM-Signature: h=From:List-Unsubscribe:List-Unsubscribe-Post; b=placeholder\n"
    + draft
)


class Drift(unittest.TestCase):
    def test_same(self):
        self.assertFalse(compare(draft, signed)["review"])

    def test_changes(self):
        result = compare(draft, sample("received"))
        self.assertEqual(result["changed"], ["host", "path", "query"])
        self.assertTrue(result["after"]["joint_h_declaration"])
        for token in ["example.test", "sample", "redirect", "remove@", "placeholder"]:
            self.assertNotIn(token, str(result))

    def test_split_signatures(self):
        split = (
            b"DKIM-Signature: h=list-unsubscribe\nDKIM-Signature: h=list-unsubscribe-post\n"
            + draft
        )
        self.assertTrue(compare(draft, split)["review"])

    def test_duplicate_h(self):
        self.assertTrue(
            compare(draft, signed.replace(b"; b=", b"; h=To; b="))["review"]
        )

    def test_duplicate(self):
        self.assertIn(
            "duplicate_list-unsubscribe",
            compare(draft, b"List-Unsubscribe: <https://x.test>\n" + signed)["after"][
                "errors"
            ],
        )

    def test_bad_port_and_scheme(self):
        for prefix in [
            b"https://x:99999",
            b"https://x:no",
            b"http://x",
            b"https://me@x",
            b"https://[",
            b"https://x\n y",
            b"https://x#bad",
            b"https://x/%ZZ",
        ]:
            self.assertFalse(
                compare(draft, signed.replace(b"https://mail.example.test", prefix))[
                    "compared"
                ]
            )

    def test_mailto(self):
        self.assertEqual(
            compare(draft, signed.replace(b"remove@", b"leave@"))["changed"], ["mailto"]
        )

    def test_missing_post(self):
        self.assertTrue(
            compare(draft, signed.replace(b"List-Unsubscribe-Post:", b"X-Ignore:"))[
                "review"
            ]
        )

    def test_invalid_post(self):
        self.assertTrue(
            compare(draft, signed.replace(b"One-Click", b"Click"))["review"]
        )

    def test_body_ignored(self):
        self.assertEqual(headers(BytesIO(b"A: b\r\n\r\n" + b"x" * LIMIT)), b"A: b\r\n")
        with self.assertRaises(ValueError):
            headers(BytesIO(b"x" * (LIMIT + 1)))

    def test_query_order(self):
        self.assertEqual(
            compare(draft, signed.replace(b"t=sample", b"t=second"))["changed"],
            ["query"],
        )

    def test_query_counts_hide_keys_and_values(self):
        for query, added, removed, order in [
            (b"t=new", 0, 0, True),
            (b"secret=t", 1, 1, False),
            (b"t=one&t=two", 1, 0, False),
        ]:
            report = compare(draft, signed.replace(b"t=sample", query))
            info = report["query_detail"]
            self.assertEqual(
                (info["keys_added"], info["keys_removed"], info["same_key_sequence"]),
                (added, removed, order),
            )
            self.assertNotIn("secret", str(report))

    def test_controls(self):
        for char in [b"\r", b"\x00", b"\x7f"]:
            r = compare(draft, signed.replace(b"From:", b"X: " + char + b"\nFrom:"))
            self.assertTrue(r["review"])

    def test_bad_routes(self):
        for invalid in [
            b"host:0",
            b"a..test",
            b"x" * 64 + b".test",
            b"a-.",
            b"ex%20ample",
        ]:
            self.assertFalse(
                compare(draft, signed.replace(b"mail.example.test", invalid))[
                    "compared"
                ]
            )

    def test_invalid_middle_capture(self):
        from oneclick_drift import trace

        r = trace([draft, b"", signed])
        self.assertTrue(r["review"])
        self.assertFalse(any(h["compared"] for h in r["hops"]))

    def test_no_network(self):
        from unittest.mock import patch

        with (
            patch("socket.getaddrinfo", side_effect=AssertionError),
            patch("socket.socket", side_effect=AssertionError),
        ):
            self.assertFalse(compare(draft, signed)["review"])

    def test_fragment(self):
        self.assertFalse(
            compare(draft, signed.replace(b"t=sample", b"t=sample#x"))["compared"]
        )

    def test_explicit_port(self):
        self.assertEqual(
            compare(
                draft, signed.replace(b"mail.example.test", b"mail.example.test:443")
            )["changed"],
            ["port"],
        )

    def test_same_raw_header_lf_crlf(self):
        self.assertFalse(compare(draft, signed.replace(b"\n", b"\r\n"))["review"])
