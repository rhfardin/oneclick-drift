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
