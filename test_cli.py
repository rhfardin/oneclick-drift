"""Exercise the real entry point with a working directory outside the checkout."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import oneclick_drift as tool

ROOT = Path(__file__).resolve().parent
SAMPLES = ROOT / "examples"


class Command(unittest.TestCase):
    def test_hop_policy(self):
        r = json.loads(
            self.run_cli(1, "--demo", "--allow-hop-host", "other.example.org")
        )
        self.assertTrue(
            all("unexpected_hop_host" in c["errors"] for c in r["captures"])
        )
        self.assertNotIn("example.org", str(r))
        self.run_cli(
            0,
            "--demo",
            "--allow-hop-host",
            "MAIL.EXAMPLE.TEST",
            "--allow-hop-host",
            "a.org",
        )

    def test_reject_hop_wildcards(self):
        self.run_cli(2, "--demo", "--allow-hop-host", "*.example.org")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name)
        self.out = self.cwd / "output"

    def run_cli(self, code, *args):
        r = subprocess.run(
            [sys.executable, str(ROOT / "oneclick_drift.py"), *args],
            cwd=self.cwd,
            capture_output=True,
            timeout=20,
        )
        self.assertEqual(r.returncode, code, r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)
        if code == 2:
            self.assertFalse(r.stdout)
            return r.stderr.decode()
        self.assertFalse(r.stderr)
        return r.stdout.decode()

    def test_version(self):
        self.assertEqual(self.run_cli(0, "--version").strip(), tool.__version__)
        self.assertIn(
            f'version = "{tool.__version__}"', (ROOT / "pyproject.toml").read_text()
        )

    def test_demo_is_offline_and_creates_nothing(self):
        result = json.loads(self.run_cli(0, "--demo"))
        self.assertFalse(result["review"])
        self.assertEqual(result["schema_version"], 1)
        self.assertFalse(list(self.cwd.iterdir()))

    def test_empty_command(self):
        self.run_cli(2)

    def test_conflicting_modes(self):
        self.run_cli(2, "--demo", "file")

    def test_check_final(self):
        r = json.loads(
            self.run_cli(
                0,
                "--check",
                SAMPLES / "received.eml",
                "--expect-host",
                "REDIRECT.example.test",
            )
        )
        self.assertFalse(r["compared"])
        self.assertEqual(r["hops"], [])
        self.assertNotIn("example.test", str(r))

    def test_policy_exact(self):
        self.assertIn(
            "unexpected_final_host",
            self.run_cli(
                1, "--check", SAMPLES / "received.eml", "--expect-host", "example.test"
            ),
        )
        self.run_cli(
            2, "--check", SAMPLES / "received.eml", "--expect-host", "*.example.test"
        )

    def test_uncovered_final(self):
        self.assertIn(
            "missing_joint_h_declaration",
            self.run_cli(1, "--check", SAMPLES / "draft.eml"),
        )

    def test_no_path_leak(self):
        self.assertNotIn("confidential", self.run_cli(2, "--check", "confidential"))

    def test_relay_restores_original(self):
        final = self.cwd / "signed.eml"
        final.write_bytes(
            b"DKIM-Signature: h=list-unsubscribe:list-unsubscribe-post\n"
            + (SAMPLES / "draft.eml").read_bytes()
        )
        result = json.loads(
            self.run_cli(1, SAMPLES / "draft.eml", SAMPLES / "received.eml", final)
        )
        self.assertEqual(result["changed"], [])
        self.assertEqual(result["first_change_at"], 2)
        self.assertEqual(len(result["hops"]), 2)
        self.assertTrue(result["review"])

    def test_text_disclosure(self):
        text = self.run_cli(
            1, SAMPLES / "draft.eml", SAMPLES / "received.eml", "--format", "text"
        )
        self.assertIn("1 -> 2", text)
        self.assertNotIn("example.test", text)
        self.assertNotIn("sample", text)

    def test_limits(self):
        self.run_cli(2, *(["dummy"] * 33))
        f = self.cwd / "huge"
        f.write_bytes(b"X: " + b"q" * tool.LIMIT)
        self.run_cli(2, "--check", f)
