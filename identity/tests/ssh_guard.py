"""Offline policy checks for the SSH guard."""
import json
from pathlib import Path
import runpy
import unittest

Guard = runpy.run_path(str(Path(__file__).resolve().parents[1] / "host/lab-ssh-guard.py"))["Guard"]
IP = "192.0.2.10"


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.guard = Guard()
        self.reply = dict(revision=2, ssh=dict(enabled=True, window_minutes=1,
                          failures=2, starts=3, ban_minutes=2), allowlist=[])
        self.guard.apply(self.reply)

    def failure(self, now, user="0"):
        self.guard.record({"_COMM": "sshd", "_UID": user,
                           "MESSAGE": f"Failed password for demo from {IP} port 9000 ssh2"}, now)

    def test_ban_and_expiry(self):
        self.failure(0)
        self.failure(60)
        self.failure(61, "1000")
        self.assertEqual(self.guard.check("p", 0, IP, 61), b"A")
        self.failure(62)
        self.assertEqual(self.guard.check("k", 1, "::ffff:" + IP, 63), b"B")
        self.assertEqual(self.guard.check("p", 2, IP, 182), b"A")

    def test_retry_and_release(self):
        for pid in [1, 2]:
            self.assertEqual(self.guard.check("k", pid, IP, 1), b"A")
            self.assertEqual(self.guard.check("k", pid, IP, 2), b"R")
        self.assertEqual(self.guard.check("k", 3, IP, 3), b"B")
        report = self.guard.report(5)
        self.assertEqual(report["total"], 1)
        ip, ban, remaining = report["bans"][0]
        self.assertEqual((ip, remaining), (IP, 118))
        self.guard.apply(dict(self.reply, release=["stale"]))
        self.assertEqual(self.guard.check("p", 4, IP, 6), b"B")
        self.guard.apply(dict(self.reply, release=[ban]))
        self.assertEqual(self.guard.check("p", 4, IP, 7), b"A")
        self.assertEqual(self.guard.report(8)["total"], 0)

    def test_allowlist_and_cached_policy(self):
        self.failure(1)
        self.failure(2)
        self.guard.apply(dict(self.reply, allowlist=[IP]))
        self.assertEqual(self.guard.check("p", 4, IP, 3), b"A")
        self.guard = Guard()
        self.guard.apply(json.loads(json.dumps(dict(self.reply, allowlist=[IP]))))
        for i in range(6):
            self.failure(i)
            self.assertEqual(self.guard.check("k", i, IP, i), b"A")
        self.assertEqual(self.guard.revision, 2)

    def test_disable_and_validation(self):
        self.failure(1)
        self.failure(2)
        self.guard.apply(dict(self.reply, ssh=dict(self.reply["ssh"], enabled=False)))
        self.assertEqual(self.guard.check("p", 1, IP, 3), b"A")
        with self.assertRaises(ValueError):
            self.guard.apply(dict(self.reply, ssh=dict(self.reply["ssh"], starts=0)))
        self.assertFalse(self.guard.rule["enabled"])


if __name__ == "__main__":
    unittest.main()
