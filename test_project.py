import csv
import unittest
from pathlib import Path

import main as detector


def sample(filename):
    with Path(__file__).with_name(filename).open(encoding="utf-8", newline="") as stream:
        return list(csv.DictReader(stream))


class ProjectTests(unittest.TestCase):
    def test_16_burst(self):
        rows = sample("logins.csv")
        alerts = detector.detect(reversed(rows))
        self.assertEqual([r["event"] for r in alerts], ["failure_burst", "success_after_burst"])
        self.assertFalse(detector.detect(rows, seconds=10))
        rows[0]["user"] = "lee"
        self.assertFalse(detector.detect(rows))
