#!/usr/bin/env python3
"""Unit tests for scripts/archive_traffic.py monotonic referrer archival."""

import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import archive_traffic  # noqa: E402


class TestArchiveTrafficReferrers(unittest.TestCase):
    def test_monotonic_peak_survives_14d_decay(self):
        history = {
            "referrers": {
                "github.com": {
                    "count": 43,
                    "uniques": 11,
                    "last_14d_count": 43,
                    "last_14d_uniques": 11,
                    "first_seen": "2026-11-13",
                    "last_seen": "2026-12-18",
                },
                "jira-stg.checkpoint.com": {
                    "count": 2,
                    "uniques": 1,
                    "last_14d_count": 2,
                    "last_14d_uniques": 1,
                    "first_seen": "2026-12-16",
                    "last_seen": "2026-12-16",
                },
            },
            "daily_referrer_snapshots": {},
        }

        payload = [
            {"referrer": "github.com", "count": 20, "uniques": 6},
            {"referrer": "jira-stg.checkpoint.com", "count": 1, "uniques": 1},
        ]
        updated = archive_traffic.merge_referrers(history, payload, "2026-12-28")

        self.assertEqual(updated, 2)
        self.assertEqual(history["referrers"]["github.com"]["count"], 43)
        self.assertEqual(history["referrers"]["github.com"]["uniques"], 11)
        self.assertEqual(history["referrers"]["github.com"]["last_14d_count"], 20)
        self.assertEqual(history["referrers"]["github.com"]["last_14d_uniques"], 6)
        self.assertEqual(history["referrers"]["github.com"]["first_seen"], "2026-11-13")
        self.assertEqual(history["referrers"]["github.com"]["last_seen"], "2026-12-28")

        self.assertEqual(history["referrers"]["jira-stg.checkpoint.com"]["count"], 2)
        self.assertEqual(history["referrers"]["jira-stg.checkpoint.com"]["last_14d_count"], 1)
        self.assertEqual(
            history["daily_referrer_snapshots"]["2026-12-28"]["github.com"],
            {"count": 20, "uniques": 6},
        )

    def test_upward_growth_and_legacy_entry_upgrade(self):
        history = {
            "referrers": {
                "xsa.numatech.ru": {"count": 1, "uniques": 1},
            }
        }

        archive_traffic.merge_referrers(
            history,
            [
                {"referrer": "xsa.numatech.ru", "count": 5, "uniques": 4},
                {"referrer": "cve.now", "count": 1, "uniques": 1},
            ],
            "2026-12-19",
        )

        numa = history["referrers"]["xsa.numatech.ru"]
        self.assertEqual(numa["count"], 5)
        self.assertEqual(numa["uniques"], 4)
        self.assertEqual(numa["first_seen"], "2026-12-19")
        self.assertEqual(numa["last_seen"], "2026-12-19")

        self.assertEqual(history["referrers"]["cve.now"]["first_seen"], "2026-12-19")
        self.assertIn("2026-12-19", history["daily_referrer_snapshots"])

    def test_defensive_inputs_and_absent_referrers_preserved(self):
        history = {
            "referrers": {
                "jira-dc.paloaltonetworks.com": {
                    "count": 1,
                    "uniques": 1,
                    "first_seen": "2026-12-13",
                    "last_seen": "2026-12-13",
                }
            }
        }

        self.assertEqual(archive_traffic.merge_referrers(history, {}, "2026-12-20"), 0)
        self.assertEqual(
            archive_traffic.merge_referrers(
                history,
                ["bad", {"referrer": "", "count": -5, "uniques": None}],
                "2026-12-20",
            ),
            1,
        )
        self.assertIn("jira-dc.paloaltonetworks.com", history["referrers"])
        self.assertEqual(history["referrers"]["unknown"]["count"], 0)
        self.assertEqual(history["referrers"]["unknown"]["uniques"], 0)

        legacy_corrupt = {"referrers": [], "daily_referrer_snapshots": None}
        self.assertEqual(
            archive_traffic.merge_referrers(
                legacy_corrupt,
                [{"referrer": "cve.now", "count": 1, "uniques": 1}],
                "2026-12-21",
            ),
            1,
        )
        self.assertIsInstance(legacy_corrupt["referrers"], dict)
        self.assertIsInstance(legacy_corrupt["daily_referrer_snapshots"], dict)

    def test_generate_markdown_summary_renders_enriched_and_legacy_referrers(self):
        history = {
            "repository": "mc493/kshield",
            "last_updated": "2026-12-18T18:55:00+00:00",
            "badge_hits": 522,
            "stars": 0,
            "forks": 0,
            "watchers": 0,
            "daily_views": {"2026-12-11": {"count": 28, "uniques": 7}},
            "daily_clones": {"2026-12-11": {"count": 106, "uniques": 40}},
            "daily_beacon_hits": {"2026-12-11": 14},
            "referrers": {
                "legacy.example": {"count": 2, "uniques": 1},
                "jira-stg.checkpoint.com": {
                    "count": 2,
                    "uniques": 1,
                    "first_seen": "2026-12-16",
                    "last_seen": "2026-12-16",
                },
                "github.com": {
                    "count": 56,
                    "uniques": 27,
                    "first_seen": "2026-11-13",
                    "last_seen": "2026-12-18",
                },
            },
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            summary_path = os.path.join(tmpdir, "SUMMARY.md")
            archive_traffic.generate_markdown_summary(history, summary_path)
            with open(summary_path, "r", encoding="utf-8") as f:
                md = f.read()

        self.assertIn("| Referrer | Peak Views (14d) | Peak Visitors (14d) | First Seen | Last Seen |", md)
        self.assertIn("| **github.com** | 56 | 27 | `2026-11-13` | `2026-12-18` |", md)
        self.assertIn("| **jira-stg.checkpoint.com** | 2 | 1 | `2026-12-16` | `2026-12-16` |", md)
        self.assertIn("| **legacy.example** | 2 | 1 | - | - |", md)
        self.assertLess(md.index("jira-stg.checkpoint.com"), md.index("legacy.example"))


if __name__ == "__main__":
    unittest.main()
