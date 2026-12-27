#!/usr/bin/env python3
import unittest

from release_version import next_version


def release(tag, *, draft=False, prerelease=False):
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease}


class ReleaseVersionTests(unittest.TestCase):
    def test_empty_history_starts_at_0_1_0(self):
        self.assertEqual(next_version([], []), "0.1.0")

    def test_patch_increments(self):
        self.assertEqual(next_version([release("nexus-v0.1.0")], [{"name": "nexus-v0.1.0"}]), "0.1.1")
        self.assertEqual(next_version([release("nexus-v0.1.0"), release("nexus-v0.1.1")], []), "0.1.2")

    def test_numeric_not_lexicographic(self):
        releases = [release("nexus-v0.1.9"), release("nexus-v0.1.10"), release("nexus-v0.1.2")]
        self.assertEqual(next_version(releases, []), "0.1.11")

    def test_ignores_drafts_prereleases_and_other_projects(self):
        releases = [
            release("nexus-v9.9.9", draft=True),
            release("nexus-v8.8.8", prerelease=True),
            release("other-v7.7.7"),
            release("nexus-v0.1.0"),
        ]
        self.assertEqual(next_version(releases, []), "0.1.1")

    def test_rejects_malformed_nexus_tag(self):
        with self.assertRaises(ValueError):
            next_version([release("nexus-v01.2.3")], [])

    def test_rejects_existing_tag_collision(self):
        with self.assertRaises(ValueError):
            next_version([], [{"name": "nexus-v0.1.0"}])

    def test_ignores_unrelated_tag_names(self):
        self.assertEqual(next_version([], [{"name": "other-v0.1.0"}]), "0.1.0")


if __name__ == "__main__":
    unittest.main()
