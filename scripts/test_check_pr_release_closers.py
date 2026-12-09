import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_pr_release_closers import (
    main,
    protected_closing_references,
    protected_pr_references,
)


class ProtectedReleaseCloserTests(unittest.TestCase):
    def test_real_negated_auto_closers_are_rejected(self):
        for phrase, target in [
            ("This does not close #205", 205),
            ("never close #42", 42),
            ("This change fixes #54", 54),
            ("CLOSED #55", 55),
            ("Resolves the-code-learner/Zephyr-Chain#211", 211),
            ("Fix https://github.com/the-code-learner/Zephyr-Chain/issues/226", 226),
            ("fixed: #208", 208),
        ]:
            with self.subTest(phrase=phrase):
                self.assertEqual(protected_closing_references(phrase), {target})

    def test_neutral_references_and_nonrelease_issues_do_not_block(self):
        for phrase in [
            "Refs #205, #42, #211; mainnet NO-GO",
            "The PR discusses issue #54 but has not satisfied it",
            "This fixes #92 (non-release performance issue)",
            "close #204 (not protected)",
            "unclear #205",
            "closes the gap in #205",
            "close #2050",
            "no P0 issue references",
        ]:
            with self.subTest(phrase=phrase):
                self.assertEqual(protected_closing_references(phrase), set())

    def test_title_and_body_scanned_with_deduplicated_results(self):
        event = {
            "pull_request": {
                "title": "fixes #205",
                "body": "not close #42\nFixes #205\nRefs #226",
            }
        }
        self.assertEqual(protected_pr_references(event), {42, 205})
        self.assertEqual(protected_pr_references({"issue": event}), set())
        self.assertEqual(protected_pr_references({"pull_request": None}), set())

    def test_ci_fails_closed_for_missing_or_invalid_pull_request_event(self):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "pull_request"}, clear=True):
            self.assertEqual(main(), 1)
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "event.json"
            with patch.dict(
                os.environ,
                {"GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(path)},
                clear=True,
            ):
                path.write_text("{", encoding="utf-8")
                self.assertEqual(main(), 1)
                path.write_text(json.dumps({"pull_request": {"body": "not close #205"}}), encoding="utf-8")
                self.assertEqual(main(), 1)
                path.write_text(json.dumps({"pull_request": {"body": "Refs #205"}}), encoding="utf-8")
                self.assertEqual(main(), 0)
                path.write_text(json.dumps({"issue": {"body": "close #205"}}), encoding="utf-8")
                self.assertEqual(main(), 1)

    def test_main_push_without_pr_event_is_not_blocked(self):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "push"}, clear=True):
            self.assertEqual(main(), 0)


if __name__ == "__main__":
    unittest.main()
