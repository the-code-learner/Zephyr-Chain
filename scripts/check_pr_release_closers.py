#!/usr/bin/env python3
"""Reject GitHub auto-closing keywords targeting unresolved Zephyr P0 gates.

This is a repository release-control check, not a consensus validation.
An apparently negated phrase like "do not close #205" still contains a
GitHub closing keyword; never infer negation from prose.
"""

import json
import os
import re
import sys
from pathlib import Path

# Deliberate manual lifecycle: these release blockers require explicit
# evidence review and must not silently flip to "completed" on a PR merge.
PROTECTED_RELEASE_ISSUES = frozenset({42, 54, 55, 205, 208, 211, 226})

CLOSING_REFERENCE = re.compile(
    r"\b(?:close(?:s|d)?|fix(?:es|ed)?|resolve(?:s|d)?)\s*:?\s+"
    r"(?:(?:the-code-learner/Zephyr-Chain)?#|"
    r"https://github\.com/the-code-learner/Zephyr-Chain/issues/)"
    r"(?P<issue>[0-9]+)\b",
    flags=re.IGNORECASE,
)


def protected_closing_references(text: str) -> set[int]:
    """Return only release gates that a GitHub closing keyword could affect."""
    return {
        int(match.group("issue"))
        for match in CLOSING_REFERENCE.finditer(text)
        if int(match.group("issue")) in PROTECTED_RELEASE_ISSUES
    }


def protected_pr_references(event: dict) -> set[int]:
    """Read PR text as untrusted data; do not evaluate embedded commands."""
    if not isinstance(event, dict):
        return set()
    pr = event.get("pull_request")
    if not isinstance(pr, dict):
        return set()
    return protected_closing_references(
        str(pr.get("title") or "") + "\n" + str(pr.get("body") or "")
    )


def main() -> int:
    if os.environ.get("GITHUB_EVENT_NAME") != "pull_request":
        return 0
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    if not event_path:
        print("::error::Missing GitHub pull_request event JSON; fail closed")
        return 1
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"::error::Unable to parse GitHub PR event: {type(exc).__name__}")
        return 1
    if not isinstance(event, dict) or not isinstance(event.get("pull_request"), dict):
        print("::error::GitHub pull_request event lacks pull_request data")
        return 1
    unsafe = sorted(protected_pr_references(event))
    if unsafe:
        print(
            "::error::Protected P0 issue(s) referenced with a GitHub "
            f"auto-closing keyword: {unsafe}. Use neutral 'Refs #NN' wording; "
            "change release-gate state manually after all evidence is checked."
        )
        return 1
    print("PASS: PR title/body contain no P0 auto-closing keywords")
    return 0


if __name__ == "__main__":
    sys.exit(main())
