#!/usr/bin/env python3
"""Unit tests for scripts/automation/pr_status.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from scripts.automation import pr_status as MOD

SCRIPT = Path(__file__).resolve().with_name("pr_status.py")


class PrStatusTest(unittest.TestCase):
    def test_build_prs_query_batches_aliases(self) -> None:
        q = MOD.build_prs_query("Ordinality-Labs", "ordinality", [101, 202])
        self.assertIn("pr_101: pullRequest(number: 101)", q)
        self.assertIn("pr_202: pullRequest(number: 202)", q)
        self.assertIn('owner: "Ordinality-Labs"', q)

    def test_summarize_pr_counts_check_runs_and_status_contexts(self) -> None:
        node = {
            "number": 1823,
            "state": "OPEN",
            "isDraft": False,
            "mergeStateStatus": "BLOCKED",
            "title": "keep sccache warm",
            "labels": {"nodes": [{"name": "queued"}]},
            "commits": {
                "nodes": [
                    {
                        "commit": {
                            "oid": "abc",
                            "statusCheckRollup": {
                                "contexts": {
                                    "nodes": [
                                        {
                                            "__typename": "CheckRun",
                                            "name": "check (linux)",
                                            "status": "COMPLETED",
                                            "conclusion": "SUCCESS",
                                        },
                                        {
                                            "__typename": "CheckRun",
                                            "name": "check (windows)",
                                            "status": "COMPLETED",
                                            "conclusion": "FAILURE",
                                        },
                                        {
                                            "__typename": "CheckRun",
                                            "name": "check (scope)",
                                            "status": "IN_PROGRESS",
                                            "conclusion": None,
                                        },
                                        {
                                            "__typename": "StatusContext",
                                            "context": "mergify",
                                            "state": "PENDING",
                                        },
                                        {
                                            "__typename": "StatusContext",
                                            "context": "policy",
                                            "state": "SUCCESS",
                                        },
                                    ]
                                }
                            },
                        }
                    }
                ]
            },
        }
        summary = MOD.summarize_pr(node)
        self.assertEqual(summary["pass"], 2)
        self.assertEqual(summary["failed"], ["check (windows)(FAILURE)"])
        self.assertEqual(summary["pending"], ["check (scope)(IN_PROGRESS)", "mergify(PENDING)"])
        text = MOD.format_summaries([summary])
        self.assertIn("#1823 | OPEN | merge=BLOCKED | labels=[queued]", text)
        self.assertIn("FAIL: check (windows)(FAILURE)", text)
        self.assertIn("PEND: check (scope)(IN_PROGRESS); mergify(PENDING)", text)


if __name__ == "__main__":
    unittest.main()
