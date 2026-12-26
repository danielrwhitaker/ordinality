#!/usr/bin/env python3
"""Playwright E2E test for the canonical Action Log workbench and interactive CLI drawer."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _assert_no_horizontal_overflow(page, label: str) -> None:
    metrics = page.evaluate(
        """() => {
            const doc = document.documentElement;
            return {
                docOverflow: doc.scrollWidth - doc.clientWidth,
            };
        }"""
    )
    assert metrics["docOverflow"] <= 1, f"{label}: document horizontal overflow: {metrics}"


def run_verification(screenshots_dir: Path | None) -> None:
    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    console_errors: list[str] = []
    page_errors: list[str] = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
            assert page.locator("#view-action-log").is_visible(), "Expected #view-action-log to be visible"
            _assert_no_horizontal_overflow(page, "action-log-initial")

            # 1. Canonical 3-column Action Log workbench: cards, file switcher, 3-tab inspector
            assert page.locator("#action-cards .action-card").count() == 3
            page.locator('#diff-file-switcher .diff-file-btn[data-file-path="src/auth/session.rs"]').click()
            assert page.locator("#diff-filename").text_content() == "src/auth/session.rs"

            page.locator("#tab-btn-proof").click()
            assert page.locator("#tab-proof").is_visible()
            page.locator("#reverify-proof-btn").click()
            assert page.locator("#proof-run-status").is_visible()

            page.locator("#tab-btn-warrant").click()
            assert page.locator("#tab-warrant").is_visible()
            page.locator("#tab-btn-diffs").click()
            assert page.locator("#tab-diffs").is_visible()

            # 2. Inline dry-run undo preview, cancel, and confirm + CLI drawer logging
            page.locator("#toggle-cli-btn").click()
            assert page.locator("#cli-drawer").evaluate("el => el.classList.contains('is-open')")

            page.locator("#preview-undo-btn").click()
            assert page.locator("#dry-run-panel").is_visible()
            _assert_no_horizontal_overflow(page, "action-log-dry-run-cli")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(
                    path=str(screenshots_dir / "action-log-diff-undo-cli.png"),
                    full_page=False,
                )

            page.locator("#cancel-undo-btn").click()
            assert not page.locator("#dry-run-panel").is_visible()

            page.locator("#preview-undo-btn").click()
            page.locator("#confirm-undo-btn").click()
            assert page.locator("#confirm-undo-btn").is_disabled()
            assert page.locator("#undo-feedback").is_visible()
            cli_text = page.locator("#cli-log-entries").text_content() or ""
            assert "ord undo --run 8f2a" in cli_text, f"Expected CLI drawer to log ord undo --run 8f2a: {cli_text}"

            # 3. Delegation tree + actor filter + empty state reset
            page.locator('#view-action-log .filter-pill[data-filter="human"]').click()
            page.locator('#delegation-tree .tree-node[data-node="agent:refactor-bot"]').click()
            assert page.locator("#empty-stream").is_visible()
            page.locator("#reset-filters-btn").click()
            assert not page.locator("#empty-stream").is_visible()
            assert page.locator("#action-cards .action-card:not(.is-hidden)").count() == 3

            # 4. Interactive CLI drawer: quick chips, command input, Replay, Copy, Filter, Clear
            page.locator('#cli-quick-chips .cli-chip-btn[data-quick-cmd="ord log --author agent"]').click()
            assert page.locator('#view-action-log .filter-pill[data-filter="agent"]').evaluate(
                "el => el.classList.contains('is-active')"
            ), "Expected quick chip 'ord log --author agent' to sync Action Log actor filter"

            page.locator("#cli-command-input").fill("ord log --author all")
            page.locator("#cli-run-btn").click()
            assert page.locator('#view-action-log .filter-pill[data-filter="all"]').evaluate(
                "el => el.classList.contains('is-active')"
            ), "Expected typed 'ord log --author all' to reset Action Log actor filter"

            page.locator("#cli-command-input").fill("ord status")
            page.locator("#cli-run-btn").click()

            # Replay and Copy buttons on CLI entries
            entries_before_replay = page.locator("#cli-log-entries .cli-entry").count()
            page.locator("#cli-log-entries .cli-replay-btn").first.click()
            assert page.locator("#cli-log-entries .cli-entry").count() == entries_before_replay + 1, (
                "Expected Replay button to re-execute the command and append a CLI entry"
            )
            page.locator("#cli-log-entries .cli-copy-btn").first.click()

            # Filter and Clear controls
            page.locator("#cli-filter-btn").click()
            assert not page.locator("#cli-filter-bar").evaluate("el => el.classList.contains('is-hidden')")
            page.locator("#cli-filter-input").fill("ord status")
            filtered_count = page.locator("#cli-log-entries .cli-entry").count()
            assert 1 <= filtered_count < entries_before_replay + 1, (
                f"Expected CLI filter to narrow entries, got {filtered_count}"
            )
            page.locator("#cli-filter-clear-btn").click()
            page.locator("#cli-clear-btn").click()
            assert page.locator("#cli-log-entries .cli-entry").count() == 0, (
                "Expected Clear button to empty #cli-log-entries"
            )

            assert not console_errors, f"Console errors: {console_errors}"
            assert not page_errors, f"Page errors: {page_errors}"
            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: Canonical Action Log workbench and interactive CLI drawer E2E checks succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
