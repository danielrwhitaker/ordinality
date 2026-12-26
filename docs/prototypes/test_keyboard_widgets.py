#!/usr/bin/env python3
"""Playwright verification for shared keyboard widgets (rows, tablist, and scroll panes)."""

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


def _assert_visible_focus_ring(page, label: str) -> None:
    info = page.evaluate(
        """() => {
            const el = document.activeElement;
            if (!el) return null;
            const style = window.getComputedStyle(el);
            return {
                tag: el.tagName,
                id: el.id || null,
                outlineStyle: style.outlineStyle,
                outlineWidth: style.outlineWidth,
                outlineColor: style.outlineColor,
            };
        }"""
    )
    assert info is not None, f"No active element for {label}"
    assert info["outlineStyle"] != "none" and float(info["outlineWidth"].replace("px", "")) > 0, (
        f"Expected visible focus ring on {label}, got {info}"
    )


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
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # ------------------------------------------------------------------
            # 1. Action Log (#view-action-log) card selection & keyboard focus
            # ------------------------------------------------------------------
            page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
            assert page.evaluate("typeof window.OrdKeyboardWidgets === 'object'")

            card_buttons = page.locator("#action-cards .action-card-select")
            assert card_buttons.count() == 3, f"Expected 3 Action Log cards, got {card_buttons.count()}"

            card_4092 = page.locator('.action-card[data-id="4092"] .action-card-select')
            card_4092.focus()
            page.keyboard.press("Enter")
            assert (page.locator("#inspector-action-id").text_content() or "").strip() == "#4092"
            assert card_4092.get_attribute("aria-pressed") == "true"
            _assert_visible_focus_ring(page, "Action Log selected card")

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "action-log-row-focus.png"), full_page=False)

            card_4091 = page.locator('.action-card[data-id="4091"] .action-card-select')
            card_4091.focus()
            page.keyboard.press("Space")
            assert (page.locator("#inspector-action-id").text_content() or "").strip() == "#4091"
            assert card_4091.get_attribute("aria-pressed") == "true"

            # ------------------------------------------------------------------
            # 2. Git Bridge (#bridge-revisions-tbody) keyboard row selection
            #    and nested button independence
            # ------------------------------------------------------------------
            page.goto("about:blank")
            page.goto(f"http://127.0.0.1:{port}/index.html#git-bridge", wait_until="load")
            footer_text = page.locator("#view-git-bridge .card-footer").first.text_content() or ""
            assert "Enter/Space" in footer_text, f"Expected keyboard hint in Git Bridge footer, got {footer_text!r}"

            bridge_rows = page.locator("#bridge-revisions-tbody tr")
            assert bridge_rows.count() == 3

            for idx in range(bridge_rows.count()):
                row = bridge_rows.nth(idx)
                assert row.get_attribute("tabindex") == ("0" if idx == 0 else "-1")
                assert row.get_attribute("aria-selected") == ("true" if idx == 0 else "false")

            bridge_rows.nth(0).focus()
            page.keyboard.press("ArrowDown")
            assert page.evaluate("document.activeElement.getAttribute('data-change-id')") == "ord-change-3e90"
            page.keyboard.press("Enter")
            assert "ord-change-3e90" in (page.locator("#inspector-subtitle").text_content() or "")
            assert page.evaluate("document.activeElement.tagName") == "TR"
            assert page.evaluate("document.activeElement.getAttribute('data-change-id')") == "ord-change-3e90"
            assert page.evaluate("document.activeElement.getAttribute('aria-selected')") == "true"
            assert page.evaluate("document.activeElement.getAttribute('tabindex')") == "0"
            _assert_visible_focus_ring(page, "Git Bridge selected row")

            # ArrowDown + Space selects third row and preserves focus
            page.keyboard.press("ArrowDown")
            page.keyboard.press("Space")
            assert "ord-change-1b04" in (page.locator("#inspector-subtitle").text_content() or "")
            assert page.evaluate("document.activeElement.getAttribute('data-change-id')") == "ord-change-1b04"

            # Tab from row 0 reaches Preview Import, Re-park, and Inspect Diff buttons
            # without triggering row selection when nested buttons activate
            page.keyboard.press("Home")
            page.keyboard.press("Enter")
            assert page.evaluate("document.activeElement.getAttribute('data-change-id')") == "ord-change-7c1b"

            reached_button_labels: list[str] = []
            for _ in range(10):
                page.keyboard.press("Tab")
                btn_info = page.evaluate(
                    """() => {
                        const el = document.activeElement;
                        if (!el || !el.closest('#bridge-revisions-tbody')) return null;
                        return {
                            tag: el.tagName,
                            action: el.getAttribute('data-row-action'),
                            changeId: el.getAttribute('data-change-id'),
                            text: (el.textContent || '').trim(),
                        };
                    }"""
                )
                if btn_info is None:
                    break
                if btn_info["tag"] == "BUTTON":
                    reached_button_labels.append(btn_info["text"])

            for expected_btn in ("Preview Import", "Re-park", "Inspect Diff"):
                assert expected_btn in reached_button_labels, (
                    f"Expected Tab from Git Bridge row to reach {expected_btn!r}, reached {reached_button_labels}"
                )

            # Activating Preview Import via keyboard Enter does not hijack focus back to <tr>
            preview_btn = page.locator(
                '#bridge-revisions-tbody button[data-row-action="preview-import"][data-change-id="ord-change-7c1b"]'
            )
            preview_btn.focus()
            page.keyboard.press("Enter")
            assert page.evaluate("document.activeElement.tagName") != "TR", (
                "Activating Preview Import button must not trigger row selection focus capture"
            )

            # Activating Inspect Diff via Space preserves focus on the button (not <tr>)
            inspect_btn = page.locator(
                '#bridge-revisions-tbody button[data-row-action="inspect-diff"][data-change-id="ord-change-7c1b"]'
            )
            inspect_btn.focus()
            page.keyboard.press("Space")
            assert page.evaluate("document.activeElement.tagName") == "BUTTON", (
                "Activating Inspect Diff button must not hijack focus back to <tr>"
            )
            assert page.evaluate("document.activeElement.getAttribute('data-row-action')") == "inspect-diff"
            assert page.evaluate("document.activeElement.getAttribute('data-change-id')") == "ord-change-7c1b"

            # ------------------------------------------------------------------
            # 2b. Git Bridge (#bridge-diff-tabs) roving tabindex, arrow keys,
            #     and #bridge-diff-body tabpanel relationship
            # ------------------------------------------------------------------
            bridge_diff_tabs = page.locator('#bridge-diff-tabs [role="tab"]')
            assert bridge_diff_tabs.count() == 2, (
                f"Expected 2 Git Bridge diff file tabs, got {bridge_diff_tabs.count()}"
            )

            diff_tab_0 = page.locator("#bridge-diff-tab-0")
            diff_tab_1 = page.locator("#bridge-diff-tab-1")
            diff_body = page.locator("#bridge-diff-body")

            assert diff_tab_0.get_attribute("tabindex") == "0"
            assert diff_tab_0.get_attribute("aria-selected") == "true"
            assert diff_tab_0.get_attribute("aria-controls") == "bridge-diff-body"
            assert diff_tab_1.get_attribute("tabindex") == "-1"
            assert diff_tab_1.get_attribute("aria-selected") == "false"
            assert diff_tab_1.get_attribute("aria-controls") == "bridge-diff-body"

            assert diff_body.get_attribute("role") == "tabpanel"
            assert diff_body.get_attribute("tabindex") == "0"
            assert diff_body.get_attribute("aria-labelledby") == "bridge-diff-tab-0"
            assert diff_body.get_attribute("aria-label") is None

            diff_tab_0.focus()
            page.keyboard.press("ArrowRight")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "bridge-diff-tab-1"
            assert page.evaluate("document.activeElement.getAttribute('data-diff-file-path')") == "Cargo.toml"
            assert diff_tab_1.get_attribute("tabindex") == "0"
            assert diff_tab_1.get_attribute("aria-selected") == "true"
            assert diff_tab_0.get_attribute("tabindex") == "-1"
            assert diff_tab_0.get_attribute("aria-selected") == "false"
            assert diff_body.get_attribute("aria-labelledby") == "bridge-diff-tab-1"
            assert "gix-ref" in (diff_body.text_content() or "")
            _assert_visible_focus_ring(page, "#bridge-diff-tab-1")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "bridge-diff-tabs-focus.png"), full_page=False)

            # Wrap-around ArrowRight -> tab 0, ArrowLeft -> tab 1
            page.keyboard.press("ArrowRight")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "bridge-diff-tab-0"
            assert diff_body.get_attribute("aria-labelledby") == "bridge-diff-tab-0"
            page.keyboard.press("ArrowLeft")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "bridge-diff-tab-1"
            assert diff_body.get_attribute("aria-labelledby") == "bridge-diff-tab-1"

            # Home -> first tab, End -> last tab
            page.keyboard.press("Home")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "bridge-diff-tab-0"
            assert diff_body.get_attribute("aria-labelledby") == "bridge-diff-tab-0"
            page.keyboard.press("End")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "bridge-diff-tab-1"
            assert diff_body.get_attribute("aria-labelledby") == "bridge-diff-tab-1"

            # Tab exits tablist directly into #bridge-diff-body tabpanel
            page.keyboard.press("Tab")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "bridge-diff-body", (
                "Expected Tab from #bridge-diff-tab-1 to move directly into #bridge-diff-body"
            )
            _assert_visible_focus_ring(page, "#bridge-diff-body")

            # ------------------------------------------------------------------
            # 3. CLI Log Entries (#cli-log-entries) keyboard scroll region
            # ------------------------------------------------------------------
            cli_entries = page.locator("#cli-log-entries")
            assert cli_entries.get_attribute("tabindex") == "0"
            assert cli_entries.get_attribute("role") == "region"
            cli_label = (cli_entries.get_attribute("aria-label") or "").strip()
            assert len(cli_label) > 0, "Expected non-empty aria-label on #cli-log-entries"

            # Trigger 6+ actions so CLI log overflows vertically
            for _ in range(6):
                page.locator("#refresh-dry-run-btn").click()
            page.locator("#toggle-cli-btn").click()

            cli_metrics = page.evaluate(
                """() => {
                    const el = document.getElementById('cli-log-entries');
                    return { scrollHeight: el.scrollHeight, clientHeight: el.clientHeight, scrollTop: el.scrollTop };
                }"""
            )
            assert cli_metrics["scrollHeight"] > cli_metrics["clientHeight"], (
                f"Expected #cli-log-entries to overflow vertically after 6 actions: {cli_metrics}"
            )
            cli_entries.focus()
            page.keyboard.press("ArrowDown")
            page.keyboard.press("ArrowDown")
            page.wait_for_function("() => document.getElementById('cli-log-entries').scrollTop > 0", timeout=3000)
            cli_scroll_top = page.evaluate("document.getElementById('cli-log-entries').scrollTop")
            assert cli_scroll_top > 0, f"Expected #cli-log-entries scrollTop > 0, got {cli_scroll_top}"
            _assert_visible_focus_ring(page, "#cli-log-entries")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "cli-log-region-focus.png"), full_page=False)

            # ------------------------------------------------------------------
            # 4. Action Log Workbench .inspector-tabs roving tabindex & keys
            # ------------------------------------------------------------------
            page.locator("#close-cli-btn").click()
            page.locator('.nav-tab[data-view="action-log"]').click()
            assert page.locator("#view-action-log").is_visible()
            assert page.evaluate("typeof window.OrdKeyboardWidgets === 'object'")

            tab_diffs = page.locator("#tab-btn-diffs")
            tab_proof = page.locator("#tab-btn-proof")
            tab_warrant = page.locator("#tab-btn-warrant")

            assert tab_diffs.get_attribute("tabindex") == "0"
            assert tab_proof.get_attribute("tabindex") == "-1"
            assert tab_warrant.get_attribute("tabindex") == "-1"

            tab_diffs.focus()
            page.keyboard.press("ArrowRight")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "tab-btn-proof"
            assert tab_proof.get_attribute("tabindex") == "0"
            assert tab_proof.get_attribute("aria-selected") == "true"
            assert tab_diffs.get_attribute("tabindex") == "-1"
            assert tab_warrant.get_attribute("tabindex") == "-1"
            assert not page.locator("#tab-proof").evaluate("el => el.classList.contains('is-hidden')")
            _assert_visible_focus_ring(page, "#tab-btn-proof")

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "inspector-tabs-focus.png"), full_page=False)

            # Wrap-around ArrowRight -> Warrant -> Diffs, ArrowLeft -> Warrant
            page.keyboard.press("ArrowRight")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "tab-btn-warrant"
            page.keyboard.press("ArrowRight")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "tab-btn-diffs"
            page.keyboard.press("ArrowLeft")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "tab-btn-warrant"

            # Home -> first tab, End -> last tab
            page.keyboard.press("Home")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "tab-btn-diffs"
            page.keyboard.press("End")
            assert page.evaluate("document.activeElement && document.activeElement.id") == "tab-btn-warrant"

            # Tab exits tablist directly into active tabpanel (#tab-warrant)
            page.keyboard.press("Tab")
            assert page.evaluate("document.activeElement && document.activeElement.closest('#tab-warrant') !== null"), (
                "Expected Tab from #tab-btn-warrant to move directly into #tab-warrant panel"
            )

            # ------------------------------------------------------------------
            # 5. Home.html #diff-container keyboard horizontal scroll at 320x640
            # ------------------------------------------------------------------
            mobile_page = browser.new_page(viewport={"width": 320, "height": 640})
            mobile_page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            mobile_page.on("pageerror", lambda err: page_errors.append(str(err)))
            mobile_page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")
            assert mobile_page.evaluate("typeof window.OrdKeyboardWidgets === 'object'")

            diff_container = mobile_page.locator("#diff-container")
            assert diff_container.get_attribute("tabindex") == "0"
            assert diff_container.get_attribute("role") == "region"
            initial_diff_label = diff_container.get_attribute("aria-label") or ""
            assert "src/auth/token.rs" in initial_diff_label, (
                f"Expected #diff-container aria-label to include active file path, got {initial_diff_label!r}"
            )

            diff_metrics = mobile_page.evaluate(
                """() => {
                    const el = document.getElementById('diff-container');
                    return { scrollWidth: el.scrollWidth, clientWidth: el.clientWidth, scrollLeft: el.scrollLeft };
                }"""
            )
            assert diff_metrics["scrollWidth"] > diff_metrics["clientWidth"], (
                f"Expected #diff-container horizontal overflow at 320x640: {diff_metrics}"
            )

            diff_container.focus()
            mobile_page.keyboard.press("ArrowRight")
            mobile_page.keyboard.press("ArrowRight")
            mobile_page.wait_for_function("() => document.getElementById('diff-container').scrollLeft > 0", timeout=3000)
            diff_scroll_left = mobile_page.evaluate("document.getElementById('diff-container').scrollLeft")
            assert diff_scroll_left > 0, f"Expected #diff-container scrollLeft > 0, got {diff_scroll_left}"
            _assert_visible_focus_ring(mobile_page, "#diff-container")

            if screenshots_dir is not None:
                mobile_page.screenshot(path=str(screenshots_dir / "home-diff-320x640-focus.png"), full_page=False)

            # Switching files updates #diff-container aria-label dynamically
            second_file_btn = mobile_page.locator("#file-tree-list .file-select-btn").nth(1)
            second_file_btn.click()
            active_file = (mobile_page.locator("#active-file-label").text_content() or "").strip()
            updated_diff_label = diff_container.get_attribute("aria-label") or ""
            assert active_file in updated_diff_label, (
                f"Expected #diff-container aria-label to update to {active_file!r}, got {updated_diff_label!r}"
            )

            mobile_page.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"
    print("PASS: Shared keyboard widgets verified (Action Log, Git Bridge, Inspector Tabs, Diff & CLI Scroll Panes).")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=None,
        help="Optional directory to write verification PNG screenshots.",
    )
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
