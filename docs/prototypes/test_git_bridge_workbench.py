#!/usr/bin/env python3
"""Playwright end-to-end verification for the interactive Git Bridge workbench."""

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


def get_cli_commands(page) -> list[str]:
    return page.locator("#cli-log-entries .cli-entry-cmd").all_text_contents()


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

            page.goto(f"http://127.0.0.1:{port}/index.html#git-bridge", wait_until="load")

            # 1. Zero horizontal overflow at 1280x800
            overflow = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow, "Git Bridge has horizontal overflow at 1280x800"

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "git-bridge-default.png"), full_page=True)

            # 2. All 6 previously passive cards (2 .ref-card, 2 .tree-card, 2 .affected-file-row) are interactive buttons
            assert page.locator("#view-git-bridge button.ref-card").count() == 2
            assert page.locator("#view-git-bridge button.tree-card").count() == 2
            assert page.locator("#affected-files-list button.affected-file-row").count() == 2

            # 3. Clicking and pressing Enter on .ref-card toggles ref filtering and logs `ord git mapping --json`
            main_ref_btn = page.locator('button.ref-card[data-ord-ref="refs/ord/heads/main"]')
            runs_ref_btn = page.locator('button.ref-card[data-ord-ref="refs/ord/runs/8f2a"]')
            assert main_ref_btn.get_attribute("aria-pressed") == "false"

            main_ref_btn.click()
            assert main_ref_btn.get_attribute("aria-pressed") == "true"
            assert page.locator("#bridge-revisions-tbody tr").count() == 2
            assert "Filter: refs/ord/heads/main" in (page.locator("#bridge-clear-filter-btn").text_content() or "")
            assert "$ ord git mapping --json" in get_cli_commands(page)

            # Keyboard Enter on runs ref switches filter
            runs_ref_btn.focus()
            page.keyboard.press("Enter")
            assert runs_ref_btn.get_attribute("aria-pressed") == "true"
            assert page.locator("#bridge-revisions-tbody tr").count() == 1
            assert "ord-change-3e90" in (page.locator("#bridge-revisions-tbody").text_content() or "")

            # Clicking clear-filter chip restores all 3 revisions
            page.locator("#bridge-clear-filter-btn").click()
            assert page.locator("#bridge-revisions-tbody tr").count() == 3

            # Select ord-change-7c1b and verify dedicated Unified Tree Diff + preserved #dry-run-output
            page.locator('tr[data-change-id="ord-change-7c1b"]').click()
            initial_dry_run = page.locator("#dry-run-output").text_content() or ""
            assert "import ord-change-7c1b" in initial_dry_run

            # Clicking Cargo.toml switches unified diff without clearing #dry-run-output
            page.locator('#affected-files-list button.affected-file-row[data-file-path="Cargo.toml"]').click()
            diff_text = page.locator("#bridge-diff-body").text_content() or ""
            assert "gix-ref" in diff_text, f"Expected Cargo.toml hunk in diff, got: {diff_text}"
            assert (page.locator("#dry-run-output").text_content() or "") == initial_dry_run

            # Clicking src/git/bridge.rs switches back
            page.locator('#affected-files-list button.affected-file-row[data-file-path="src/git/bridge.rs"]').click()
            diff_text = page.locator("#bridge-diff-body").text_content() or ""
            assert 'record_parked_revision("ord-change-7c1b")' in diff_text
            assert (page.locator("#dry-run-output").text_content() or "") == initial_dry_run

            # Clicking Inspect Diff focuses diff pane and does not overwrite #dry-run-output
            page.locator('button[data-row-action="inspect-diff"][data-change-id="ord-change-7c1b"]').click()
            assert (page.locator("#dry-run-output").text_content() or "") == initial_dry_run
            assert "$ ord diff" in get_cli_commands(page)

            # 4. Clicking .tree-card buttons highlights selected tree side and focuses unified diff
            git_tree_btn = page.locator("#tree-card-git")
            ord_tree_btn = page.locator("#tree-card-ord")
            git_tree_btn.click()
            assert git_tree_btn.get_attribute("aria-pressed") == "true"
            assert ord_tree_btn.get_attribute("aria-pressed") == "false"
            assert page.locator("#bridge-diff-body").get_attribute("data-focus-side") == "git"
            assert "is-focused-tree" in (page.locator("#bridge-diff-git-label").get_attribute("class") or "")

            ord_tree_btn.click()
            assert ord_tree_btn.get_attribute("aria-pressed") == "true"
            assert page.locator("#bridge-diff-body").get_attribute("data-focus-side") == "ord"

            # 5. Activating Simulate Drift updates #bridge-drift-count and #bridge-colocation-badge
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#bridge-colocation-badge").text_content() or "").strip() == "synced"

            page.locator("#simulate-drift-btn").click()
            assert page.locator("#simulate-drift-btn").get_attribute("aria-pressed") == "true"
            assert "2 drifted files" in (page.locator("#bridge-drift-count").text_content() or "")
            assert (page.locator("#bridge-colocation-badge").text_content() or "").strip() == "drift detected"
            assert "badge-warn" in (page.locator("#bridge-colocation-badge").get_attribute("class") or "")
            assert not page.locator("#bridge-diff-drift-banner").is_hidden()
            assert "UncommittedDrift" in (page.locator("#bridge-diff-body").text_content() or "")

            # Also activate ref filter for interactive screenshot matching the approved mockup
            main_ref_btn.click()
            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "git-bridge-interactive.png"), full_page=True)
            page.locator("#bridge-clear-filter-btn").click()

            # 6. Resolve Drift, Apply Sync, and Run ord git sync resolve drift to 0 drift and log accurate CLI commands
            page.locator("#resolve-drift-btn").click()
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#bridge-colocation-badge").text_content() or "").strip() == "synced"

            # Simulate drift again and resolve via Apply Sync
            page.locator("#simulate-drift-btn").click()
            assert "2 drifted files" in (page.locator("#bridge-drift-count").text_content() or "")
            page.locator("#apply-sync-btn").click()
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#inspector-badge").text_content() or "").strip() == "Synced"

            # Test Re-park on ord-change-3e90 and Run ord git sync
            page.locator('button[data-row-action="re-park"][data-change-id="ord-change-3e90"]').click()
            page.locator("#simulate-drift-btn").click()
            page.locator("#run-sync-btn").click()
            assert (page.locator("#bridge-drift-count").text_content() or "").strip() == "0 drift"
            assert (page.locator("#bridge-parked-count").text_content() or "").strip() == "0 revisions"

            # Verify no fabricated CLI commands were logged
            all_cmds = get_cli_commands(page)
            assert "$ ord git sync" in all_cmds
            for cmd in all_cmds:
                assert "ord git sync --dry-run" not in cmd, f"Fabricated flag logged: {cmd}"
                assert "ord git park" not in cmd, f"Fabricated subcommand logged: {cmd}"
                assert not cmd.startswith("$ ord git sync ord-change-"), f"Fabricated arg logged: {cmd}"

            # 7. Keyboard navigation reaches all interactive controls with visible focus rings
            # Reset fixtures first so all controls are in default state
            page.locator("#toggle-settings-btn").click()
            page.locator("#reset-fixtures-btn").click()

            selectors_to_verify = [
                "#simulate-drift-btn",
                "#resolve-drift-btn",
                'button.ref-card[data-ord-ref="refs/ord/heads/main"]',
                'button.ref-card[data-ord-ref="refs/ord/runs/8f2a"]',
                "#run-sync-btn",
                'button[data-diff-file-path="src/git/bridge.rs"]',
                "#bridge-diff-body",
                "#tree-card-git",
                "#tree-card-ord",
                '#affected-files-list button.affected-file-row[data-file-path="src/git/bridge.rs"]',
                '#affected-files-list button.affected-file-row[data-file-path="Cargo.toml"]',
                "#refresh-dry-run-btn",
                "#apply-sync-btn",
            ]
            # Tab from topbar through #view-git-bridge and record reached elements
            page.locator('button.nav-tab[data-view="git-bridge"]').focus()
            reached_selectors = set()
            for _ in range(60):
                page.keyboard.press("Tab")
                info = page.evaluate(
                    """(sels) => {
                        const el = document.activeElement;
                        if (!el) return null;
                        const style = window.getComputedStyle(el);
                        const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
                        const matched = sels.filter(s => el.matches(s));
                        return { matched, hasOutline, outline: style.outline };
                    }""",
                    selectors_to_verify,
                )
                if info and info["matched"]:
                    assert info["hasOutline"], f"Missing visible focus ring on {info['matched']}: {info['outline']}"
                    for m in info["matched"]:
                        reached_selectors.add(m)

            missing = [s for s in selectors_to_verify if s not in reached_selectors]
            assert not missing, f"Keyboard Tab did not reach controls: {missing}"

            # Inactive diff file tabs use roving tabindex and are reached via arrow keys
            active_diff_tab = page.locator('#bridge-diff-tabs button[data-diff-file-path="src/git/bridge.rs"]')
            cargo_diff_tab = page.locator('#bridge-diff-tabs button[data-diff-file-path="Cargo.toml"]')
            assert active_diff_tab.get_attribute("tabindex") == "0"
            assert cargo_diff_tab.get_attribute("tabindex") == "-1"
            active_diff_tab.focus()
            page.keyboard.press("ArrowRight")
            arrow_info = page.evaluate(
                """() => {
                    const el = document.activeElement;
                    if (!el) return null;
                    const style = window.getComputedStyle(el);
                    return {
                        filePath: el.getAttribute('data-diff-file-path'),
                        ariaSelected: el.getAttribute('aria-selected'),
                        tabindex: el.getAttribute('tabindex'),
                        hasOutline: style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0,
                        outline: style.outline,
                    };
                }"""
            )
            assert arrow_info is not None and arrow_info["filePath"] == "Cargo.toml", (
                f"Expected ArrowRight to focus Cargo.toml tab, got {arrow_info}"
            )
            assert arrow_info["ariaSelected"] == "true" and arrow_info["tabindex"] == "0"
            assert arrow_info["hasOutline"], f"Missing visible focus ring on Cargo.toml tab: {arrow_info['outline']}"
            assert "gix-ref" in (page.locator("#bridge-diff-body").text_content() or "")
            page.keyboard.press("ArrowLeft")
            assert page.evaluate("document.activeElement && document.activeElement.getAttribute('data-diff-file-path')") == "src/git/bridge.rs"

            # Verify zero unfocusable scrollable regions
            unfocusable = page.evaluate(
                """() => {
                    const focusableSel = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
                    const bad = [];
                    for (const el of document.querySelectorAll('#view-git-bridge *')) {
                        const style = window.getComputedStyle(el);
                        const overflowX = style.overflowX === 'auto' || style.overflowX === 'scroll';
                        const overflowY = style.overflowY === 'auto' || style.overflowY === 'scroll';
                        if (!overflowX && !overflowY) continue;
                        const rect = el.getBoundingClientRect();
                        if (rect.width === 0 || rect.height === 0) continue;
                        const scrollsX = overflowX && el.scrollWidth > el.clientWidth + 1;
                        const scrollsY = overflowY && el.scrollHeight > el.clientHeight + 1;
                        if (!scrollsX && !scrollsY) continue;
                        if (!el.matches(focusableSel) && !el.querySelector(focusableSel)) {
                            bad.push({ tag: el.tagName, id: el.id || null, className: el.className || null });
                        }
                    }
                    return bad;
                }"""
            )
            assert not unfocusable, f"Unfocusable scrollable regions in Git Bridge: {unfocusable}"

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
    print("PASS: Git Bridge interactive colocation workbench verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
