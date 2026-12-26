#!/usr/bin/env python3
"""Playwright 1280x800 verification for the coupled Home file-diff workbench & scrubbable action graph."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent
try:
    from docs.prototypes.home_workbench_live_regions import (
        assert_aria_state_api_mounted,
        assert_live_regions_mounted,
        verify_other_prototypes_live_regions,
        wait_for_live_text,
    )
except ModuleNotFoundError:
    from home_workbench_live_regions import (
        assert_aria_state_api_mounted,
        assert_live_regions_mounted,
        verify_other_prototypes_live_regions,
        wait_for_live_text,
    )


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _new_tracked_page(browser, width: int = 1280, height: int = 800):
    page = browser.new_page(viewport={"width": width, "height": height})
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    return page, console_errors, page_errors


def verify_dag_zoom_resize_and_keyboard_scroll(
    browser, port: int, screenshots_dir: Path | None
) -> None:
    # 1. Measure 1280x800 baseline and verify 200% root text resize (WCAG 2.2 SC 1.4.4)
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

    baseline = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const tooltipText = document.querySelector('#dag-tooltip-text');
            const bodyFontSize = parseFloat(window.getComputedStyle(document.body).fontSize);
            return {
                pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                bodyFontSize,
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                svgRect: svg.getBoundingClientRect(),
                labelHeight: label.getBoundingClientRect().height,
                tooltipTextHeight: tooltipText.getBoundingClientRect().height,
            };
        }"""
    )
    assert not baseline["pageOverflow"], "Home.html has horizontal overflow at 1280x800"
    assert abs(baseline["bodyFontSize"] - 13.0) <= 0.2, (
        f"Expected 13px effective body font size at 16px root, got {baseline['bodyFontSize']}"
    )
    assert baseline["containerScrollWidth"] <= baseline["containerClientWidth"], (
        f"Expected .svg-dag-container to fit without horizontal scroll at 1280x800, got {baseline}"
    )

    # Apply 200% root text resize and verify DAG SVG + text scale uniformly without clipping
    page.evaluate("() => { document.documentElement.style.fontSize = '200%'; }")
    resized = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const svgRect = svg.getBoundingClientRect();
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const labelRect = label.getBoundingClientRect();
            const tooltip = document.querySelector('#dag-tooltip');
            const tooltipRect = tooltip.getBoundingClientRect();
            const tooltipText = document.querySelector('#dag-tooltip-text');
            const tooltipTextRect = tooltipText.getBoundingClientRect();
            return {
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                svgWidth: svgRect.width,
                svgHeight: svgRect.height,
                labelHeight: labelRect.height,
                tooltipTextHeight: tooltipTextRect.height,
                labelInsideSvg:
                    labelRect.top >= svgRect.top - 1 &&
                    labelRect.bottom <= svgRect.bottom + 1 &&
                    labelRect.left >= svgRect.left - 1 &&
                    labelRect.right <= svgRect.right + 1,
                tooltipInsideSvg:
                    tooltipRect.top >= svgRect.top - 1 &&
                    tooltipRect.bottom <= svgRect.bottom + 1 &&
                    tooltipRect.left >= svgRect.left - 1 &&
                    tooltipRect.right <= svgRect.right + 1,
                tooltipTextInsideTooltip:
                    tooltipTextRect.left >= tooltipRect.left - 1 &&
                    tooltipTextRect.right <= tooltipRect.right + 1 &&
                    tooltipTextRect.top >= tooltipRect.top - 1 &&
                    tooltipTextRect.bottom <= tooltipRect.bottom + 1,
            };
        }"""
    )
    assert resized["containerScrollWidth"] > resized["containerClientWidth"], (
        f"Expected .svg-dag-container to scroll horizontally at 200% text resize, got {resized}"
    )
    assert abs(resized["svgWidth"] - 2304) <= 2 and abs(resized["svgHeight"] - 260) <= 2, (
        f"Expected #dag-svg to scale to ~2304x260px at 200% text resize, got {resized}"
    )
    assert resized["labelHeight"] >= baseline["labelHeight"] * 1.85, (
        f"Expected .dag-label height to roughly double at 200% text resize: "
        f"baseline={baseline['labelHeight']}, resized={resized['labelHeight']}"
    )
    assert resized["tooltipTextHeight"] >= baseline["tooltipTextHeight"] * 1.85, (
        f"Expected #dag-tooltip-text height to roughly double at 200% text resize: "
        f"baseline={baseline['tooltipTextHeight']}, resized={resized['tooltipTextHeight']}"
    )
    assert resized["labelInsideSvg"], f".dag-label clipped outside #dag-svg at 200% text resize: {resized}"
    assert resized["tooltipInsideSvg"], f"#dag-tooltip clipped outside #dag-svg at 200% text resize: {resized}"
    assert resized["tooltipTextInsideTooltip"], (
        f"#dag-tooltip-text clipped outside #dag-tooltip at 200% text resize: {resized}"
    )

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator("#timeline-scrubber").dispatch_event("input")
        page.locator(".action-graph-timeline").scroll_into_view_if_needed()
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        page.locator(".action-graph-timeline").screenshot(
            path=str(screenshots_dir / "home-workbench-dag-200pct-text.png")
        )

    assert not console_errors, f"200% text resize console errors: {console_errors}"
    assert not page_errors, f"200% text resize page errors: {page_errors}"
    page.close()

    # 2. Verify 320x600 reflow (400% zoom), keyboard scrolling, and active-node scroll-into-view
    page = browser.new_page(viewport={"width": 320, "height": 600})
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

    narrow = page.evaluate(
        """() => {
            const container = document.querySelector('.svg-dag-container');
            const svg = document.querySelector('#dag-svg');
            const label = document.querySelector('.dag-node.is-selected .dag-label');
            const node = document.querySelector('.dag-node.is-selected');
            return {
                pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                windowScrollY: window.scrollY,
                tabIndex: container.getAttribute('tabindex'),
                role: container.getAttribute('role'),
                ariaLabel: container.getAttribute('aria-label'),
                containerScrollWidth: container.scrollWidth,
                containerClientWidth: container.clientWidth,
                containerScrollLeft: container.scrollLeft,
                svgWidth: svg.getBoundingClientRect().width,
                svgHeight: svg.getBoundingClientRect().height,
                labelHeight: label.getBoundingClientRect().height,
                nodeHeight: node.getBoundingClientRect().height,
            };
        }"""
    )
    assert not narrow["pageOverflow"], f"Home.html has outer horizontal overflow at 320x600: {narrow}"
    assert narrow["windowScrollY"] == 0, f"Initial load should not vertically scroll page at 320x600: {narrow}"
    assert narrow["tabIndex"] == "0", f"Expected tabindex='0' on .svg-dag-container, got {narrow}"
    assert narrow["role"] == "region", f"Expected role='region' on .svg-dag-container, got {narrow}"
    assert narrow["ariaLabel"] == "Revision Action Graph timeline", (
        f"Expected aria-label='Revision Action Graph timeline', got {narrow}"
    )
    assert narrow["containerScrollWidth"] > narrow["containerClientWidth"], (
        f"Expected .svg-dag-container to scroll horizontally at 320x600, got {narrow}"
    )
    assert narrow["labelHeight"] >= 10.0, (
        f"Expected .dag-label height >= 10px at 320x600, got {narrow['labelHeight']}"
    )
    assert narrow["nodeHeight"] >= 40.0, (
        f"Expected .dag-node height >= 40px at 320x600, got {narrow['nodeHeight']}"
    )

    # Keyboard focus ring and Left/Right arrow scrolling on .svg-dag-container
    dag_container = page.locator(".svg-dag-container")
    dag_container.scroll_into_view_if_needed()
    # Tab from the last focusable element before .svg-dag-container so :focus-visible triggers
    page.locator(".ord-verb-btn").last.focus()
    for _ in range(15):
        page.keyboard.press("Tab")
        is_container = page.evaluate(
            "() => document.activeElement === document.querySelector('.svg-dag-container')"
        )
        if is_container:
            break
    focus_style = page.evaluate(
        """() => {
            const active = document.activeElement;
            const style = window.getComputedStyle(active);
            return {
                isContainer: active === document.querySelector('.svg-dag-container'),
                outlineStyle: style.outlineStyle,
                outlineWidth: style.outlineWidth,
                outlineColor: style.outlineColor,
            };
        }"""
    )
    assert focus_style["isContainer"], f"Expected Tab to focus .svg-dag-container, got {focus_style}"
    assert focus_style["outlineStyle"] == "solid" and focus_style["outlineWidth"] == "2px", (
        f"Expected 2px solid focus ring on .svg-dag-container, got {focus_style}"
    )
    assert focus_style["outlineColor"] == "rgb(33, 81, 218)", (
        f"Expected #2151DA focus ring on .svg-dag-container, got {focus_style}"
    )

    scroll_before = dag_container.evaluate("el => el.scrollLeft")
    page.keyboard.press("ArrowLeft")
    page.wait_for_function(
        "(prev) => document.querySelector('.svg-dag-container').scrollLeft < prev",
        arg=scroll_before,
        timeout=3000,
    )
    page.wait_for_timeout(300)
    scroll_after_left = dag_container.evaluate("el => el.scrollLeft")
    assert scroll_after_left < scroll_before, (
        f"Expected ArrowLeft to scroll .svg-dag-container left: before={scroll_before}, after={scroll_after_left}"
    )
    page.keyboard.press("ArrowRight")
    page.wait_for_function(
        "(prev) => document.querySelector('.svg-dag-container').scrollLeft > prev",
        arg=scroll_after_left,
        timeout=3000,
    )
    scroll_after_right = dag_container.evaluate("el => el.scrollLeft")
    assert scroll_after_right > scroll_after_left, (
        f"Expected ArrowRight to scroll .svg-dag-container right: "
        f"left={scroll_after_left}, right={scroll_after_right}"
    )

    def assert_selected_node_visible_in_container(step_label: str) -> None:
        vis = page.evaluate(
            """() => {
                const container = document.querySelector('.svg-dag-container');
                const cRect = container.getBoundingClientRect();
                const node = document.querySelector('.dag-node.is-selected');
                const nRect = node.getBoundingClientRect();
                const tooltip = document.querySelector('#dag-tooltip');
                const tRect = tooltip.getBoundingClientRect();
                return {
                    scrollLeft: container.scrollLeft,
                    cLeft: cRect.left,
                    cRight: cRect.right,
                    nLeft: nRect.left,
                    nRight: nRect.right,
                    tLeft: tRect.left,
                    tRight: tRect.right,
                };
            }"""
        )
        assert vis["nLeft"] >= vis["cLeft"] - 2 and vis["nRight"] <= vis["cRight"] + 2, (
            f"{step_label}: selected .dag-node not visible inside .svg-dag-container: {vis}"
        )
        assert vis["tLeft"] >= vis["cLeft"] - 2 and vis["tRight"] <= vis["cRight"] + 2, (
            f"{step_label}: #dag-tooltip not visible inside .svg-dag-container: {vis}"
        )

    # Scrubbing to #4089 (leftmost) and #4092 (rightmost) keeps selected node and tooltip visible
    page.locator("#timeline-scrubber").fill("0")
    page.locator("#timeline-scrubber").dispatch_event("input")
    assert_selected_node_visible_in_container("scrub to #4089")

    page.locator("#timeline-scrubber").fill("3")
    page.locator("#timeline-scrubber").dispatch_event("input")
    assert_selected_node_visible_in_container("scrub to #4092")

    # Running ord undo --run 8f2a from #4092 scrolls back to parent #4091 and keeps it visible
    page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run 8f2a']").click()
    assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
    assert_selected_node_visible_in_container("ord undo --run 8f2a (#4091)")

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.locator(".action-graph-timeline").scroll_into_view_if_needed()
        page.evaluate("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)))")
        page.screenshot(path=str(screenshots_dir / "home-workbench-320px-dag.png"), full_page=False)

    assert not console_errors, f"320x600 console errors: {console_errors}"
    assert not page_errors, f"320x600 page errors: {page_errors}"
    page.close()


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
            page, console_errors, page_errors = _new_tracked_page(browser)
            page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")

            # 1. Verify zero horizontal overflow at 1280x800 and two-tier geometry
            assert_live_regions_mounted(page, "Home.html")
            assert_aria_state_api_mounted(page, "Home.html")
            # Initial page load must not announce status or alert messages
            page.wait_for_timeout(100)
            assert (page.locator("#ord-live-status").text_content() or "") == ""
            assert (page.locator("#ord-live-alert").text_content() or "") == ""
            output_in_live = page.evaluate(
                """() => Boolean(document.querySelector('#command-output-pre').closest('[aria-live], [role="status"], [role="alert"]'))"""
            )
            assert not output_in_live, "#command-output-pre must stay outside live regions"
            assert not page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth"), (
                "Home.html has horizontal overflow at 1280x800"
            )

            widths = page.evaluate(
                """() => ({
                    shell: document.querySelector('.workspace-shell').getBoundingClientRect().width,
                    left: document.querySelector('.file-tree-panel').getBoundingClientRect().width,
                    right: document.querySelector('.diff-command-pane').getBoundingClientRect().width,
                    graph: document.querySelector('.action-graph-timeline').getBoundingClientRect().width
                })"""
            )
            assert abs(widths["left"] - 300) <= 1, f"Expected 300px Working Copy panel, got {widths['left']}"
            assert abs(widths["right"] - 940) <= 4, f"Expected ~940px Diff panel, got {widths['right']}"
            assert abs(widths["graph"] - widths["shell"]) <= 1, f"Expected full-width Action Graph, got {widths}"

            # Initial state checks (#4091 selected, auto-snapshot working copy with 2 modified files, no staging UI)
            assert page.locator(".stage-checkbox").count() == 0, "Git staging checkboxes must not exist in Home.html"
            assert page.locator("#btn-stage-hunk").count() == 0, "Stage Hunk button must not exist in Home.html"
            assert page.locator("#wc-change-counter").text_content() == "2 modified"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "#4091 Agent Run #8f2a" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 3 / 4 (#4091)"
            assert page.locator("#timeline-scrubber").get_attribute("aria-valuetext") == "Rev 3 of 4, #4091 Agent Run #8f2a"
            initial_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert initial_json["head"] == "#4091"
            assert initial_json["changes"] == [
                {"path": "src/auth/token.rs", "kind": "modified"},
                {"path": "src/auth/session.rs", "kind": "modified"},
            ]
            assert initial_json["conflicts"] == []
            assert "staged" not in initial_json

            if screenshots_dir is not None:
                screenshots_dir.mkdir(parents=True, exist_ok=True)
                page.screenshot(path=str(screenshots_dir / "home-workbench-default.png"), full_page=False)

            # 1b. Keyboard Tab navigation reaches the skip link and every topbar control with a 2px #2151DA focus ring
            expected_topbar = [
                ("a.skip-link", "Skip to main content link"),
                ("a.wordmark", "Ordinality wordmark link"),
                ("#repo-selector", "Repository selector"),
                ("#command-palette-input", "Command palette input"),
                ("#command-run-btn", "Command run button"),
            ]
            for selector, label in expected_topbar:
                page.keyboard.press("Tab")
                focus_info = page.evaluate(
                    """(sel) => {
                        const active = document.activeElement;
                        if (!active) return null;
                        const style = window.getComputedStyle(active);
                        return {
                            matches: active.matches(sel),
                            tag: active.tagName,
                            id: active.id,
                            outlineStyle: style.outlineStyle,
                            outlineWidth: style.outlineWidth,
                            outlineColor: style.outlineColor,
                            outlineOffset: style.outlineOffset,
                        };
                    }""",
                    selector,
                )
                assert focus_info is not None and focus_info["matches"], f"Expected Tab to focus {label}, got {focus_info}"
                assert focus_info["outlineStyle"] == "solid", f"Expected solid focus ring on {label}, got {focus_info}"
                assert focus_info["outlineWidth"] == "2px", f"Expected 2px focus ring on {label}, got {focus_info}"
                assert focus_info["outlineColor"] == "rgb(33, 81, 218)", f"Expected #2151DA ring on {label}, got {focus_info}"
                if screenshots_dir is not None and selector == "#command-palette-input":
                    page.screenshot(
                        path=str(screenshots_dir / "home-workbench-topbar-focus.png"),
                        full_page=False,
                    )

            # 2. Verify WCAG 2.2 SC 2.5.8 24x24px target floor and non-overlapping Run button
            target_metrics = page.evaluate(
                """() => {
                    const rect = (el) => {
                        const r = el.getBoundingClientRect();
                        return { width: r.width, height: r.height, left: r.left, right: r.right, top: r.top, bottom: r.bottom };
                    };
                    return {
                        runBtn: rect(document.querySelector('#command-run-btn')),
                        cmdInput: rect(document.querySelector('#command-palette-input')),
                        fileBtns: Array.from(document.querySelectorAll('.file-select-btn')).map(rect),
                        hunkBtns: Array.from(document.querySelectorAll('.btn-hunk')).map(rect),
                    };
                }"""
            )
            assert target_metrics["runBtn"]["width"] >= 24 and target_metrics["runBtn"]["height"] >= 24, (
                f"Expected #command-run-btn >= 24x24px, got {target_metrics['runBtn']}"
            )
            assert target_metrics["cmdInput"]["right"] <= target_metrics["runBtn"]["left"], (
                f"Expected #command-run-btn not to overlap #command-palette-input: {target_metrics}"
            )
            assert len(target_metrics["fileBtns"]) == 3
            for r in target_metrics["fileBtns"] + target_metrics["hunkBtns"]:
                assert r["width"] >= 24 and r["height"] >= 24, f"Expected control >= 24x24px, got {r}"

            # 3. Clicking Revert Hunk and Restore Hunk updates working copy auto-snapshot status and output
            assert page.locator("#hunk-status-badge").text_content() == "MODIFIED"
            assert page.locator("#btn-revert-hunk").text_content() == "Revert Hunk"
            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "REVERTED"
            assert page.locator("#btn-revert-hunk").text_content() == "Restore Hunk"
            assert page.locator("#wc-change-counter").text_content() == "1 modified"
            revert_output = page.locator("#command-output-pre").text_content() or ""
            assert "Reverted hunk" in revert_output
            wait_for_live_text(page, "#ord-live-status", "Reverted hunk")

            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "MODIFIED"
            assert page.locator("#btn-revert-hunk").text_content() == "Revert Hunk"
            assert page.locator("#wc-change-counter").text_content() == "2 modified"
            wait_for_live_text(page, "#ord-live-status", "Restored hunk")

            # Select src/auth/session.rs and verify diff switches, live announcement fires, & Revert/Restore Hunk updates change counter
            page.locator(".file-row[data-file='src/auth/session.rs']").click()
            assert page.locator("#active-file-label").text_content() == "src/auth/session.rs"
            assert "Duration::hours(12)" in (page.locator("#diff-lines").text_content() or "")
            wait_for_live_text(page, "#ord-live-status", "Selected src/auth/session.rs (1 diff hunk).")
            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "REVERTED"
            assert page.locator("#wc-change-counter").text_content() == "1 modified"
            # Restore hunk so state is clean for subsequent checks
            page.locator("#btn-revert-hunk").click()
            assert page.locator("#hunk-status-badge").text_content() == "MODIFIED"
            assert page.locator("#wc-change-counter").text_content() == "2 modified"

            # 4. Clicking DAG nodes and scrubbing timeline synchronizes revision, file tree, and diff
            page.locator(".dag-node[data-id='#4092']").click()
            assert "#4092 Human Checkpoint" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 4 / 4 (#4092)"
            assert page.locator("#timeline-scrubber").get_attribute("aria-valuetext") == "Rev 4 of 4, #4092 Human Checkpoint"
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4092"
            assert page.locator("#active-file-label").text_content() == "src/auth/session.rs"
            assert "require_same_site_strict" in (page.locator("#diff-lines").text_content() or "")

            # Scrub back to #4090 via timeline range input
            page.locator("#timeline-scrubber").fill("1")
            page.locator("#timeline-scrubber").dispatch_event("input")
            assert "#4090 .git Sync" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#scrubber-readout").text_content() == "Rev 2 / 4 (#4090)"
            assert page.locator("#timeline-scrubber").get_attribute("aria-valuetext") == "Rev 2 of 4, #4090 .git Sync"
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4090"

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-scrubbed-4090.png"), full_page=False)

            # Click #4091 node to return to Agent Run #8f2a
            page.locator(".dag-node[data-id='#4091']").click()
            assert "#4091 Agent Run #8f2a" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#timeline-scrubber").get_attribute("aria-valuetext") == "Rev 3 of 4, #4091 Agent Run #8f2a"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "Duration::seconds(15)" in (page.locator("#diff-lines").text_content() or "")

            # 5. Live ord verb buttons, dynamic ord save graph expansion, & target-aware ord undo
            page.locator(".ord-verb-btn[data-ord-cmd='ord status']").click()
            status_announcement = wait_for_live_text(page, "#ord-live-status", "ord status exited 0")
            assert "{" not in status_announcement, "ord status live announcement must not recite raw JSON"

            page.locator(".ord-verb-btn[data-ord-cmd='ord log']").click()
            log_out = page.locator("#command-output-pre").text_content() or ""
            assert "@ #4091 Agent Run #8f2a" in log_out
            assert "o #4090 .git Sync" in log_out
            wait_for_live_text(page, "#ord-live-status", "ord log exited 0")

            page.locator(".ord-verb-btn[data-ord-cmd='ord proof verify']").click()
            proof_out = page.locator("#command-output-pre").text_content() or ""
            assert "Proof OK (offline)" in proof_out
            assert "ML-DSA-87 + ECDSA P-384" in proof_out
            assert "SHA-384" in proof_out
            assert "Ed25519" not in proof_out
            assert "BLAKE3" not in proof_out
            assert "sha384:" in proof_out
            wait_for_live_text(page, "#ord-live-status", "Proof OK (offline)")

            # ord save mutates revision graph, expands scrubber max/readout, updates HEAD, and appears in ord log
            assert page.locator(".dag-node").count() == 4
            assert page.locator("#timeline-scrubber").get_attribute("max") == "3"
            page.locator(".ord-verb-btn[data-ord-cmd='ord save']").click()
            save_out = page.locator("#command-output-pre").text_content() or ""
            assert "Saved local snapshot #4093" in save_out
            wait_for_live_text(page, "#ord-live-status", "Saved local snapshot #4093")
            assert page.locator(".dag-node").count() == 5
            assert page.locator(".dag-node[data-id='#4093']").count() == 1
            assert page.locator("#timeline-scrubber").get_attribute("max") == "4"
            assert page.locator("#scrubber-readout").text_content() == "Rev 5 / 5 (#4093)"
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4093"
            assert "#4093 Local Snapshot" in (page.locator("#selected-revision-summary").text_content() or "")
            assert page.locator("#hunk-status-badge").text_content() == "MODIFIED"
            assert page.locator("#btn-revert-hunk").text_content() == "Revert Hunk"

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-after-save.png"), full_page=False)

            page.locator(".ord-verb-btn[data-ord-cmd='ord log']").click()
            log_after_save = page.locator("#command-output-pre").text_content() or ""
            assert log_after_save.splitlines()[0].startswith("@ #4093 Local Snapshot"), (
                f"Expected #4093 Local Snapshot at top of ord log, got: {log_after_save}"
            )

            # 5b. Repository switching loads distinct workspace state and preserves session edits on return
            page.locator("#repo-selector").select_option("my-team/core-sdk@main")
            assert page.locator("#wc-head-label").text_content() == "HEAD: #2203"
            assert page.locator("#active-file-label").text_content() == "crates/sdk/src/verify.rs"
            assert "ord-proof-v0" in (page.locator("#diff-lines").text_content() or "")
            assert page.locator(".dag-node").count() == 3
            assert page.locator(".dag-node[data-id='#2203']").count() == 1
            assert page.locator("#timeline-scrubber").get_attribute("max") == "2"
            assert page.locator("#scrubber-readout").text_content() == "Rev 3 / 3 (#2203)"
            sdk_json = json.loads(page.locator("#command-output-pre").text_content() or "{}")
            assert sdk_json["repo"] == "my-team/core-sdk"
            assert sdk_json["branch"] == "main"
            assert sdk_json["head"] == "#2203"
            assert "staged" not in sdk_json
            assert sdk_json["changes"] == [
                {"path": "crates/sdk/src/signer.rs", "kind": "modified"},
                {"path": "crates/sdk/src/verify.rs", "kind": "modified"},
            ]

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-core-sdk.png"), full_page=False)

            page.locator("#repo-selector").select_option("my-team/app-repo@feat/auth-v2")
            assert page.locator("#wc-head-label").text_content() == "HEAD: #5103"
            assert page.locator("#active-file-label").text_content() == "src/auth/oauth2.rs"
            assert page.locator(".dag-node").count() == 3
            assert page.locator("#scrubber-readout").text_content() == "Rev 3 / 3 (#5103)"

            # Switching back to my-team/app-repo@main restores #4093 snapshot from earlier in session
            page.locator("#repo-selector").select_option("my-team/app-repo@main")
            assert page.locator(".dag-node").count() == 5
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4093"
            assert page.locator("#scrubber-readout").text_content() == "Rev 5 / 5 (#4093)"

            # 5c. Target-aware ord undo --run 8f2a from #4092 reverts #4092 and moves HEAD to #4091 (leaving #4091 active)
            page.locator(".dag-node[data-id='#4092']").click()
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4092"
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run 8f2a']").click()
            undo_4092_out = page.locator("#command-output-pre").text_content() or ""
            assert "Reverted Human Checkpoint (#4092)" in undo_4092_out
            assert "#4091" in undo_4092_out
            assert page.locator("#wc-head-label").text_content() == "HEAD: #4091"
            assert page.locator("#active-file-label").text_content() == "src/auth/token.rs"
            assert "is-reverted" in (page.locator(".dag-node[data-id='#4092']").get_attribute("class") or "")
            assert "is-reverted" not in (page.locator(".dag-node[data-id='#4091']").get_attribute("class") or "")
            wait_for_live_text(page, "#ord-live-status", "Reverted Human Checkpoint (#4092)")

            page.locator(".ord-verb-btn[data-ord-cmd='ord log']").click()
            log_after_undo = page.locator("#command-output-pre").text_content() or ""
            assert "o #4092 Human Checkpoint [human:dan] [reverted]" in log_after_undo
            assert "@ #4091 Agent Run #8f2a [agent:refactor-bot] (HEAD)" in log_after_undo

            if screenshots_dir is not None:
                page.screenshot(path=str(screenshots_dir / "home-workbench-after-undo.png"), full_page=False)

            # Attempting ord undo --run 8f2a on already-reverted #4092 returns exit 1
            page.locator(".dag-node[data-id='#4092']").click()
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run 8f2a']").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "already reverted" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-alert", "already reverted")

            # Attempting ord undo --run 8f2a on root revision #4089 returns exit 1
            page.locator(".dag-node[data-id='#4089']").click()
            page.locator(".ord-verb-btn[data-ord-cmd='ord undo --run 8f2a']").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            assert "root revision #4089" in (page.locator("#command-output-pre").text_content() or "")
            wait_for_live_text(page, "#ord-live-alert", "root revision #4089")

            # Repeated ord save (>5 nodes) scrolls only inside .svg-dag-container with zero page overflow
            page.locator(".dag-node[data-id='#4093']").click()
            page.locator(".ord-verb-btn[data-ord-cmd='ord save']").click()
            assert page.locator(".dag-node").count() == 6
            assert page.locator("#scrubber-readout").text_content() == "Rev 6 / 6 (#4094)"
            scroll_metrics = page.evaluate(
                """() => {
                    const container = document.querySelector('.svg-dag-container');
                    return {
                        pageOverflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
                        containerOverflow: container.scrollWidth > container.clientWidth,
                    };
                }"""
            )
            assert not scroll_metrics["pageOverflow"], f"Page overflowed horizontally at 6 DAG nodes: {scroll_metrics}"
            assert scroll_metrics["containerOverflow"], (
                f"Expected .svg-dag-container to scroll horizontally when >5 nodes exist: {scroll_metrics}"
            )

            # 6. Triggering exit 1 error announces assertively via role="alert" without moving focus
            page.locator("#command-palette-input").fill("ord unknown-cmd")
            page.locator("#command-run-btn").click()
            assert page.locator("#cmd-status-code").text_content() == "exit 1"
            wait_for_live_text(page, "#ord-live-alert", 'Unknown command: "ord unknown-cmd"')

            # Verify zero horizontal overflow remains after live announcements
            overflow_after = page.evaluate(
                "document.documentElement.scrollWidth > document.documentElement.clientWidth"
            )
            assert not overflow_after, "Home.html has horizontal overflow after live announcements"

            verify_dag_zoom_resize_and_keyboard_scroll(browser, port, screenshots_dir)
            verify_reverted_contrast_and_dag_markers(browser, port, screenshots_dir)
            verify_other_prototypes_live_regions(browser, port)

            browser.close()
    finally:
        server.shutdown()
        server.server_close()

    assert not console_errors, f"Console errors encountered: {console_errors}"
    assert not page_errors, f"Page errors encountered: {page_errors}"
    print("PASS: all Playwright 1280x800 Home workbench assertions succeeded.")


def verify_reverted_contrast_and_dag_markers(
    browser, port: int, screenshots_dir: Path | None
) -> None:
    """Verify WCAG 2.2 contrast on reverted diff lines and non-color cues on reverted DAG nodes."""
    contrast_js = """(selector) => {
        function parseRgb(str) {
            const m = /rgba?\\(\\s*(\\d+)\\s*,\\s*(\\d+)\\s*,\\s*(\\d+)/i.exec(str || '');
            return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
        }
        function luminance(rgb) {
            const lin = rgb.map((v) => {
                const c = v / 255;
                return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
            });
            return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
        }
        function ratio(fg, bg) {
            const l1 = luminance(fg);
            const l2 = luminance(bg);
            const lighter = Math.max(l1, l2);
            const darker = Math.min(l1, l2);
            return (lighter + 0.05) / (darker + 0.05);
        }
        const wrap = document.querySelector(selector);
        if (!wrap) return { found: false };
        const wrapOpacity = parseFloat(getComputedStyle(wrap).opacity);
        const rows = Array.from(wrap.querySelectorAll('.diff-line')).map((row) => {
            const rowStyle = getComputedStyle(row);
            const bg = parseRgb(rowStyle.backgroundColor);
            const codeEl = row.querySelector('.line-code');
            const codeStyle = getComputedStyle(codeEl);
            const codeFg = parseRgb(codeStyle.color);
            const nums = Array.from(row.querySelectorAll('.line-num')).map((num) => {
                const ns = getComputedStyle(num);
                const nfg = parseRgb(ns.color);
                return {
                    text: num.textContent,
                    decoration: ns.textDecorationLine,
                    contrast: nfg && bg ? Number(ratio(nfg, bg).toFixed(2)) : 0,
                };
            });
            return {
                classes: row.className,
                codeDecoration: codeStyle.textDecorationLine,
                codeContrast: codeFg && bg ? Number(ratio(codeFg, bg).toFixed(2)) : 0,
                nums,
            };
        });
        return { found: true, wrapOpacity, rows };
    }"""

    dag_node_js = """(nodeId) => {
        const g = document.querySelector(`.dag-node[data-id="${nodeId}"]`);
        if (!g) return { found: false };
        const dot = g.querySelector('.dag-dot');
        const marks = g.querySelectorAll('line.dag-reverted-mark');
        const label = g.querySelector('.dag-label');
        return {
            found: true,
            classes: g.getAttribute('class') || '',
            ariaLabel: g.getAttribute('aria-label') || '',
            dotDasharray: dot ? dot.getAttribute('stroke-dasharray') : null,
            markCount: marks.length,
            labelText: label ? label.textContent : '',
            labelAriaHidden: label ? label.getAttribute('aria-hidden') : null,
        };
    }"""

    for route, diff_selector, undo_selector, shot_prefix in (
        ("Home.html", "#diff-lines.is-reverted", ".ord-verb-btn[data-ord-cmd='ord undo --run 8f2a']", "home"),
        ("index.html#working-copy", "#view-working-copy .diff-lines.is-reverted", "#view-working-copy .ord-verb-btn[data-ord-cmd='ord undo --run 8f2a']", "working-copy"),
    ):
        ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        page = ctx.new_page()
        page.goto(f"http://127.0.0.1:{port}/{route}", wait_until="load")

        revert_btn = page.locator("[data-hunk-action='revert']").first
        revert_btn.click()
        diff_report = page.evaluate(contrast_js, diff_selector)
        assert diff_report["found"], f"{route}: missing reverted diff block ({diff_selector})"
        assert diff_report["wrapOpacity"] == 1.0, f"{route}: expected opacity 1.0, got {diff_report}"
        assert len(diff_report["rows"]) > 0
        for row in diff_report["rows"]:
            assert row["codeContrast"] >= 4.5, f"{route}: reverted code contrast < 4.5: {row}"
            assert "line-through" in row["codeDecoration"], f"{route}: missing line-through on .line-code: {row}"
            for num in row["nums"]:
                assert num["contrast"] >= 4.5, f"{route}: reverted line-num contrast < 4.5: {num}"
                assert num["decoration"] == "none", f"{route}: line-num should not have strikethrough: {num}"

        page.locator(undo_selector).click()
        unselected = page.evaluate(dag_node_js, "#4091")
        assert unselected["found"] and "is-reverted" in unselected["classes"], f"{route}: {unselected}"
        assert "is-selected" not in unselected["classes"], f"{route}: expected #4091 unselected: {unselected}"
        assert unselected["dotDasharray"] == "3 2", f"{route}: expected dashed stroke on #4091: {unselected}"
        assert unselected["markCount"] == 2, f"{route}: expected 2 cross lines on #4091: {unselected}"
        assert "(reverted)" in unselected["labelText"], f"{route}: expected visible (reverted) label: {unselected}"
        assert unselected["labelAriaHidden"] == "true", f"{route}: expected aria-hidden on SVG label: {unselected}"
        assert unselected["ariaLabel"].count("(reverted)") == 1, f"{route}: duplicate (reverted) in aria-label: {unselected}"

        if screenshots_dir is not None:
            page.screenshot(path=str(screenshots_dir / f"{shot_prefix}-reverted-unselected.png"), full_page=False)

        page.locator(".dag-node[data-id='#4091']").click()
        selected = page.evaluate(dag_node_js, "#4091")
        assert "is-selected" in selected["classes"] and "is-reverted" in selected["classes"], f"{route}: {selected}"
        assert selected["dotDasharray"] == "3 2", f"{route}: expected dashed stroke on selected #4091: {selected}"
        assert selected["markCount"] == 2, f"{route}: expected 2 cross lines on selected #4091: {selected}"
        assert "(reverted)" in selected["labelText"], f"{route}: expected visible (reverted) on selected #4091: {selected}"
        assert selected["ariaLabel"].count("(reverted)") == 1, f"{route}: duplicate (reverted) in selected aria-label: {selected}"

        if screenshots_dir is not None and shot_prefix == "home":
            page.screenshot(path=str(screenshots_dir / f"{shot_prefix}-reverted-selected.png"), full_page=False)

        ctx.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Home workbench in Playwright at 1280x800.")
    parser.add_argument(
        "--screenshots-dir",
        type=Path,
        default=None,
        help="Optional directory to write 1280x800 verification PNG screenshots.",
    )
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
