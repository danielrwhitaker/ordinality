#!/usr/bin/env python3
"""Playwright verification for OrdFocusManager across all core and extended keyboard focus flows."""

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


def get_active_info(page) -> dict[str, object]:
    return page.evaluate(
        """() => {
            const el = document.activeElement;
            if (!el) return { tag: null };
            const style = window.getComputedStyle(el);
            const hasOutline = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0;
            const hasBoxShadow = Boolean(style.boxShadow && style.boxShadow !== 'none');
            return {
                tag: el.tagName,
                id: el.id || null,
                className: typeof el.className === 'string' ? el.className : null,
                disabled: Boolean(el.disabled),
                isBody: el === document.body || el === document.documentElement,
                dataConflictId: el.getAttribute('data-conflict-id'),
                dataProofId: el.getAttribute('data-proof-id'),
                dataChangeId: el.getAttribute('data-change-id'),
                dataRowAction: el.getAttribute('data-row-action'),
                dataHunkEditor: el.getAttribute('data-hunk-editor'),
                dataHunkAction: el.getAttribute('data-hunk-action'),
                dataFilePath: el.getAttribute('data-file-path'),
                dataFile: el.getAttribute('data-file'),
                dataStageCheckbox: el.getAttribute('data-stage-checkbox'),
                dataJsonKey: el.getAttribute('data-json-key'),
                dataCheckKey: el.getAttribute('data-check-key'),
                dataRehearseCandidate: el.getAttribute('data-rehearse-candidate'),
                dataRehearseCell: el.getAttribute('data-rehearse-cell'),
                dataAgentRun: el.getAttribute('data-agent-run'),
                dataOplogId: el.getAttribute('data-oplog-id'),
                dataToggleKeyTrust: el.getAttribute('data-toggle-key-trust'),
                dataCliEntryId: el.getAttribute('data-cli-entry-id'),
                dataCliAction: el.getAttribute('data-cli-action'),
                hasIndicator: hasOutline || hasBoxShadow,
                outline: `${style.outlineStyle} ${style.outlineWidth} ${style.outlineColor}`,
                outlineOffset: style.outlineOffset,
                border: `${style.borderTopStyle} ${style.borderTopWidth} ${style.borderTopColor}`,
                boxShadow: style.boxShadow,
            };
        }"""
    )


def assert_focus_manager_loaded(page, label: str) -> None:
    loaded = page.evaluate(
        """() => Boolean(
            window.OrdFocusManager &&
            typeof window.OrdFocusManager.preserveFocus === 'function' &&
            typeof window.OrdFocusManager.moveFocusSafely === 'function'
        )"""
    )
    assert loaded, f"{label}: window.OrdFocusManager not loaded"


def activate_with_keyboard(page, locator, key: str = "Enter") -> dict[str, object]:
    """Focus a control via keyboard modality (Tab/focus) and activate with Enter or Space."""
    # Trigger keyboard modality before focusing target so :focus-visible matches faithfully.
    page.keyboard.press("Tab")
    locator.focus()
    page.keyboard.press(key)
    return get_active_info(page)


def verify_core_suite(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#conflict-resolver")

    # Flow 1: Conflict Queue (.queue-item-btn) preserves focus on Enter
    second_conflict = page.locator("#conflict-queue-list .queue-item-btn").nth(1)
    conflict_id = second_conflict.get_attribute("data-conflict-id")
    assert conflict_id, "Expected second conflict queue button to have data-conflict-id"
    info = activate_with_keyboard(page, second_conflict, "Enter")
    assert not info["isBody"], f"Conflict Queue dropped focus to BODY: {info}"
    assert info["dataConflictId"] == conflict_id, f"Expected focus on conflict {conflict_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on conflict queue button: {info}"

    # Switch back to first conflict (which has multiple hunks) for Flow 2
    first_conflict = page.locator("#conflict-queue-list .queue-item-btn").nth(0)
    activate_with_keyboard(page, first_conflict, "Enter")

    # Flow 2: Non-active .hunk-card textarea editor preserves focus and caret offset across re-render
    editor_1 = page.locator('textarea[data-hunk-editor="1"]')
    assert editor_1.count() == 1, "Expected second hunk textarea editor in Conflict Resolver"
    caret_before = page.evaluate(
        """() => {
            const editor = document.querySelector('textarea[data-hunk-editor="1"]');
            editor.focus();
            const offset = Math.min(5, (editor.value || '').length);
            editor.setSelectionRange(offset, offset);
            return offset;
        }"""
    )
    page.locator('.hunk-card[data-hunk-card-index="1"]').dispatch_event("click")
    info = get_active_info(page)
    assert not info["isBody"], f"Conflict Resolver hunk switch dropped focus to BODY: {info}"
    assert info["tag"] == "TEXTAREA" and info["dataHunkEditor"] == "1", (
        f"Expected focus on textarea[data-hunk-editor='1'], got {info}"
    )
    caret_after = page.evaluate(
        """() => {
            const editor = document.querySelector('textarea[data-hunk-editor="1"]');
            return editor ? { start: editor.selectionStart, end: editor.selectionEnd } : null;
        }"""
    )
    assert caret_after == {"start": caret_before, "end": caret_before}, (
        f"Expected caret offset {caret_before}, got {caret_after}"
    )

    # Flow 3: Git Bridge row actions (preview-import, re-park -> preview-import fallback, inspect-diff)
    page.locator('button.nav-tab[data-view="git-bridge"]').click()

    preview_btn = page.locator('button[data-change-id="ord-change-7c1b"][data-row-action="preview-import"]')
    info = activate_with_keyboard(page, preview_btn, "Enter")
    assert not info["isBody"], f"Git Bridge preview-import dropped focus to BODY: {info}"
    assert info["dataChangeId"] == "ord-change-7c1b" and info["dataRowAction"] == "preview-import", (
        f"Expected focus on preview-import button, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on preview-import: {info}"

    repark_btn = page.locator('button[data-change-id="ord-change-3e90"][data-row-action="re-park"]')
    info = activate_with_keyboard(page, repark_btn, "Enter")
    assert not info["isBody"], f"Git Bridge re-park dropped focus to BODY: {info}"
    assert info["dataChangeId"] == "ord-change-3e90" and info["dataRowAction"] == "preview-import", (
        f"Expected re-park fallback to preview-import on same row, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after re-park fallback: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-git-bridge-repark.png"), full_page=False)

    inspect_btn = page.locator('button[data-change-id="ord-change-7c1b"][data-row-action="inspect-diff"]')
    info = activate_with_keyboard(page, inspect_btn, "Enter")
    assert not info["isBody"], f"Git Bridge inspect-diff dropped focus to BODY: {info}"
    assert info["dataChangeId"] == "ord-change-7c1b" and info["dataRowAction"] == "inspect-diff", (
        f"Expected focus on inspect-diff button, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on inspect-diff: {info}"

    # Flow 4: Offline Proofs queue (.queue-item-btn) preserves focus on Enter
    page.locator('button.nav-tab[data-view="offline-proofs"]').click()
    second_proof = page.locator("#proof-bundles-list .queue-item-btn").nth(1)
    proof_id = second_proof.get_attribute("data-proof-id")
    assert proof_id, "Expected second proof bundle button to have data-proof-id"
    info = activate_with_keyboard(page, second_proof, "Enter")
    assert not info["isBody"], f"Offline Proofs queue dropped focus to BODY: {info}"
    assert info["dataProofId"] == proof_id, f"Expected focus on proof {proof_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on Offline Proofs button: {info}"

    # Flow 5: CLI drawer & Settings popover return focus to toggle buttons
    activate_with_keyboard(page, page.locator("#toggle-cli-btn"), "Enter")
    info = activate_with_keyboard(page, page.locator("#close-cli-btn"), "Enter")
    assert info["id"] == "toggle-cli-btn", f"Expected #close-cli-btn to return focus to #toggle-cli-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-cli-btn: {info}"

    activate_with_keyboard(page, page.locator("#toggle-settings-btn"), "Enter")
    info = activate_with_keyboard(page, page.locator("#close-settings-btn"), "Enter")
    assert info["id"] == "toggle-settings-btn", (
        f"Expected #close-settings-btn to return focus to #toggle-settings-btn, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-settings-btn: {info}"

    activate_with_keyboard(page, page.locator("#toggle-settings-btn"), "Enter")
    info = activate_with_keyboard(page, page.locator("#reset-fixtures-btn"), "Enter")
    assert info["id"] == "toggle-settings-btn", (
        f"Expected #reset-fixtures-btn to return focus to #toggle-settings-btn, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-settings-btn after reset: {info}"

    assert not console_errors, f"index.html console errors: {console_errors}"
    assert not page_errors, f"index.html page errors: {page_errors}"
    page.close()


def verify_home_workbench(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/Home.html", wait_until="load")
    assert_focus_manager_loaded(page, "Home.html")

    # Flow 6a: Revert Hunk preserves focus on #btn-revert-hunk
    info = activate_with_keyboard(page, page.locator("#btn-revert-hunk"), "Enter")
    assert not info["isBody"], f"Home #btn-revert-hunk dropped focus to BODY: {info}"
    assert info["id"] == "btn-revert-hunk" and info["dataHunkAction"] == "revert", (
        f"Expected focus on #btn-revert-hunk, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #btn-revert-hunk: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-home-revert-hunk.png"), full_page=False)

    # Flow 6b: Restore Hunk preserves focus on #btn-revert-hunk
    info = activate_with_keyboard(page, page.locator("#btn-revert-hunk"), "Enter")
    assert not info["isBody"], f"Home #btn-revert-hunk (restore) dropped focus to BODY: {info}"
    assert info["id"] == "btn-revert-hunk" and info["dataHunkAction"] == "revert", (
        f"Expected focus on #btn-revert-hunk after restore, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #btn-revert-hunk after restore: {info}"

    # Verify migrated renderFileTree still preserves focus on file selection buttons
    file_btn = page.locator("#file-tree-list .file-select-btn").nth(1)
    file_path = file_btn.get_attribute("data-file")
    info = activate_with_keyboard(page, file_btn, "Enter")
    assert info["dataFile"] == file_path, f"Expected file tree button focus on {file_path}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on file-select-btn: {info}"

    assert not console_errors, f"Home.html console errors: {console_errors}"
    assert not page_errors, f"Home.html page errors: {page_errors}"
    page.close()


def verify_action_log_workbench(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    page.goto(f"http://127.0.0.1:{port}/index.html#action-log", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#action-log")

    # Flow 7: Diff file switcher preserves focus on activated .diff-file-btn
    second_file = page.locator('#diff-file-switcher .diff-file-btn[data-file-path="src/auth/session.rs"]')
    assert second_file.count() == 1, "Expected .diff-file-btn with data-file-path='src/auth/session.rs'"
    info = activate_with_keyboard(page, second_file, "Enter")
    assert not info["isBody"], f"Action Log .diff-file-btn dropped focus to BODY: {info}"
    assert info["dataFilePath"] == "src/auth/session.rs", f"Expected focus on session.rs diff button, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on .diff-file-btn: {info}"

    # Flow 8: #cancel-undo-btn hides #dry-run-panel and returns focus to #preview-undo-btn
    activate_with_keyboard(page, page.locator("#preview-undo-btn"), "Enter")
    assert page.locator("#dry-run-panel").is_visible()
    info = activate_with_keyboard(page, page.locator("#cancel-undo-btn"), "Enter")
    assert not page.locator("#dry-run-panel").is_visible()
    assert not info["isBody"], f"#cancel-undo-btn dropped focus to BODY: {info}"
    assert info["id"] == "preview-undo-btn", f"Expected focus on #preview-undo-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on #preview-undo-btn: {info}"

    # Flow 9: #confirm-undo-btn disables itself and moves focus to #cancel-undo-btn
    activate_with_keyboard(page, page.locator("#preview-undo-btn"), "Enter")
    assert page.locator("#dry-run-panel").is_visible()
    info = activate_with_keyboard(page, page.locator("#confirm-undo-btn"), "Enter")
    assert page.locator("#confirm-undo-btn").is_disabled()
    assert not info["isBody"], f"#confirm-undo-btn dropped focus to BODY: {info}"
    assert info["id"] == "cancel-undo-btn", f"Expected focus on #cancel-undo-btn, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on #cancel-undo-btn: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-action-log-undo.png"), full_page=False)

    # Flow 10: #reset-filters-btn hides #empty-stream and moves focus to first visible .action-card-select
    page.locator(".filter-pill[data-filter='human']").click()
    page.locator("button.tree-node[data-node='agent:refactor-bot']").click()
    assert page.locator("#empty-stream").is_visible()
    info = activate_with_keyboard(page, page.locator("#reset-filters-btn"), "Enter")
    assert not page.locator("#empty-stream").is_visible()
    assert not info["isBody"], f"#reset-filters-btn dropped focus to BODY: {info}"
    assert info["className"] and "action-card-select" in info["className"], (
        f"Expected focus on first visible .action-card-select, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on .action-card-select: {info}"

    assert not console_errors, f"index.html#action-log console errors: {console_errors}"
    assert not page_errors, f"index.html#action-log page errors: {page_errors}"
    page.close()


def verify_extended_views(browser, port: int, screenshots_dir: Path | None) -> None:
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    console_errors: list[str] = []
    page_errors: list[str] = []
    page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda err: page_errors.append(str(err)))

    # Flow 11: #offline-proofs check rows, JSON field buttons, and #toggle-signer-trust-btn
    page.goto(f"http://127.0.0.1:{port}/index.html#offline-proofs", wait_until="load")
    assert_focus_manager_loaded(page, "index.html#offline-proofs")

    check_row = page.locator("#proof-checks-list .proof-check-row").nth(1)
    check_key = check_row.get_attribute("data-check-key")
    assert check_key, "Expected proof check row to have data-check-key"
    info = activate_with_keyboard(page, check_row, "Enter")
    assert not info["isBody"], f"Offline Proofs check row dropped focus to BODY: {info}"
    assert info["dataCheckKey"] == check_key, f"Expected focus on check row {check_key}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on proof check row: {info}"

    json_btn = page.locator("#proof-json-viewer .json-field-btn").nth(2)
    json_key = json_btn.get_attribute("data-json-key")
    assert json_key, "Expected JSON field button to have data-json-key"
    info = activate_with_keyboard(page, json_btn, "Enter")
    assert not info["isBody"], f"Offline Proofs JSON field dropped focus to BODY: {info}"
    assert info["dataJsonKey"] == json_key, f"Expected focus on JSON field {json_key}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on JSON field button: {info}"

    trust_btn = page.locator("#toggle-signer-trust-btn")
    info = activate_with_keyboard(page, trust_btn, "Enter")
    assert not info["isBody"], f"#toggle-signer-trust-btn dropped focus to BODY: {info}"
    assert info["id"] == "toggle-signer-trust-btn", (
        f"Expected focus on #toggle-signer-trust-btn, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on #toggle-signer-trust-btn: {info}"

    # Flow 12: #rehearsal-matrix candidate checkboxes, matrix cells, and selected focus ring
    page.goto(f"http://127.0.0.1:{port}/index.html#rehearsal-matrix", wait_until="load")
    cand_cb = page.locator('#rehearsal-candidate-list input[data-rehearse-candidate]:not([disabled])').nth(0)
    cand_id = cand_cb.get_attribute("data-rehearse-candidate")
    assert cand_id, "Expected enabled candidate checkbox to have data-rehearse-candidate"
    info = activate_with_keyboard(page, cand_cb, "Space")
    assert not info["isBody"], f"Rehearsal candidate checkbox dropped focus to BODY: {info}"
    assert info["dataRehearseCandidate"] == cand_id, (
        f"Expected focus on candidate checkbox {cand_id}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on candidate checkbox: {info}"
    # Re-enable candidate so full matrix is active for cell tests
    cand_cb = page.locator(f'#rehearsal-candidate-list input[data-rehearse-candidate="{cand_id}"]')
    info = activate_with_keyboard(page, cand_cb, "Space")
    assert info["dataRehearseCandidate"] == cand_id, (
        f"Expected focus to remain on candidate checkbox {cand_id} after re-check, got {info}"
    )

    matrix_cell = page.locator("#rehearsal-matrix-table .matrix-cell-btn[data-rehearse-cell]").nth(1)
    cell_key = matrix_cell.get_attribute("data-rehearse-cell")
    assert cell_key, "Expected matrix cell button to have data-rehearse-cell"
    info = activate_with_keyboard(page, matrix_cell, "Enter")
    assert not info["isBody"], f"Rehearsal matrix cell dropped focus to BODY: {info}"
    assert info["dataRehearseCell"] == cell_key, (
        f"Expected focus on exact matrix cell {cell_key}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on selected matrix cell: {info}"

    matrix_style_check = page.evaluate(
        """(focusedCellKey) => {
            const selectedCells = Array.from(
                document.querySelectorAll('#rehearsal-matrix-table .matrix-cell-btn.is-selected')
            );
            const focused = selectedCells.find(
                (el) => el.getAttribute('data-rehearse-cell') === focusedCellKey
            );
            const unfocused = selectedCells.find(
                (el) => el.getAttribute('data-rehearse-cell') !== focusedCellKey
            );
            if (!focused || !unfocused) {
                return { ok: false, count: selectedCells.length };
            }
            const fStyle = window.getComputedStyle(focused);
            const uStyle = window.getComputedStyle(unfocused);
            return {
                ok: true,
                focusedMatchesFocusVisible: focused.matches(':focus-visible'),
                focusedOutline: `${fStyle.outlineStyle} ${fStyle.outlineWidth} ${fStyle.outlineColor}`,
                focusedOutlineOffset: fStyle.outlineOffset,
                focusedBorder: `${fStyle.borderTopStyle} ${fStyle.borderTopWidth} ${fStyle.borderTopColor}`,
                unfocusedOutline: `${uStyle.outlineStyle} ${uStyle.outlineWidth} ${uStyle.outlineColor}`,
                unfocusedOutlineOffset: uStyle.outlineOffset,
                unfocusedBorder: `${uStyle.borderTopStyle} ${uStyle.borderTopWidth} ${uStyle.borderTopColor}`,
            };
        }""",
        cell_key,
    )
    assert matrix_style_check["ok"], f"Expected 2 symmetric selected matrix cells: {matrix_style_check}"
    assert matrix_style_check["focusedMatchesFocusVisible"], (
        f"Expected focused selected matrix cell to match :focus-visible: {matrix_style_check}"
    )
    assert matrix_style_check["focusedOutline"] != matrix_style_check["unfocusedOutline"], (
        f"Selected focused cell outline must differ from unfocused selected cell: {matrix_style_check}"
    )
    assert not matrix_style_check["focusedOutline"].startswith("none "), (
        f"Focused selected matrix cell must have a visible outline: {matrix_style_check}"
    )

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-rehearsal-matrix-selected.png"), full_page=False)

    # Flow 13: #agent-guardrails run rows and #agent-close-dead-btn focus handoff
    page.goto(f"http://127.0.0.1:{port}/index.html#agent-guardrails", wait_until="load")
    dead_run_btn = page.locator("#agent-run-list [data-agent-run]", has_text="dead").first
    dead_run_prefix = dead_run_btn.get_attribute("data-agent-run")
    assert dead_run_prefix, "Expected a dead agent run button in #agent-run-list"
    info = activate_with_keyboard(page, dead_run_btn, "Enter")
    assert not info["isBody"], f"Agent Guardrails run row dropped focus to BODY: {info}"
    assert info["dataAgentRun"] == dead_run_prefix, (
        f"Expected focus on dead agent run {dead_run_prefix}, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on agent run row: {info}"

    close_dead_btn = page.locator("#agent-close-dead-btn")
    assert not close_dead_btn.is_disabled(), "Expected #agent-close-dead-btn to be enabled for dead run"
    info = activate_with_keyboard(page, close_dead_btn, "Enter")
    assert close_dead_btn.is_disabled(), "Expected #agent-close-dead-btn to disable after closing dead run"
    assert not info["isBody"], f"#agent-close-dead-btn dropped focus to BODY: {info}"
    assert info["dataAgentRun"] is not None or info["id"] == "agent-profile-select", (
        f"Expected focus handoff to selected run or #agent-profile-select, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after closing dead run: {info}"

    # Flow 14: #op-diff-evolog operation rows
    page.goto(f"http://127.0.0.1:{port}/index.html#op-diff-evolog", wait_until="load")
    op_row = page.locator("#opdiff-op-list [data-oplog-id]").nth(1)
    op_id = op_row.get_attribute("data-oplog-id")
    assert op_id, "Expected operation row to have data-oplog-id"
    info = activate_with_keyboard(page, op_row, "Enter")
    assert not info["isBody"], f"Op Diff operation row dropped focus to BODY: {info}"
    assert info["dataOplogId"] == op_id, f"Expected focus on operation row {op_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on operation row: {info}"

    # Flow 15: #key-trust-blame trust toggle buttons
    page.goto(f"http://127.0.0.1:{port}/index.html#key-trust-blame", wait_until="load")
    key_btn = page.locator("#key-trust-list [data-toggle-key-trust]").nth(0)
    key_id = key_btn.get_attribute("data-toggle-key-trust")
    assert key_id, "Expected key trust button to have data-toggle-key-trust"
    info = activate_with_keyboard(page, key_btn, "Enter")
    assert not info["isBody"], f"Key Trust toggle button dropped focus to BODY: {info}"
    assert info["dataToggleKeyTrust"] == key_id, f"Expected focus on key trust button {key_id}, got {info}"
    assert info["hasIndicator"], f"Missing visible focus indicator on key trust button: {info}"

    # Flow 16: #hosted-policy-gates #hosted-activate-policy-btn focus handoff
    page.goto(f"http://127.0.0.1:{port}/index.html#hosted-policy-gates", wait_until="load")
    activate_policy_btn = page.locator("#hosted-activate-policy-btn")
    assert not activate_policy_btn.is_disabled(), (
        "Expected #hosted-activate-policy-btn to be enabled for draft policy release"
    )
    info = activate_with_keyboard(page, activate_policy_btn, "Enter")
    assert activate_policy_btn.is_disabled(), (
        "Expected #hosted-activate-policy-btn to disable after activation"
    )
    assert not info["isBody"], f"#hosted-activate-policy-btn dropped focus to BODY: {info}"
    assert info["id"] in {"hosted-dry-run-btn", "hosted-release-select"}, (
        f"Expected focus handoff to #hosted-dry-run-btn or #hosted-release-select, got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator after activating policy: {info}"

    # Flow 17: CLI drawer .cli-replay-btn preserves focus on exact replayed entry
    activate_with_keyboard(page, page.locator("#toggle-cli-btn"), "Enter")
    replay_btn = page.locator("#cli-log-entries .cli-replay-btn").first
    entry_id = replay_btn.get_attribute("data-cli-entry-id")
    assert entry_id, "Expected .cli-replay-btn to have data-cli-entry-id"
    info = activate_with_keyboard(page, replay_btn, "Enter")
    assert not info["isBody"], f"CLI drawer .cli-replay-btn dropped focus to BODY: {info}"
    assert info["dataCliEntryId"] == entry_id and info["dataCliAction"] == "replay", (
        f"Expected focus on replayed CLI entry {entry_id} (action=replay), got {info}"
    )
    assert info["hasIndicator"], f"Missing visible focus indicator on .cli-replay-btn: {info}"

    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(screenshots_dir / "focus-cli-drawer-replay.png"), full_page=False)

    assert not console_errors, f"Extended views console errors: {console_errors}"
    assert not page_errors, f"Extended views page errors: {page_errors}"
    page.close()


def run_verification(screenshots_dir: Path | None) -> None:
    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, args=["--no-sandbox"])
            verify_core_suite(browser, port, screenshots_dir)
            verify_home_workbench(browser, port, screenshots_dir)
            verify_action_log_workbench(browser, port, screenshots_dir)
            verify_extended_views(browser, port, screenshots_dir)
            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots-dir", type=Path, default=None)
    args = parser.parse_args()
    run_verification(args.screenshots_dir)
    print("PASS: all 17 keyboard focus-preservation, focus-handoff, and matrix focus-ring flows succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
