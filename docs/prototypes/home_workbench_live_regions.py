"""Live-region and ARIA state verification helpers for non-Home prototype pages."""

from __future__ import annotations


def assert_live_regions_mounted(page, label: str) -> None:
    info = page.evaluate(
        """() => {
            const status = document.querySelector('#ord-live-status[role="status"][aria-live="polite"][aria-atomic="true"]');
            const alert = document.querySelector('#ord-live-alert[role="alert"][aria-live="assertive"][aria-atomic="true"]');
            const rect = (el) => {
                if (!el) return null;
                const r = el.getBoundingClientRect();
                return { width: r.width, height: r.height };
            };
            return {
                hasStatus: Boolean(status),
                hasAlert: Boolean(alert),
                statusRect: rect(status),
                alertRect: rect(alert),
                hasApi: Boolean(
                    window.OrdLiveAnnouncer &&
                    typeof window.OrdLiveAnnouncer.announceStatus === 'function' &&
                    typeof window.OrdLiveAnnouncer.announceAlert === 'function'
                ),
            };
        }"""
    )
    assert info["hasStatus"], f"{label}: missing persistent polite role=status live region"
    assert info["hasAlert"], f"{label}: missing persistent assertive role=alert live region"
    assert info["hasApi"], f"{label}: missing window.OrdLiveAnnouncer API"
    assert info["statusRect"]["width"] <= 1 and info["statusRect"]["height"] <= 1, (
        f"{label}: expected visually hidden status live region, got {info['statusRect']}"
    )
    assert info["alertRect"]["width"] <= 1 and info["alertRect"]["height"] <= 1, (
        f"{label}: expected visually hidden alert live region, got {info['alertRect']}"
    )


def wait_for_live_text(page, selector: str, expected_substring: str) -> str:
    page.wait_for_function(
        """([sel, needle]) => {
            const el = document.querySelector(sel);
            return Boolean(el && el.textContent && el.textContent.includes(needle));
        }""",
        arg=[selector, expected_substring],
        timeout=3000,
    )
    return page.locator(selector).text_content() or ""


def assert_aria_state_api_mounted(page, label: str) -> None:
    has_api = page.evaluate(
        """() => Boolean(
            window.OrdAriaState &&
            typeof window.OrdAriaState.syncPressedGroup === 'function' &&
            typeof window.OrdAriaState.syncCurrentGroup === 'function' &&
            typeof window.OrdAriaState.syncDisclosure === 'function' &&
            typeof window.OrdAriaState.syncRangeValueText === 'function'
        )"""
    )
    assert has_api, f"{label}: missing window.OrdAriaState helper API"


def verify_other_prototypes_live_regions(browser, port: int) -> None:
    # A. HowItWorks.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/HowItWorks.html", wait_until="domcontentloaded")
    assert_live_regions_mounted(page, "HowItWorks.html")
    assert_aria_state_api_mounted(page, "HowItWorks.html")

    # Active desktop & mobile navigation links expose aria-current="page"
    assert (
        page.locator('nav[aria-label="Primary Navigation"] a[href="HowItWorks.html"]').get_attribute("aria-current")
        == "page"
    )
    assert (
        page.locator('nav[aria-label="Mobile Navigation"] a[href="HowItWorks.html"]').get_attribute("aria-current")
        == "page"
    )

    # Mobile menu disclosure attributes
    mobile_btn = page.locator("#mobile-menu-btn")
    assert mobile_btn.get_attribute("aria-expanded") == "false"
    assert mobile_btn.get_attribute("aria-controls") == "mobile-menu"
    assert page.locator("#mobile-menu").count() == 1

    # Stage cards initial and clicked aria-pressed state
    assert page.locator('.stage-card[data-stage="1"]').get_attribute("aria-pressed") == "true"
    assert page.locator('.stage-card[data-stage="2"]').get_attribute("aria-pressed") == "false"
    page.locator('.stage-card[data-stage="2"]').click()
    assert page.locator('.stage-card[data-stage="1"]').get_attribute("aria-pressed") == "false"
    assert page.locator('.stage-card[data-stage="2"]').get_attribute("aria-pressed") == "true"
    wait_for_live_text(page, "#ord-live-status", "Stage 02:")

    # Log filter buttons initial and clicked aria-pressed state
    assert page.locator('.filter-btn[data-filter="all"]').get_attribute("aria-pressed") == "true"
    assert page.locator('.filter-btn[data-filter="agent"]').get_attribute("aria-pressed") == "false"
    page.locator('.filter-btn[data-filter="agent"]').click()
    assert page.locator('.filter-btn[data-filter="all"]').get_attribute("aria-pressed") == "false"
    assert page.locator('.filter-btn[data-filter="agent"]').get_attribute("aria-pressed") == "true"
    wait_for_live_text(page, "#ord-live-status", "Showing 1 action for Agent Runs.")

    # Verify offline drawer disclosure attributes
    verify_btn = page.locator("#verify-offline-btn")
    assert verify_btn.get_attribute("aria-expanded") == "false"
    assert verify_btn.get_attribute("aria-controls") == "verify-drawer"
    verify_btn.click()
    assert not page.locator("#verify-drawer").evaluate("el => el.classList.contains('hidden')")
    assert verify_btn.get_attribute("aria-expanded") == "true"
    wait_for_live_text(page, "#ord-live-status", "Offline receipt verified")
    verify_btn.click()
    assert page.locator("#verify-drawer").evaluate("el => el.classList.contains('hidden')")
    assert verify_btn.get_attribute("aria-expanded") == "false"
    assert not console_errors, f"HowItWorks.html console errors: {console_errors}"
    assert not page_errors, f"HowItWorks.html page errors: {page_errors}"
    page.close()

    # B. TryIt.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/TryIt.html", wait_until="domcontentloaded")
    assert_live_regions_mounted(page, "TryIt.html")
    assert_aria_state_api_mounted(page, "TryIt.html")
    assert page.locator("#qs-copy-btn").get_attribute("aria-label") is None
    assert (page.locator("#qs-copy-btn").text_content() or "").strip() == "Copy"

    # Active desktop & mobile navigation links expose aria-current="page"
    assert (
        page.locator('nav[aria-label="Primary Navigation"] a[href="TryIt.html"]').get_attribute("aria-current")
        == "page"
    )
    assert (
        page.locator('nav[aria-label="Mobile Navigation"] a[href="TryIt.html"]').get_attribute("aria-current")
        == "page"
    )

    # Mobile menu disclosure attributes
    assert page.locator("#mobile-menu-btn").get_attribute("aria-expanded") == "false"
    assert page.locator("#mobile-menu-btn").get_attribute("aria-controls") == "mobile-menu"

    # Quickstart buttons aria-pressed on load and click
    assert page.locator('.qs-tab[data-qs="install"]').get_attribute("aria-pressed") == "true"
    assert page.locator('.qs-tab[data-qs="cli"]').get_attribute("aria-pressed") == "false"
    page.locator('.qs-tab[data-qs="cli"]').click()
    assert page.locator('.qs-tab[data-qs="install"]').get_attribute("aria-pressed") == "false"
    assert page.locator('.qs-tab[data-qs="cli"]').get_attribute("aria-pressed") == "true"
    page.locator('.qs-tab[data-qs="install"]').click()
    assert page.locator('.qs-tab[data-qs="install"]').get_attribute("aria-pressed") == "true"

    # FAQ accordion triggers expose aria-expanded and valid aria-controls panel IDs
    acc_triggers = page.locator(".accordion-trigger")
    assert acc_triggers.count() == 2
    first_controls = acc_triggers.nth(0).get_attribute("aria-controls")
    second_controls = acc_triggers.nth(1).get_attribute("aria-controls")
    assert first_controls and page.locator(f"#{first_controls}").count() == 1
    assert second_controls and page.locator(f"#{second_controls}").count() == 1
    assert first_controls != second_controls
    assert acc_triggers.nth(0).get_attribute("aria-expanded") == "true"
    assert acc_triggers.nth(1).get_attribute("aria-expanded") == "false"
    acc_triggers.nth(1).click()
    assert acc_triggers.nth(1).get_attribute("aria-expanded") == "true"
    assert not page.locator(f"#{second_controls}").evaluate("el => el.classList.contains('hidden')")
    acc_triggers.nth(1).click()
    assert acc_triggers.nth(1).get_attribute("aria-expanded") == "false"

    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: { writeText: () => Promise.resolve() }
            });
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Commands copied to clipboard")

    # Repeated click must clear then re-populate the polite region on the next animation frame
    page.evaluate(
        """() => {
            const status = document.querySelector('#ord-live-status');
            window.__clearedBeforeRepopulate = false;
            const obs = new MutationObserver(() => {
                if (status.textContent === '') {
                    window.__clearedBeforeRepopulate = true;
                }
            });
            obs.observe(status, { childList: true, characterData: true, subtree: true });
            window.__stopObs = () => obs.disconnect();
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Commands copied to clipboard")
    cleared = page.evaluate("() => { window.__stopObs(); return window.__clearedBeforeRepopulate; }")
    assert cleared, "TryIt.html: expected repeated copy to clear polite live region before re-writing"

    # Clipboard rejection must announce via assertive alert region
    page.evaluate(
        """() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable: true,
                value: { writeText: () => Promise.reject(new Error('denied')) }
            });
        }"""
    )
    page.locator("#qs-copy-btn").click()
    wait_for_live_text(page, "#ord-live-alert", "Unable to copy commands to clipboard.")
    assert not console_errors, f"TryIt.html console errors: {console_errors}"
    assert not page_errors, f"TryIt.html page errors: {page_errors}"
    page.close()

    # C. index.html
    page = browser.new_page(viewport={"width": 1280, "height": 800})
    page_errors = []
    console_errors = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    page.goto(f"http://127.0.0.1:{port}/index.html#conflict-resolver", wait_until="load")
    assert_live_regions_mounted(page, "index.html")
    assert_aria_state_api_mounted(page, "index.html")
    # Initial page load must not announce status or alert messages
    page.wait_for_timeout(100)
    assert (page.locator("#ord-live-status").text_content() or "") == ""
    assert (page.locator("#ord-live-alert").text_content() or "") == ""

    # Visual feedback banners must not declare inline aria-live or role="status" (no double announcements)
    for banner_id in (
        "resolver-save-feedback",
        "sync-rail-feedback",
        "scope-test-result",
        "proof-verify-feedback",
        "undo-feedback",
        "proof-run-status",
    ):
        banner = page.locator(f"#{banner_id}")
        assert banner.get_attribute("aria-live") is None, f"#{banner_id} must not declare aria-live"
        assert banner.get_attribute("role") != "status", f"#{banner_id} must not declare role=status"

    # Conflict Resolver: repeat validation refusal on pending hunks announces distinctly via #ord-live-alert without moving focus
    save_btn = page.locator("#mark-resolved-save-btn")
    save_btn.click()
    first_alert = wait_for_live_text(page, "#ord-live-alert", "Refused:")
    assert page.evaluate("document.activeElement && document.activeElement.id") == "mark-resolved-save-btn"
    save_btn.click()
    page.wait_for_function(
        "(prev) => { const t = document.querySelector('#ord-live-alert').textContent || ''; return t.includes('Refused:') && t !== prev; }",
        arg=first_alert,
        timeout=3000,
    )
    second_alert = page.locator("#ord-live-alert").text_content() or ""
    assert second_alert != first_alert, "Repeat refusal must produce distinct DOM mutation in #ord-live-alert"
    assert page.evaluate("document.activeElement && document.activeElement.id") == "mark-resolved-save-btn"

    # Conflict queue aria-current="true" on active item, omitted on inactive items
    conflict_btns = page.locator("#conflict-queue-list .queue-item-btn")
    assert conflict_btns.count() >= 2
    assert conflict_btns.nth(0).get_attribute("aria-current") == "true"
    assert conflict_btns.nth(1).get_attribute("aria-current") is None
    conflict_btns.nth(1).click()
    assert conflict_btns.nth(0).get_attribute("aria-current") is None
    assert conflict_btns.nth(1).get_attribute("aria-current") == "true"
    conflict_btns.nth(0).click()
    assert conflict_btns.nth(0).get_attribute("aria-current") == "true"

    # Hunk choice buttons aria-pressed on load and click
    assert page.locator('#hunk-actions button[data-choice="ours"]').get_attribute("aria-pressed") == "true"
    assert page.locator('#hunk-actions button[data-choice="theirs"]').get_attribute("aria-pressed") == "false"
    page.locator('#hunk-actions button[data-choice="theirs"]').click()
    assert page.locator('#hunk-actions button[data-choice="ours"]').get_attribute("aria-pressed") == "false"
    assert page.locator('#hunk-actions button[data-choice="theirs"]').get_attribute("aria-pressed") == "true"

    # Conflict Resolver: hunk navigation, resolution, and save confirmation announce via #ord-live-status
    page.locator("#next-hunk-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Selected Hunk 2 of 2")
    page.locator('#hunk-actions button[data-choice="ours"]').click()
    wait_for_live_text(page, "#ord-live-status", "Resolved Hunk 2")
    page.locator("#prev-hunk-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Selected Hunk 1 of 2")
    page.locator('#hunk-actions button[data-choice="theirs"]').click()
    wait_for_live_text(page, "#ord-live-status", "Resolved Hunk 1")
    save_btn.click()
    wait_for_live_text(page, "#ord-live-status", "Saved src/auth/token.rs via ord save")

    # Proof bundle queue aria-current="true" on active item, omitted on inactive items
    page.locator('button.nav-tab[data-view="offline-proofs"]').click()
    proof_btns = page.locator("#proof-bundles-list .queue-item-btn")
    assert proof_btns.count() >= 2
    assert proof_btns.nth(0).get_attribute("aria-current") == "true"
    assert proof_btns.nth(1).get_attribute("aria-current") is None
    proof_btns.nth(1).click()
    assert proof_btns.nth(0).get_attribute("aria-current") is None
    assert proof_btns.nth(1).get_attribute("aria-current") == "true"
    proof_btns.nth(0).click()
    assert proof_btns.nth(0).get_attribute("aria-current") == "true"

    # Action Log actor filter buttons aria-pressed on load and click
    page.locator('button.nav-tab[data-view="action-log"]').click()
    assert page.locator('#view-action-log .filter-pill[data-filter="all"]').get_attribute("aria-pressed") == "true"
    assert page.locator('#view-action-log .filter-pill[data-filter="agent"]').get_attribute("aria-pressed") == "false"
    page.locator('#view-action-log .filter-pill[data-filter="agent"]').click()
    assert page.locator('#view-action-log .filter-pill[data-filter="all"]').get_attribute("aria-pressed") == "false"
    assert page.locator('#view-action-log .filter-pill[data-filter="agent"]').get_attribute("aria-pressed") == "true"
    page.locator('#view-action-log .filter-pill[data-filter="all"]').click()

    # Git Bridge: centralized sync + repeat sync + row actions announce via #ord-live-status
    page.locator('button.nav-tab[data-view="git-bridge"]').click()
    page.locator('button[data-row-action="preview-import"][data-change-id="ord-change-7c1b"]').click()
    wait_for_live_text(page, "#ord-live-status", "Loaded import dry-run preview for ord-change-7c1b.")
    page.locator('button[data-row-action="re-park"][data-change-id="ord-change-3e90"]').click()
    wait_for_live_text(page, "#ord-live-status", "Re-parked ord-change-3e90")
    page.locator("#run-sync-btn").click()
    assert "Synced just now via ord git sync" in (page.locator("#sync-rail-feedback").text_content() or "")
    first_sync = wait_for_live_text(page, "#ord-live-status", "Synced just now via ord git sync.")
    page.locator("#run-sync-btn").click()
    page.wait_for_function(
        "(prev) => { const t = document.querySelector('#ord-live-status').textContent || ''; return t.includes('Synced just now via ord git sync.') && t !== prev; }",
        arg=first_sync,
        timeout=3000,
    )
    page.locator("#apply-sync-btn").click()
    wait_for_live_text(page, "#ord-live-status", "via ord git sync.")

    # Offline Proofs: clicking Re-verify Offline twice produces distinct #ord-live-status mutations
    page.locator('button.nav-tab[data-view="offline-proofs"]').click()
    page.locator("#rerun-proof-verify-btn").click()
    first_proof = wait_for_live_text(page, "#ord-live-status", "ACCEPTED (exit 0)")
    page.locator("#rerun-proof-verify-btn").click()
    page.wait_for_function(
        "(prev) => { const t = document.querySelector('#ord-live-status').textContent || ''; return t.includes('ACCEPTED (exit 0)') && t !== prev; }",
        arg=first_proof,
        timeout=3000,
    )

    # Action Log: actor filter counts + confirm undo announce via #ord-live-status
    page.locator('button.nav-tab[data-view="action-log"]').click()
    page.locator('#view-action-log .filter-pill[data-filter="agent"]').click()
    wait_for_live_text(page, "#ord-live-status", "Showing 1 action log event.")
    page.locator("#preview-undo-btn").click()
    page.locator("#confirm-undo-btn").click()
    wait_for_live_text(page, "#ord-live-status", "ord undo --run 8f2a")

    # Fixture reset announces via #ord-live-status
    page.locator("#toggle-settings-btn").click()
    page.locator("#reset-fixtures-btn").click()
    wait_for_live_text(page, "#ord-live-status", "Prototype fixtures reset to initial state.")

    assert not console_errors, f"index.html console errors: {console_errors}"
    assert not page_errors, f"index.html page errors: {page_errors}"
    page.close()
