#!/usr/bin/env python3
"""Headless Chromium Shift+Tab verification for sticky-header scroll-padding (WCAG 2.2 SC 2.4.11)."""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent

STICKY_VIEWPORT_CASES: tuple[tuple[str, int, int, bool], ...] = (
    # (page, width, height, expect_sticky_header)
    ("HowItWorks.html", 1280, 720, True),
    ("HowItWorks.html", 1280, 400, False),
    ("HowItWorks.html", 800, 450, True),
    ("HowItWorks.html", 320, 640, True),
    ("TryIt.html", 1280, 500, True),
    ("TryIt.html", 320, 640, True),
)


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return


def _check_reverse_tab_obscuration(
    page,
    rel_path: str,
    width: int,
    height: int,
    expect_sticky: bool,
    screenshots_dir: Path | None = None,
) -> dict[str, object]:
    meta = page.evaluate(
        """() => {
            const hdr = document.querySelector('header');
            const hs = hdr ? window.getComputedStyle(hdr) : null;
            const hr = hdr ? hdr.getBoundingClientRect() : null;
            return {
                hasClass: document.documentElement.classList.contains('has-sticky-header'),
                scrollPaddingTop: window.getComputedStyle(document.documentElement).scrollPaddingTop,
                headerPosition: hs ? hs.position : null,
                headerHeight: hr ? Math.round(hr.height) : 0,
            };
        }"""
    )

    assert meta["hasClass"], f"{rel_path}: expected html.has-sticky-header class"
    assert meta["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ {width}x{height}: expected scroll-padding-top 80px, got {meta['scrollPaddingTop']}"
    )
    expected_position = "sticky" if expect_sticky else "static"
    assert meta["headerPosition"] == expected_position, (
        f"{rel_path} @ {width}x{height}: expected header position {expected_position}, got {meta['headerPosition']}"
    )

    # Scroll to bottom and focus last visible focusable element, then reverse-tab through the page.
    focusable_count = page.evaluate(
        """() => {
            window.scrollTo(0, document.body.scrollHeight);
            const focusables = Array.from(
                document.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])')
            ).filter((el) => {
                const r = el.getBoundingClientRect();
                const s = window.getComputedStyle(el);
                return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
            });
            if (focusables.length > 0) {
                focusables[focusables.length - 1].focus();
            }
            return focusables.length;
        }"""
    )
    assert focusable_count > 5, f"{rel_path}: expected >5 focusable controls, got {focusable_count}"

    obscured: list[dict[str, object]] = []
    screenshot_taken = False

    for _ in range(focusable_count + 5):
        page.keyboard.press("Shift+Tab")
        info = page.evaluate(
            """() => {
                const el = document.activeElement;
                if (!el || el === document.body || el === document.documentElement) return null;
                const hdr = document.querySelector('header');
                if (!hdr || hdr.contains(el)) return { inHeader: true };
                if (el.classList.contains('skip-link')) {
                    const er = el.getBoundingClientRect();
                    const topEl = document.elementFromPoint(
                        Math.round(er.left + er.width / 2),
                        Math.round(er.top + er.height / 2)
                    );
                    if (topEl && (topEl === el || el.contains(topEl))) {
                        return { inHeader: true };
                    }
                }
                const hs = window.getComputedStyle(hdr);
                if (hs.position !== 'sticky' && hs.position !== 'fixed') {
                    return { sticky: false, id: el.id || '', text: (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40) };
                }
                const hr = hdr.getBoundingClientRect();
                const er = el.getBoundingClientRect();
                const partiallyHidden = er.top < hr.bottom && er.bottom > hr.top;
                const fullyHidden = er.top >= hr.top && er.bottom <= hr.bottom;
                return {
                    inHeader: false,
                    sticky: true,
                    id: el.id || '',
                    tag: el.tagName,
                    text: (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40),
                    erTop: Math.round(er.top),
                    erBottom: Math.round(er.bottom),
                    hrBottom: Math.round(hr.bottom),
                    partiallyHidden,
                    fullyHidden,
                };
            }"""
        )
        if not info or info.get("inHeader"):
            continue

        if screenshots_dir and not screenshot_taken:
            target_text = info.get("text", "")
            if (
                (rel_path == "HowItWorks.html" and width == 1280 and height == 720 and "All Actions" in target_text)
                or (rel_path == "HowItWorks.html" and width in (800, 320) and info.get("id") == "verify-offline-btn")
                or (rel_path == "TryIt.html" and "See How It Works" in target_text)
            ):
                slug = f"{Path(rel_path).stem.lower()}-{width}x{height}.png"
                page.screenshot(path=str(screenshots_dir / slug))
                screenshot_taken = True

        if info.get("sticky") and (info["partiallyHidden"] or info["fullyHidden"]):
            obscured.append(info)

    assert not obscured, (
        f"{rel_path} @ {width}x{height}: found {len(obscured)} obscured control(s) during Shift+Tab: {obscured[:5]}"
    )

    return {
        "page": rel_path,
        "viewport": f"{width}x{height}",
        "meta": meta,
        "obscured_count": len(obscured),
    }


def _check_mobile_menu_escape(browser, port: int, rel_path: str) -> None:
    page = browser.new_page(viewport={"width": 800, "height": 600})
    page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")

    menu_btn = page.locator("#mobile-menu-btn")
    mobile_menu = page.locator("#mobile-menu")
    assert menu_btn.is_visible(), f"{rel_path}: expected #mobile-menu-btn visible at 800x600"
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu initially hidden"

    # Case 1: Open menu via click (focus on toggle button), press Escape -> closes without moving focus.
    menu_btn.click()
    assert mobile_menu.is_visible(), f"{rel_path}: expected #mobile-menu visible after click"
    assert menu_btn.get_attribute("aria-expanded") == "true"

    page.keyboard.press("Escape")
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu hidden after Escape"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : null")
    assert active_id == "mobile-menu-btn", (
        f"{rel_path}: expected focus to stay on #mobile-menu-btn, got {active_id}"
    )

    # Case 2: Open menu, tab into a mobile link, press Escape -> closes and restores focus to #mobile-menu-btn.
    menu_btn.click()
    assert mobile_menu.is_visible()
    page.keyboard.press("Tab")
    in_menu = page.evaluate(
        "() => document.getElementById('mobile-menu').contains(document.activeElement)"
    )
    assert in_menu, f"{rel_path}: expected Tab from #mobile-menu-btn to enter #mobile-menu"
    page.keyboard.press("Escape")
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu hidden after Escape from link"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : null")
    assert active_id == "mobile-menu-btn", (
        f"{rel_path}: expected Escape from inside #mobile-menu to return focus to #mobile-menu-btn, got {active_id}"
    )

    page.close()


def _get_sticky_offset_state(page) -> dict[str, object]:
    return page.evaluate(
        """() => {
            const root = document.documentElement;
            const hdr = document.querySelector('.ord-header');
            const rect = hdr ? hdr.getBoundingClientRect() : null;
            const hdrStyle = hdr ? window.getComputedStyle(hdr) : null;
            return {
                offsetVar: root.style.getPropertyValue('--sticky-header-offset').trim(),
                scrollPaddingTop: window.getComputedStyle(root).scrollPaddingTop,
                headerHeight: rect ? Math.ceil(rect.height) : 0,
                headerPosition: hdrStyle ? hdrStyle.position : null,
            };
        }"""
    )


def _check_mobile_menu_narrow_viewport(
    browser,
    port: int,
    rel_path: str,
    screenshots_dir: Path | None = None,
) -> None:
    page = browser.new_page(viewport={"width": 320, "height": 640})
    page_errors: list[str] = []
    page.on("pageerror", lambda err: page_errors.append(str(err)))
    page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")

    menu_btn = page.locator("#mobile-menu-btn")
    mobile_menu = page.locator("#mobile-menu")
    assert menu_btn.is_visible(), f"{rel_path} @ 320x640: expected #mobile-menu-btn visible"
    assert mobile_menu.is_hidden(), f"{rel_path} @ 320x640: expected #mobile-menu initially hidden"

    initial = _get_sticky_offset_state(page)
    assert initial["offsetVar"] == "", (
        f"{rel_path} @ 320x640: expected unset --sticky-header-offset initially, got {initial['offsetVar']!r}"
    )
    assert initial["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ 320x640: expected initial scroll-padding-top 80px, got {initial['scrollPaddingTop']}"
    )

    # 1. Open menu -> sets --sticky-header-offset to headerHeight + 16px and updates scroll-padding-top.
    menu_btn.click()
    assert mobile_menu.is_visible(), f"{rel_path} @ 320x640: expected #mobile-menu visible after click"
    assert menu_btn.get_attribute("aria-expanded") == "true"

    opened = _get_sticky_offset_state(page)
    expected_offset = f"{opened['headerHeight'] + 16}px"
    assert opened["headerHeight"] > 150, (
        f"{rel_path} @ 320x640: expected expanded header height > 150px, got {opened['headerHeight']}"
    )
    assert opened["offsetVar"] == expected_offset, (
        f"{rel_path} @ 320x640: expected --sticky-header-offset {expected_offset}, got {opened['offsetVar']!r}"
    )
    assert opened["scrollPaddingTop"] == expected_offset, (
        f"{rel_path} @ 320x640: expected computed scroll-padding-top {expected_offset}, got {opened['scrollPaddingTop']}"
    )

    if screenshots_dir is not None:
        slug = f"{Path(rel_path).stem.lower()}-320x640-menu-open.png"
        page.screenshot(path=str(screenshots_dir / slug))

    # 2. Moving focus inside .ord-header (into #mobile-menu) must NOT collapse the menu.
    page.keyboard.press("Tab")
    in_menu = page.evaluate(
        "() => document.getElementById('mobile-menu').contains(document.activeElement)"
    )
    assert in_menu, f"{rel_path} @ 320x640: expected Tab from #mobile-menu-btn to enter #mobile-menu"
    assert mobile_menu.is_visible(), f"{rel_path} @ 320x640: menu collapsed on focus move inside .ord-header"
    assert menu_btn.get_attribute("aria-expanded") == "true"
    still_open = _get_sticky_offset_state(page)
    assert still_open["offsetVar"] == expected_offset, (
        f"{rel_path} @ 320x640: expected --sticky-header-offset preserved inside header, got {still_open['offsetVar']!r}"
    )

    # 3. Escape from inside #mobile-menu collapses, clears --sticky-header-offset, and restores focus.
    page.keyboard.press("Escape")
    assert mobile_menu.is_hidden(), f"{rel_path} @ 320x640: expected #mobile-menu hidden after Escape"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    after_escape = _get_sticky_offset_state(page)
    assert after_escape["offsetVar"] == "", (
        f"{rel_path} @ 320x640: expected --sticky-header-offset cleared on Escape, got {after_escape['offsetVar']!r}"
    )
    assert after_escape["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ 320x640: expected scroll-padding-top 80px after Escape, got {after_escape['scrollPaddingTop']}"
    )
    active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : null")
    assert active_id == "mobile-menu-btn", (
        f"{rel_path} @ 320x640: expected Escape to return focus to #mobile-menu-btn, got {active_id}"
    )

    # 4. Tabbing past the last link in #mobile-menu (focusout outside .ord-header) auto-collapses & clears offset.
    menu_btn.click()
    assert mobile_menu.is_visible()
    mobile_link_count = page.locator("#mobile-menu a").count()
    assert mobile_link_count >= 1
    for _ in range(mobile_link_count + 1):
        page.keyboard.press("Tab")
    outside_header = page.evaluate(
        "() => !document.querySelector('.ord-header').contains(document.activeElement)"
    )
    assert outside_header, f"{rel_path} @ 320x640: expected focus to leave .ord-header after tabbing past mobile links"
    assert mobile_menu.is_hidden(), f"{rel_path} @ 320x640: expected #mobile-menu to collapse on focusout outside .ord-header"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    after_focusout = _get_sticky_offset_state(page)
    assert after_focusout["offsetVar"] == "", (
        f"{rel_path} @ 320x640: expected --sticky-header-offset cleared on focusout, got {after_focusout['offsetVar']!r}"
    )
    assert after_focusout["scrollPaddingTop"] == "80px", (
        f"{rel_path} @ 320x640: expected scroll-padding-top 80px after focusout, got {after_focusout['scrollPaddingTop']}"
    )

    # 5. Resize above 900px collapses menu and clears --sticky-header-offset.
    menu_btn.click()
    assert mobile_menu.is_visible()
    page.set_viewport_size({"width": 960, "height": 640})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    assert mobile_menu.is_hidden(), f"{rel_path}: expected #mobile-menu hidden after resize to 960x640"
    assert menu_btn.get_attribute("aria-expanded") == "false"
    after_desktop_resize = _get_sticky_offset_state(page)
    assert after_desktop_resize["offsetVar"] == "", (
        f"{rel_path}: expected --sticky-header-offset cleared at 960x640, got {after_desktop_resize['offsetVar']!r}"
    )
    assert after_desktop_resize["scrollPaddingTop"] == "80px"

    # 6. Resize across the 400px height media query clears stale sticky offset when header becomes static.
    page.set_viewport_size({"width": 320, "height": 640})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    menu_btn.click()
    assert mobile_menu.is_visible()
    page.set_viewport_size({"width": 320, "height": 380})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    short_state = _get_sticky_offset_state(page)
    assert short_state["headerPosition"] == "static", (
        f"{rel_path} @ 320x380: expected static header, got {short_state['headerPosition']}"
    )
    assert short_state["offsetVar"] == "", (
        f"{rel_path} @ 320x380: expected --sticky-header-offset cleared when header is static, got {short_state['offsetVar']!r}"
    )
    page.set_viewport_size({"width": 320, "height": 640})
    page.evaluate("() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))")
    restored_state = _get_sticky_offset_state(page)
    assert restored_state["headerPosition"] == "sticky"
    assert restored_state["offsetVar"] == f"{restored_state['headerHeight'] + 16}px"

    # 7. With #mobile-menu open at 320x640, moving focus to the bottom control collapses the menu
    #    via focusout and reverse Shift+Tab traverses every control with zero obscuration.
    page.evaluate(
        """() => {
            window.scrollTo(0, document.body.scrollHeight);
            const focusables = Array.from(
                document.querySelectorAll('a[href], button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])')
            ).filter((el) => {
                const r = el.getBoundingClientRect();
                const s = window.getComputedStyle(el);
                return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
            });
            if (focusables.length > 0) {
                focusables[focusables.length - 1].focus();
            }
        }"""
    )
    assert mobile_menu.is_hidden(), (
        f"{rel_path} @ 320x640: expected #mobile-menu to collapse when focus moves to bottom control"
    )
    res = _check_reverse_tab_obscuration(page, rel_path, 320, 640, True, screenshots_dir=None)
    assert res["obscured_count"] == 0
    assert not page_errors, f"{rel_path} @ 320x640: unexpected page errors: {page_errors}"
    page.close()


def _check_non_sticky_pages_unaffected(browser, port: int) -> None:
    expected_padding = {
        "Home.html": "auto",
        "index.html": "56px",
    }
    for rel_path, expected_scroll_padding in expected_padding.items():
        page = browser.new_page(viewport={"width": 1280, "height": 720})
        page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")
        info = page.evaluate(
            """() => ({
                hasClass: document.documentElement.classList.contains('has-sticky-header'),
                offsetVar: document.documentElement.style.getPropertyValue('--sticky-header-offset').trim(),
                scrollPaddingTop: window.getComputedStyle(document.documentElement).scrollPaddingTop,
            })"""
        )
        assert not info["hasClass"], f"{rel_path}: must not opt into has-sticky-header"
        assert info["offsetVar"] == "", (
            f"{rel_path}: must not set --sticky-header-offset, got {info['offsetVar']!r}"
        )
        assert info["scrollPaddingTop"] == expected_scroll_padding, (
            f"{rel_path}: expected scroll-padding-top {expected_scroll_padding}, got {info['scrollPaddingTop']}"
        )
        page.close()


def run_verification(screenshots_dir: Path | None = None) -> None:
    if screenshots_dir is not None:
        screenshots_dir.mkdir(parents=True, exist_ok=True)

    handler = partial(QuietHandler, directory=str(ROOT))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            for rel_path, width, height, expect_sticky in STICKY_VIEWPORT_CASES:
                page = browser.new_page(viewport={"width": width, "height": height})
                page_errors: list[str] = []
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.goto(f"http://127.0.0.1:{port}/{rel_path}", wait_until="domcontentloaded")
                res = _check_reverse_tab_obscuration(
                    page, rel_path, width, height, expect_sticky, screenshots_dir
                )
                assert not page_errors, f"{rel_path}: unexpected page errors: {page_errors}"
                print(
                    f"PASS {res['page']} @ {res['viewport']}: "
                    f"scroll-padding-top={res['meta']['scrollPaddingTop']}, "
                    f"header={res['meta']['headerPosition']} ({res['meta']['headerHeight']}px), "
                    f"obscured={res['obscured_count']}"
                )
                page.close()

            for rel_path in ("HowItWorks.html", "TryIt.html"):
                _check_mobile_menu_escape(browser, port, rel_path)
                print(f"PASS {rel_path}: #mobile-menu Escape dismissal verified")
                _check_mobile_menu_narrow_viewport(browser, port, rel_path, screenshots_dir)
                print(f"PASS {rel_path} @ 320x640: mobile menu offset sync, focusout collapse, Escape & resize verified")

            _check_non_sticky_pages_unaffected(browser, port)
            print("PASS Home.html & index.html: unaffected (no has-sticky-header / --sticky-header-offset)")

            browser.close()
    finally:
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify sticky-header scroll-padding-top and Shift+Tab focus visibility in headless Chromium."
    )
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
