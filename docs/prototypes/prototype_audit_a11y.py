#!/usr/bin/env python3
"""Accessibility HTML parsers and audit helpers for 1280px Ordinality prototypes."""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parent


class StructuralA11yParser(HTMLParser):
    """Inspects skip links, landmarks, headings, button phrasing, and div/span section-labels."""

    _HEADING_TAGS = {"h1": 1, "h2": 2, "h3": 3, "h4": 4, "h5": 5, "h6": 6}
    _INVALID_BUTTON_CHILDREN = frozenset(
        {
            "h1", "h2", "h3", "h4", "h5", "h6",
            "div", "p", "section", "article", "aside", "header", "footer",
            "nav", "main", "ul", "ol", "li", "table", "form", "blockquote",
            "pre", "figure", "figcaption", "dl", "dt", "dd", "hr", "address",
        }
    )
    _VALID_TH_SCOPES = {"col", "row", "colgroup", "rowgroup"}
    _STATIC_PRESSED_IDS = {"agent-mode-diff-btn", "agent-mode-stat-btn"}
    _VOID_TAGS = {
        "area", "base", "br", "col", "embed", "hr", "img", "input",
        "link", "meta", "param", "source", "track", "wbr",
    }

    def __init__(self) -> None:
        super().__init__()
        self._in_body = False
        self._depth = 0
        self._main_depth = 0
        self._button_depth = 0
        self._nav_stack: list[dict[str, object]] = []
        self._panel_stack: list[tuple[int, str, list[int]]] = []
        self._table_stack: list[dict[str, object]] = []
        self._in_caption = False
        self._caption_parts: list[str] = []
        self._agent_filters_depth: int | None = None

        self.first_focusable: dict[str, str] | None = None
        self.main_elements: list[dict[str, str]] = []
        self.aside_in_main_count = 0
        self.div_in_button_count = 0
        self.invalid_button_children: list[tuple[int, str]] = []
        self.buttons_by_id: dict[str, dict[str, str]] = {}
        self.linkless_navs: list[str] = []
        self.section_label_non_headings: list[str] = []
        self.all_headings: list[int] = []
        self.view_panel_headings: list[tuple[str, list[int]]] = []
        self.tables: list[dict[str, object]] = []
        self.static_pressed_controls_missing_aria: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        classes = set(attr_map.get("class", "").split())

        if tag_l == "body":
            self._in_body = True

        if self._in_body and self.first_focusable is None:
            tabindex = attr_map.get("tabindex", "")
            is_focusable = (
                (tag_l == "a" and "href" in attr_map)
                or tag_l in {"button", "input", "select", "textarea"}
                or (tabindex != "" and tabindex != "-1")
            )
            if is_focusable:
                self.first_focusable = {
                    "tag": tag_l,
                    "class": attr_map.get("class", ""),
                    "href": attr_map.get("href", ""),
                }

        if tag_l == "main":
            self.main_elements.append(
                {
                    "id": attr_map.get("id", ""),
                    "tabindex": attr_map.get("tabindex", ""),
                }
            )
            self._main_depth += 1

        if tag_l == "aside" and self._main_depth > 0:
            self.aside_in_main_count += 1

        if self._button_depth > 0:
            if tag_l == "div":
                self.div_in_button_count += 1
            if tag_l in self._INVALID_BUTTON_CHILDREN:
                self.invalid_button_children.append((self.getpos()[0], tag_l))

        if tag_l == "button":
            btn_id = attr_map.get("id", "").strip()
            if btn_id:
                self.buttons_by_id[btn_id] = dict(attr_map)
            self._button_depth += 1
            btn_id = attr_map.get("id", "")
            in_agent_filters = self._agent_filters_depth is not None
            if in_agent_filters or btn_id in self._STATIC_PRESSED_IDS:
                aria_pressed = attr_map.get("aria-pressed", "").strip().lower()
                if aria_pressed not in {"true", "false"}:
                    btn_label = btn_id or attr_map.get("data-run-status", "") or "button"
                    self.static_pressed_controls_missing_aria.append(btn_label)

        if tag_l == "table":
            table_label = attr_map.get("id") or attr_map.get("class") or "table"
            self._table_stack.append(
                {
                    "label": table_label,
                    "has_caption": False,
                    "th_missing_scope": 0,
                }
            )
        elif tag_l == "caption" and self._table_stack:
            self._in_caption = True
            self._caption_parts = []
        elif tag_l == "th" and self._table_stack:
            scope = attr_map.get("scope", "").strip().lower()
            if scope not in self._VALID_TH_SCOPES:
                current_table = self._table_stack[-1]
                current_table["th_missing_scope"] = int(current_table["th_missing_scope"]) + 1

        if tag_l == "nav":
            self._nav_stack.append(
                {
                    "label": attr_map.get("aria-label", "") or attr_map.get("class", "") or "nav",
                    "has_interactive": False,
                }
            )
        elif self._nav_stack and ((tag_l == "a" and "href" in attr_map) or tag_l == "button"):
            for nav in self._nav_stack:
                nav["has_interactive"] = True

        if tag_l in {"div", "span"} and "section-label" in classes:
            self.section_label_non_headings.append(
                f"<{tag_l} class=\"{attr_map.get('class', '')}\">"
            )

        if tag_l in self._HEADING_TAGS:
            level = self._HEADING_TAGS[tag_l]
            self.all_headings.append(level)
            if self._panel_stack:
                self._panel_stack[-1][2].append(level)

        if tag_l not in self._VOID_TAGS:
            self._depth += 1
            if attr_map.get("id") == "agent-status-filters" and self._agent_filters_depth is None:
                self._agent_filters_depth = self._depth
            if "view-panel" in classes:
                panel_name = attr_map.get("data-view-panel") or attr_map.get("id") or "view-panel"
                self._panel_stack.append((self._depth, panel_name, []))

    def handle_data(self, data: str) -> None:
        if self._in_caption:
            self._caption_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if tag_l in self._VOID_TAGS:
            return
        if self._agent_filters_depth is not None and self._depth == self._agent_filters_depth:
            self._agent_filters_depth = None
        if self._panel_stack and self._panel_stack[-1][0] == self._depth:
            _, panel_name, headings = self._panel_stack.pop()
            self.view_panel_headings.append((panel_name, headings))
        self._depth = max(0, self._depth - 1)
        if tag_l == "caption" and self._in_caption:
            self._in_caption = False
            if self._table_stack and "".join(self._caption_parts).strip():
                self._table_stack[-1]["has_caption"] = True
            self._caption_parts = []
        elif tag_l == "table" and self._table_stack:
            self.tables.append(self._table_stack.pop())
        if tag_l == "main" and self._main_depth > 0:
            self._main_depth -= 1
        elif tag_l == "button" and self._button_depth > 0:
            self._button_depth -= 1
        elif tag_l == "nav" and self._nav_stack:
            nav = self._nav_stack.pop()
            if not nav["has_interactive"]:
                self.linkless_navs.append(str(nav["label"]))
        elif tag_l == "body":
            self._in_body = False


def audit_core_suite_structure(
    html_text: str,
    app_js_text: str,
    layout_css_text: str | None = None,
) -> list[str]:
    """Verify WCAG 2.2 structural requirements on index.html, app.js, and workbench-layout.css."""
    errors: list[str] = []
    parser = StructuralA11yParser()
    parser.feed(html_text)

    first = parser.first_focusable
    if (
        first is None
        or first["tag"] != "a"
        or "skip-link" not in first["class"].split()
        or first["href"] != "#main-content"
    ):
        errors.append(
            "index.html: first focusable element in <body> must be "
            '<a class="skip-link" href="#main-content">'
        )

    if len(parser.main_elements) != 1:
        errors.append(f"index.html: expected exactly 1 <main>, found {len(parser.main_elements)}")
    else:
        main_el = parser.main_elements[0]
        if main_el["id"] != "main-content" or main_el["tabindex"] != "-1":
            errors.append('index.html: <main> must have id="main-content" and tabindex="-1"')

    if parser.linkless_navs:
        errors.append(f"index.html: linkless <nav> found: {', '.join(parser.linkless_navs)}")

    if parser.section_label_non_headings:
        errors.append(
            f"index.html: found {len(parser.section_label_non_headings)} non-heading "
            ".section-label <div>/<span> elements (use semantic <h2>/<h3>)"
        )

    if parser.invalid_button_children:
        tags = ", ".join(f"<{tag}> (line {line})" for line, tag in parser.invalid_button_children)
        errors.append(
            f"index.html: invalid heading/block element(s) nested inside <button>: {tags}"
        )

    for tbl in parser.tables:
        if not tbl["has_caption"]:
            errors.append(
                f"index.html: <table> '{tbl['label']}' must include a non-empty <caption>"
            )
        missing_scope = int(tbl["th_missing_scope"])
        if missing_scope > 0:
            errors.append(
                f"index.html: <table> '{tbl['label']}' has {missing_scope} <th> element(s) "
                "missing a valid scope attribute"
            )

    if parser.static_pressed_controls_missing_aria:
        errors.append(
            "index.html: static filter/mode button(s) missing valid aria-pressed: "
            + ", ".join(parser.static_pressed_controls_missing_aria)
        )

    if not parser.view_panel_headings:
        errors.append("index.html: no .view-panel sections found for heading audit")
    for panel_name, headings in parser.view_panel_headings:
        h1_count = headings.count(1)
        if h1_count != 1:
            errors.append(
                f"index.html: view panel '{panel_name}' must contain exactly 1 <h1>, found {h1_count}"
            )
        if headings and headings[0] != 1:
            errors.append(
                f"index.html: view panel '{panel_name}' must start with <h1>, starts with <h{headings[0]}>"
            )
        for prev, curr in zip(headings, headings[1:]):
            if curr > prev + 1:
                errors.append(
                    f"index.html: view panel '{panel_name}' skips heading level <h{prev}> -> <h{curr}>"
                )

    if re.search(r"<(?:div|span)\b[^>]*class=[\"'][^\"']*\bsection-label\b", app_js_text):
        errors.append("app.js: dynamic .section-label markup must use semantic headings, not <div>/<span>")

    switch_view_match = re.search(r"function\s+switchView\s*\([^)]*\)\s*\{", app_js_text)
    switch_view_body = ""
    if switch_view_match:
        depth = 1
        idx = switch_view_match.end()
        while idx < len(app_js_text) and depth > 0:
            ch = app_js_text[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            idx += 1
        switch_view_body = app_js_text[switch_view_match.end() : idx]
    if not switch_view_body or "document.title" not in switch_view_body:
        errors.append("app.js: switchView() must update document.title for the active view")

    if "OrdAriaState.syncPressedGroup" not in app_js_text:
        errors.append("app.js: must use OrdAriaState.syncPressedGroup for toggle button groups")
    if "OrdAriaState.syncCurrentGroup" not in app_js_text:
        errors.append("app.js: must use OrdAriaState.syncCurrentGroup for current-item rail selectors")

    if "rehearsal-matrix-table" in app_js_text:
        if "<caption" not in app_js_text:
            errors.append("app.js: #rehearsal-matrix-table markup must include a <caption>")
        if 'scope="col"' not in app_js_text or 'scope="row"' not in app_js_text:
            errors.append(
                'app.js: #rehearsal-matrix-table markup must include scope="col" and scope="row" on <th> headers'
            )

    if layout_css_text is not None:
        for css_token in (".sr-only", ".skip-link", ".skip-link:focus", ".skip-link:focus-visible"):
            if css_token not in layout_css_text:
                errors.append(f"workbench-layout.css: missing required accessibility selector '{css_token}'")

    errors.extend(audit_html_prohibited_generic_aria("index.html", html_text))
    errors.extend(audit_js_prohibited_generic_aria("app.js", app_js_text))

    return errors


_GENERIC_ARIA_TAGS = frozenset({"div", "span", "pre", "p", "code"})
_PROHIBITED_GENERIC_ROLES = frozenset({"", "generic", "none", "presentation"})
_JS_GENERIC_TAG_RE = re.compile(
    r"<(div|span|pre|p|code)(?=[\s/>])([^<>]*?)>",
    re.IGNORECASE | re.DOTALL,
)
_JS_ARIA_LABEL_ATTR_RE = re.compile(
    r"\b(aria-labelledby|aria-label)\s*=",
    re.IGNORECASE,
)
_JS_ROLE_ATTR_RE = re.compile(
    r"\brole\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s\"'=<>`]+))",
    re.IGNORECASE,
)


def _has_valid_non_generic_role(role_value: str) -> bool:
    tokens = [token for token in role_value.strip().lower().split() if token]
    return bool(tokens) and tokens[0] not in _PROHIBITED_GENERIC_ROLES


def _check_generic_aria_label(
    rel_name: str,
    tag_lower: str,
    attr_map: dict[str, str],
    line_no: int,
) -> str | None:
    if tag_lower not in _GENERIC_ARIA_TAGS:
        return None
    label_attrs = [attr for attr in ("aria-label", "aria-labelledby") if attr in attr_map]
    if not label_attrs:
        return None
    role_val = attr_map.get("role", "")
    if _has_valid_non_generic_role(role_val):
        return None
    attrs_desc = "/".join(label_attrs)
    role_desc = f'role="{role_val}"' if "role" in attr_map else "no explicit role"
    return (
        f"{rel_name}:{line_no}: generic <{tag_lower}> uses {attrs_desc} with {role_desc} "
        "(use a semantic element, an explicit non-generic role, or .sr-only text)"
    )


class _GenericAriaLabelParser(HTMLParser):
    """Detect aria-label or aria-labelledby on generic elements lacking an explicit non-generic role."""

    def __init__(self, rel_name: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_name = rel_name
        self.errors: list[str] = []

    def _inspect_tag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        err = _check_generic_aria_label(self.rel_name, tag_lower, attr_map, self.getpos()[0])
        if err is not None:
            self.errors.append(err)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag(tag, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._inspect_tag(tag, attrs)


def audit_html_prohibited_generic_aria(rel_name: str, text: str) -> list[str]:
    """Audit a single HTML document for prohibited aria-label/aria-labelledby on generic elements."""
    parser = _GenericAriaLabelParser(rel_name)
    parser.feed(text)
    parser.close()
    return parser.errors


def audit_js_prohibited_generic_aria(rel_name: str, text: str) -> list[str]:
    """Audit JavaScript HTML templates for prohibited aria-label/aria-labelledby on generic elements."""
    errors: list[str] = []
    for match in _JS_GENERIC_TAG_RE.finditer(text):
        tag_lower = match.group(1).lower()
        normalized_attrs = match.group(2).replace('\\"', '"').replace("\\'", "'")
        label_attrs = sorted(
            {m.group(1).lower() for m in _JS_ARIA_LABEL_ATTR_RE.finditer(normalized_attrs)}
        )
        if not label_attrs:
            continue
        role_match = _JS_ROLE_ATTR_RE.search(normalized_attrs)
        role_val = ""
        if role_match is not None:
            role_val = next((group for group in role_match.groups() if group is not None), "")
        if _has_valid_non_generic_role(role_val):
            continue
        line_no = text.count("\n", 0, match.start()) + 1
        attrs_desc = "/".join(label_attrs)
        role_desc = f'role="{role_val}"' if role_match is not None else "no explicit role"
        errors.append(
            f"{rel_name}:{line_no}: generic <{tag_lower}> uses {attrs_desc} with {role_desc} "
            "(use a semantic element, an explicit non-generic role, or .sr-only text)"
        )
    return errors


def audit_page_structural_a11y(rel_name: str, html_text: str) -> list[str]:
    """Verify skip link, main landmark target, valid button phrasing, and copy-button label parity."""
    errors: list[str] = []
    parser = StructuralA11yParser()
    parser.feed(html_text)

    first = parser.first_focusable
    if (
        first is None
        or first["tag"] != "a"
        or "skip-link" not in first["class"].split()
        or first["href"] != "#main-content"
    ):
        errors.append(
            f"{rel_name}: first focusable element in <body> must be "
            '<a class="skip-link" href="#main-content">'
        )

    if len(parser.main_elements) != 1:
        errors.append(
            f"{rel_name}: expected exactly 1 <main>, found {len(parser.main_elements)}"
        )
    else:
        main_el = parser.main_elements[0]
        if main_el["id"] != "main-content" or main_el["tabindex"] != "-1":
            errors.append(
                f'{rel_name}: <main> must have id="main-content" and tabindex="-1"'
            )

    if parser.invalid_button_children:
        tags = ", ".join(f"<{tag}> (line {line})" for line, tag in parser.invalid_button_children)
        errors.append(
            f"{rel_name}: invalid heading/block element(s) nested inside <button>: {tags}"
        )

    copy_btn = parser.buttons_by_id.get("qs-copy-btn")
    if copy_btn is not None and "aria-label" in copy_btn:
        errors.append(
            f"{rel_name}: #qs-copy-btn must not declare static aria-label "
            "(let visible text provide the accessible name for WCAG 2.2 SC 2.5.3)"
        )

    return errors


def audit_walkthrough_chrome_css(css_text: str) -> list[str]:
    """Verify walkthrough-chrome.css defines shared bypass-block and sr-only rules."""
    errors: list[str] = []
    for css_token in (
        ".sr-only",
        ".skip-link",
        ".skip-link:focus",
        ".skip-link:focus-visible",
        'main[tabindex="-1"]:focus',
    ):
        if css_token not in css_text:
            errors.append(
                f"walkthrough-chrome.css: missing required accessibility selector '{css_token}'"
            )
    return errors


def audit_walkthrough_structural_a11y(
    prototype_dir: Path = PROTOTYPE_DIR,
    pages: tuple[str, ...] = ("Home.html", "HowItWorks.html", "TryIt.html", "index.html"),
) -> list[str]:
    """Audit all walkthrough pages and walkthrough-chrome.css for Level A structural a11y."""
    errors: list[str] = []
    chrome_css_path = prototype_dir / "walkthrough-chrome.css"
    if not chrome_css_path.exists():
        errors.append("missing required stylesheet: walkthrough-chrome.css")
    else:
        errors.extend(audit_walkthrough_chrome_css(chrome_css_path.read_text(encoding="utf-8")))

    for rel_name in pages:
        page_path = prototype_dir / rel_name
        if not page_path.exists():
            errors.append(f"missing walkthrough page for structural a11y check: {rel_name}")
            continue
        errors.extend(audit_page_structural_a11y(rel_name, page_path.read_text(encoding="utf-8")))

    return errors


_VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _IconAndWordmarkA11yParser(HTMLParser):
    """Detect unhidden Material Symbols ligatures and truncated 'rdinality' wordmarks."""

    def __init__(self, rel_name: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_name = rel_name
        self.errors: list[str] = []
        self._stack: list[dict[str, object]] = []

    def _check_icon_tag(self, attr_map: dict[str, str], line_no: int) -> None:
        classes = set(attr_map.get("class", "").split())
        if "material-symbols-outlined" not in classes:
            return
        aria_hidden = attr_map.get("aria-hidden", "").strip().lower() == "true"
        semantic_img = (
            attr_map.get("role", "").strip().lower() == "img"
            and bool(attr_map.get("aria-label", "").strip())
        )
        if not aria_hidden and not semantic_img:
            self.errors.append(
                f"{self.rel_name}:{line_no}: decorative .material-symbols-outlined "
                'icon missing aria-hidden="true"'
            )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        line_no = self.getpos()[0]
        self._check_icon_tag(attr_map, line_no)
        if tag_lower not in _VOID_HTML_TAGS:
            self._stack.append(
                {
                    "tag": tag_lower,
                    "line": line_no,
                    "attrs": attr_map,
                    "text_parts": [],
                    "has_sr_only_ordinality": False,
                    "rdinality_lines": [],
                }
            )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        self._check_icon_tag(attr_map, self.getpos()[0])

    def handle_data(self, data: str) -> None:
        if self._stack:
            text_parts = self._stack[-1]["text_parts"]
            assert isinstance(text_parts, list)
            text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        idx: int | None = None
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i]["tag"] == tag_lower:
                idx = i
                break
        if idx is None:
            return
        while len(self._stack) > idx:
            self._finalize_frame(self._stack.pop())

    def finish(self) -> None:
        while self._stack:
            self._finalize_frame(self._stack.pop())

    def _finalize_frame(self, frame: dict[str, object]) -> None:
        text_parts = frame["text_parts"]
        attrs = frame["attrs"]
        rdinality_lines = frame["rdinality_lines"]
        assert isinstance(text_parts, list)
        assert isinstance(attrs, dict)
        assert isinstance(rdinality_lines, list)

        text = "".join(text_parts).strip()
        classes = set(str(attrs.get("class", "")).split())
        parent = self._stack[-1] if self._stack else None

        if frame["tag"] == "span":
            if "sr-only" in classes and text == "Ordinality" and parent is not None:
                parent["has_sr_only_ordinality"] = True
            if text.lower() == "rdinality":
                line_no = frame["line"]
                if str(attrs.get("aria-hidden", "")).strip().lower() != "true":
                    self.errors.append(
                        f"{self.rel_name}:{line_no}: visual 'rdinality' span "
                        'missing aria-hidden="true"'
                    )
                if parent is not None:
                    parent_rd_lines = parent["rdinality_lines"]
                    assert isinstance(parent_rd_lines, list)
                    parent_rd_lines.append(line_no)
                else:
                    self.errors.append(
                        f"{self.rel_name}:{line_no}: 'rdinality' wordmark "
                        'missing <span class="sr-only">Ordinality</span>'
                    )

        if rdinality_lines and not frame["has_sr_only_ordinality"]:
            for rd_line in rdinality_lines:
                self.errors.append(
                    f"{self.rel_name}:{rd_line}: 'rdinality' wordmark "
                    'missing <span class="sr-only">Ordinality</span>'
                )


def audit_html_icon_and_wordmark_a11y(rel_name: str, text: str) -> list[str]:
    """Audit a single HTML document for unhidden icon ligatures and truncated wordmarks."""
    parser = _IconAndWordmarkA11yParser(rel_name)
    parser.feed(text)
    parser.close()
    parser.finish()
    return parser.errors


def audit_prototype_html_a11y(prototype_dir: Path = PROTOTYPE_DIR) -> list[str]:
    """Audit all prototype HTML and JS files for icon, wordmark, and generic ARIA label accessibility."""
    errors: list[str] = []
    for html_path in sorted(prototype_dir.rglob("*.html")):
        rel_name = html_path.relative_to(prototype_dir).as_posix()
        text = html_path.read_text(encoding="utf-8")
        errors.extend(audit_html_icon_and_wordmark_a11y(rel_name, text))
        errors.extend(audit_html_prohibited_generic_aria(rel_name, text))
    for js_path in sorted(prototype_dir.rglob("*.js")):
        rel_name = js_path.relative_to(prototype_dir).as_posix()
        text = js_path.read_text(encoding="utf-8")
        errors.extend(audit_js_prohibited_generic_aria(rel_name, text))
    return errors


_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_PX_VALUE_RE = re.compile(r"^(\d+(?:\.\d+)?)px$", re.IGNORECASE)
_TARGET_VAR_RE = re.compile(
    r"^var\(\s*--target-size-min(?:\s*,\s*(\d+(?:\.\d+)?)px)?\s*\)$",
    re.IGNORECASE,
)


def _extract_css_declarations(css_text: str, selector: str) -> dict[str, str]:
    """Extract property->value map for exact top-level CSS rule blocks matching selector."""
    cleaned = _CSS_COMMENT_RE.sub("", css_text)
    pattern = re.compile(
        rf"(?:^|[}}\n])\s*{re.escape(selector)}\s*\{{([^}}]*)\}}",
        re.MULTILINE,
    )
    declarations: dict[str, str] = {}
    for match in pattern.finditer(cleaned):
        body = match.group(1)
        for decl in body.split(";"):
            if ":" not in decl:
                continue
            prop, val = decl.split(":", 1)
            declarations[prop.strip().lower()] = val.strip()
    return declarations


def _resolve_target_px(raw_value: str | None, token_px: float | None) -> float | None:
    """Resolve a px length or var(--target-size-min) declaration into a float pixel value."""
    if not raw_value:
        return None
    val = raw_value.strip()
    px_match = _PX_VALUE_RE.match(val)
    if px_match:
        return float(px_match.group(1))
    var_match = _TARGET_VAR_RE.match(val)
    if var_match:
        if token_px is not None:
            return token_px
        if var_match.group(1) is not None:
            return float(var_match.group(1))
    return None


def audit_target_size_rules(
    tokens_css_text: str,
    styles_css_text: str,
    app_js_text: str | None = None,
    min_target_px: float = 24.0,
) -> list[str]:
    """Verify WCAG 2.2 SC 2.5.8 target-size token and minimum dimensions for workbench controls."""
    errors: list[str] = []

    cleaned_tokens = _CSS_COMMENT_RE.sub("", tokens_css_text)
    token_match = re.search(
        r"--target-size-min\s*:\s*(\d+(?:\.\d+)?)px\s*;",
        cleaned_tokens,
        re.IGNORECASE,
    )
    token_px: float | None = None
    if not token_match:
        errors.append(
            f"tokens.css: missing required --target-size-min custom property (>= {int(min_target_px)}px)"
        )
    else:
        token_px = float(token_match.group(1))
        if token_px < min_target_px:
            errors.append(
                f"tokens.css: --target-size-min must be at least {int(min_target_px)}px, found {token_px:g}px"
            )

    required_selectors: tuple[tuple[str, tuple[str, ...]], ...] = (
        (".code-line-picker", ("min-width", "min-height")),
        (".json-field-btn", ("min-height",)),
    )
    for selector, props in required_selectors:
        decls = _extract_css_declarations(styles_css_text, selector)
        if not decls:
            errors.append(f"styles.css: missing required target-size rule '{selector}'")
            continue
        for prop in props:
            raw_val = decls.get(prop)
            resolved = _resolve_target_px(raw_val, token_px)
            if resolved is None:
                errors.append(
                    f"styles.css: '{selector}' must declare {prop} >= {int(min_target_px)}px "
                    f"(found {raw_val!r})"
                )
            elif resolved < min_target_px:
                errors.append(
                    f"styles.css: '{selector}' {prop} must be at least {int(min_target_px)}px, "
                    f"found {resolved:g}px ({raw_val})"
                )

    if app_js_text is not None:
        if "<label class=\"code-line-picker\">" not in app_js_text and "<label class='code-line-picker'>" not in app_js_text:
            errors.append(
                'app.js: interactive .diff-line-checkbox must be wrapped in <label class="code-line-picker">'
            )
        if re.search(
            r"""<span\s+class=["']code-line-picker["']>\s*['"]?\s*\+?\s*['"]?<input[^>]*diff-line-checkbox""",
            app_js_text,
        ):
            errors.append(
                'app.js: interactive .diff-line-checkbox must not be wrapped in <span class="code-line-picker">'
            )

    return errors