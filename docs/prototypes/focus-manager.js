/* Shared zero-dependency focus-preservation and overlay-return utility for Ordinality prototypes.
 * Preserves keyboard focus (and contenteditable caret offsets) across innerHTML re-renders
 * and moves focus safely before hiding containers or disabling active controls (WCAG 2.2 SC 2.4.3, 2.4.7).
 */
(function (global) {
  'use strict';

  var TRACKED_ATTRS = [
    'data-conflict-id',
    'data-proof-id',
    'data-change-id',
    'data-row-action',
    'data-hunk-id',
    'data-hunk-action',
    'data-hunk-editor',
    'data-hunk-card-index',
    'data-stage-checkbox',
    'data-file-path',
    'data-diff-file-path',
    'data-file',
    'data-ord-ref',
    'data-json-key',
    'data-check-key',
    'data-rehearse-candidate',
    'data-rehearse-cell',
    'data-agent-run',
    'data-oplog-id',
    'data-toggle-key-trust',
    'data-cli-entry-id',
    'data-cli-action',
  ];

  var SINGLE_ATTR_PRIORITY = [
    'data-stage-checkbox',
    'data-conflict-id',
    'data-proof-id',
    'data-hunk-editor',
    'data-hunk-card-index',
    'data-file-path',
    'data-diff-file-path',
    'data-file',
    'data-ord-ref',
    'data-json-key',
    'data-check-key',
    'data-rehearse-candidate',
    'data-rehearse-cell',
    'data-agent-run',
    'data-oplog-id',
    'data-toggle-key-trust',
    'data-cli-entry-id',
  ];

  function escapeAttrValue(value) {
    return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  function isVisible(el) {
    if (!el || !el.isConnected) {
      return false;
    }
    if (el.hidden) {
      return false;
    }
    if (typeof el.closest === 'function' && el.closest('[hidden], [inert]')) {
      return false;
    }
    if (typeof global.getComputedStyle === 'function') {
      var style = global.getComputedStyle(el);
      if (!style || style.display === 'none' || style.visibility === 'hidden') {
        return false;
      }
    }
    if (typeof el.getClientRects === 'function' && el.getClientRects().length === 0) {
      return false;
    }
    return true;
  }

  var FOCUSABLE_TAGS = {
    A: true,
    BUTTON: true,
    INPUT: true,
    SELECT: true,
    TEXTAREA: true,
    SUMMARY: true,
  };

  function canReceiveFocus(el) {
    if (!el || el.nodeType !== 1) {
      return false;
    }
    if (el.isContentEditable) {
      return true;
    }
    if (typeof el.getAttribute === 'function') {
      var tabIndexAttr = el.getAttribute('tabindex');
      if (tabIndexAttr !== null && tabIndexAttr !== '') {
        var parsed = parseInt(tabIndexAttr, 10);
        if (!isNaN(parsed)) {
          return true;
        }
      }
    }
    var tag = el.tagName ? el.tagName.toUpperCase() : '';
    if (tag === 'A') {
      return typeof el.hasAttribute === 'function' && el.hasAttribute('href');
    }
    return Boolean(FOCUSABLE_TAGS[tag]);
  }

  function isFocusable(el) {
    if (!isVisible(el)) {
      return false;
    }
    if (el.disabled) {
      return false;
    }
    if (typeof el.getAttribute === 'function' && el.getAttribute('aria-disabled') === 'true') {
      return false;
    }
    if (!canReceiveFocus(el)) {
      return false;
    }
    return typeof el.focus === 'function';
  }

  function focusElement(el, options) {
    if (!isFocusable(el)) {
      return false;
    }
    var preventScroll = !options || options.preventScroll !== false;
    try {
      el.focus({ preventScroll: preventScroll });
    } catch (_err) {
      try {
        el.focus();
      } catch (_innerErr) {
        return false;
      }
    }
    return global.document && global.document.activeElement === el;
  }

  function getTextOffset(root, targetNode, targetOffset) {
    if (!root || !targetNode) {
      return null;
    }
    var doc = root.ownerDocument || global.document;
    if (!doc || typeof doc.createRange !== 'function') {
      return null;
    }
    try {
      var preRange = doc.createRange();
      preRange.selectNodeContents(root);
      preRange.setEnd(targetNode, targetOffset);
      return preRange.toString().length;
    } catch (_err) {
      return null;
    }
  }

  function isTextControl(el) {
    if (!el || !el.tagName) {
      return false;
    }
    var tag = el.tagName.toUpperCase();
    return tag === 'TEXTAREA' || tag === 'INPUT';
  }

  function captureSelection(el) {
    if (!el) {
      return null;
    }
    if (isTextControl(el)) {
      try {
        if (typeof el.selectionStart === 'number' && typeof el.selectionEnd === 'number') {
          return {
            kind: 'textControl',
            start: el.selectionStart,
            end: el.selectionEnd,
            direction: el.selectionDirection || 'none',
          };
        }
      } catch (_err) {
        return null;
      }
      return null;
    }
    if (!el.isContentEditable) {
      return null;
    }
    if (typeof global.getSelection !== 'function') {
      return null;
    }
    var sel = global.getSelection();
    if (!sel || sel.rangeCount === 0) {
      return null;
    }
    var range = sel.getRangeAt(0);
    if (!el.contains(range.startContainer) || !el.contains(range.endContainer)) {
      return null;
    }
    var start = getTextOffset(el, range.startContainer, range.startOffset);
    var end = getTextOffset(el, range.endContainer, range.endOffset);
    if (start === null || end === null) {
      return null;
    }
    return { kind: 'contentEditable', start: start, end: end };
  }

  function resolveTextPosition(root, charOffset) {
    var doc = root.ownerDocument || global.document;
    var walker = doc.createTreeWalker(root, global.NodeFilter.SHOW_TEXT, null);
    var remaining = Math.max(0, charOffset);
    var node = walker.nextNode();
    var lastNode = null;
    while (node) {
      lastNode = node;
      var len = node.nodeValue ? node.nodeValue.length : 0;
      if (remaining <= len) {
        return { node: node, offset: remaining };
      }
      remaining -= len;
      node = walker.nextNode();
    }
    if (lastNode) {
      return { node: lastNode, offset: lastNode.nodeValue ? lastNode.nodeValue.length : 0 };
    }
    return { node: root, offset: 0 };
  }

  function restoreSelection(el, selectionSnapshot) {
    if (!el || !selectionSnapshot) {
      return;
    }
    if (selectionSnapshot.kind === 'textControl') {
      if (!isTextControl(el) || typeof el.setSelectionRange !== 'function') {
        return;
      }
      try {
        var len = typeof el.value === 'string' ? el.value.length : 0;
        var start = Math.max(0, Math.min(selectionSnapshot.start, len));
        var end = Math.max(0, Math.min(selectionSnapshot.end, len));
        el.setSelectionRange(start, end, selectionSnapshot.direction || 'none');
      } catch (_err) {
        // Ignore selection restoration errors on unsupported input types.
      }
      return;
    }
    if (!el.isContentEditable) {
      return;
    }
    if (typeof global.getSelection !== 'function') {
      return;
    }
    var doc = el.ownerDocument || global.document;
    if (!doc || typeof doc.createRange !== 'function') {
      return;
    }
    try {
      var startPos = resolveTextPosition(el, selectionSnapshot.start);
      var endPos = resolveTextPosition(el, selectionSnapshot.end);
      var range = doc.createRange();
      range.setStart(startPos.node, startPos.offset);
      range.setEnd(endPos.node, endPos.offset);
      var sel = global.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
    } catch (_err) {
      // Ignore selection restoration errors when DOM structure changed incompatibly.
    }
  }

  function captureSnapshot(el, container, options) {
    var attrs = {};
    for (var i = 0; i < TRACKED_ATTRS.length; i += 1) {
      var attr = TRACKED_ATTRS[i];
      var val = el.getAttribute ? el.getAttribute(attr) : null;
      if (val !== null) {
        attrs[attr] = val;
      }
    }
    if (!attrs['data-hunk-id'] && typeof el.closest === 'function') {
      var hunkParent = el.closest('[data-hunk-id]');
      if (hunkParent && container.contains(hunkParent)) {
        attrs['data-hunk-id'] = hunkParent.getAttribute('data-hunk-id');
      }
    }
    if (!attrs['data-change-id'] && typeof el.closest === 'function') {
      var changeParent = el.closest('[data-change-id]');
      if (changeParent && container.contains(changeParent)) {
        attrs['data-change-id'] = changeParent.getAttribute('data-change-id');
      }
    }

    var key = null;
    if (options && typeof options.getKey === 'function') {
      key = options.getKey(el, container);
    }

    return {
      tagName: el.tagName,
      id: el.id || null,
      type: el.type || null,
      key: key,
      attrs: attrs,
      selection: captureSelection(el),
    };
  }

  function findBestMatch(container, selector, snapshot) {
    var matches = container.querySelectorAll(selector);
    var firstFocusable = null;
    for (var i = 0; i < matches.length; i += 1) {
      var candidate = matches[i];
      if (!isFocusable(candidate)) {
        continue;
      }
      if (snapshot.tagName && candidate.tagName === snapshot.tagName) {
        return candidate;
      }
      if (!firstFocusable) {
        firstFocusable = candidate;
      }
    }
    return firstFocusable;
  }

  function findReplacement(container, snapshot, options) {
    if (options && typeof options.resolveTarget === 'function') {
      var customTarget = options.resolveTarget(container, snapshot);
      if (customTarget && isFocusable(customTarget)) {
        return customTarget;
      }
    }

    if (options && typeof options.getKey === 'function' && snapshot.key !== null && snapshot.key !== undefined) {
      var allEls = container.querySelectorAll('*');
      for (var k = 0; k < allEls.length; k += 1) {
        if (options.getKey(allEls[k], container) === snapshot.key && isFocusable(allEls[k])) {
          return allEls[k];
        }
      }
    }

    var attrs = snapshot.attrs;
    var selector = null;

    if (attrs['data-change-id'] !== undefined && attrs['data-row-action'] !== undefined) {
      selector =
        '[data-change-id="' +
        escapeAttrValue(attrs['data-change-id']) +
        '"][data-row-action="' +
        escapeAttrValue(attrs['data-row-action']) +
        '"]';
      var rowActionMatch = findBestMatch(container, selector, snapshot);
      if (rowActionMatch) {
        return rowActionMatch;
      }
    } else if (attrs['data-change-id'] !== undefined) {
      selector = '[data-change-id="' + escapeAttrValue(attrs['data-change-id']) + '"]';
      var changeMatch = findBestMatch(container, selector, snapshot);
      if (changeMatch) {
        return changeMatch;
      }
    }

    if (attrs['data-hunk-id'] !== undefined && attrs['data-hunk-action'] !== undefined) {
      selector =
        '[data-hunk-id="' +
        escapeAttrValue(attrs['data-hunk-id']) +
        '"] [data-hunk-action="' +
        escapeAttrValue(attrs['data-hunk-action']) +
        '"]';
      var hunkActionMatch = findBestMatch(container, selector, snapshot);
      if (hunkActionMatch) {
        return hunkActionMatch;
      }
    }

    if (attrs['data-cli-entry-id'] !== undefined && attrs['data-cli-action'] !== undefined) {
      selector =
        '[data-cli-entry-id="' +
        escapeAttrValue(attrs['data-cli-entry-id']) +
        '"][data-cli-action="' +
        escapeAttrValue(attrs['data-cli-action']) +
        '"]';
      var cliActionMatch = findBestMatch(container, selector, snapshot);
      if (cliActionMatch) {
        return cliActionMatch;
      }
    }

    for (var i = 0; i < SINGLE_ATTR_PRIORITY.length; i += 1) {
      var attrName = SINGLE_ATTR_PRIORITY[i];
      if (attrs[attrName] !== undefined) {
        selector = '[' + attrName + '="' + escapeAttrValue(attrs[attrName]) + '"]';
        var attrMatch = findBestMatch(container, selector, snapshot);
        if (attrMatch) {
          return attrMatch;
        }
      }
    }

    if (snapshot.id) {
      var byId = global.document ? global.document.getElementById(snapshot.id) : null;
      if (byId && container.contains(byId) && isFocusable(byId)) {
        return byId;
      }
    }

    return null;
  }

  function resolveCandidateList(candidates) {
    if (!candidates) {
      return [];
    }
    var rawList;
    if (typeof candidates === 'function') {
      rawList = [candidates()];
    } else if (typeof candidates === 'string' || candidates.nodeType === 1) {
      rawList = [candidates];
    } else if (typeof candidates.length === 'number') {
      rawList = Array.prototype.slice.call(candidates);
    } else {
      rawList = [candidates];
    }

    var out = [];
    for (var i = 0; i < rawList.length; i += 1) {
      var item = rawList[i];
      if (!item) {
        continue;
      }
      if (typeof item === 'function') {
        var nested = resolveCandidateList(item());
        for (var n = 0; n < nested.length; n += 1) {
          out.push(nested[n]);
        }
      } else if (typeof item === 'string') {
        if (global.document) {
          var found = global.document.querySelector(item);
          if (found) {
            out.push(found);
          }
        }
      } else if (item.nodeType === 1) {
        out.push(item);
      } else if (typeof item.length === 'number') {
        var nestedList = resolveCandidateList(item);
        for (var m = 0; m < nestedList.length; m += 1) {
          out.push(nestedList[m]);
        }
      }
    }
    return out;
  }

  function moveFocusSafely(candidates, options) {
    var list = resolveCandidateList(candidates);
    for (var i = 0; i < list.length; i += 1) {
      if (focusElement(list[i], options)) {
        return list[i];
      }
    }
    return null;
  }

  function preserveFocus(container, renderFn, options) {
    if (typeof renderFn !== 'function') {
      return null;
    }
    if (!container || !global.document) {
      renderFn();
      return null;
    }

    var active = global.document.activeElement;
    var shouldRestore =
      active &&
      active !== global.document.body &&
      active !== global.document.documentElement &&
      container.contains(active);

    if (!shouldRestore) {
      renderFn();
      return null;
    }

    var snapshot = captureSnapshot(active, container, options);
    renderFn();

    var target = findReplacement(container, snapshot, options);
    if (target && focusElement(target, options)) {
      if (snapshot.selection) {
        restoreSelection(target, snapshot.selection);
      }
      return target;
    }

    if (options && typeof options.resolveFallback === 'function') {
      var fallback = options.resolveFallback(container, snapshot);
      var focusedFallback = moveFocusSafely(fallback, options);
      if (focusedFallback) {
        if (snapshot.selection) {
          restoreSelection(focusedFallback, snapshot.selection);
        }
        return focusedFallback;
      }
    }

    return null;
  }

  global.OrdFocusManager = {
    preserveFocus: preserveFocus,
    moveFocusSafely: moveFocusSafely,
    isFocusable: isFocusable,
  };
})(window);
