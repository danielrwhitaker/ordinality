/* Shared zero-dependency ARIA state synchronization helpers for Ordinality prototypes.
 * Keeps visual state classes and WCAG 2.2 SC 4.1.2 ARIA attributes in sync across
 * toggle groups, current-item selectors, disclosures, and range scrubbers.
 */
(function (global) {
  'use strict';

  var disclosureCounter = 0;

  function toElementList(controls) {
    if (!controls) {
      return [];
    }
    if (typeof controls === 'string') {
      if (!global.document) {
        return [];
      }
      return Array.prototype.slice.call(global.document.querySelectorAll(controls));
    }
    if (Array.isArray(controls)) {
      return controls.filter(Boolean);
    }
    if (typeof controls.length === 'number') {
      return Array.prototype.slice.call(controls).filter(Boolean);
    }
    return [];
  }

  function isMatch(el, activeControl) {
    if (typeof activeControl === 'function') {
      return Boolean(activeControl(el));
    }
    return Boolean(activeControl && el === activeControl);
  }

  function syncPressedGroup(controls, activeControl, options) {
    var list = toElementList(controls);
    var opts = options || {};
    var activeClass = typeof opts.activeClass === 'string' ? opts.activeClass : null;
    var activeClassName = typeof opts.activeClassName === 'string' ? opts.activeClassName : null;
    var inactiveClassName = typeof opts.inactiveClassName === 'string' ? opts.inactiveClassName : null;

    list.forEach(function (el) {
      var active = isMatch(el, activeControl);
      el.setAttribute('aria-pressed', active ? 'true' : 'false');
      if (activeClassName !== null && inactiveClassName !== null) {
        el.className = active ? activeClassName : inactiveClassName;
      } else if (activeClass) {
        el.classList.toggle(activeClass, active);
      }
    });

    return list;
  }

  function syncCurrentGroup(controls, activeControl, options) {
    var list = toElementList(controls);
    var opts = options || {};
    var token = typeof opts.token === 'string' && opts.token ? opts.token : 'true';
    var activeClass = typeof opts.activeClass === 'string' ? opts.activeClass : null;

    list.forEach(function (el) {
      var active = isMatch(el, activeControl);
      if (active) {
        el.setAttribute('aria-current', token);
      } else {
        el.removeAttribute('aria-current');
      }
      if (activeClass) {
        el.classList.toggle(activeClass, active);
      }
    });

    return list;
  }

  function syncDisclosure(trigger, panel, expanded, options) {
    if (!trigger || !panel) {
      return false;
    }
    var opts = options || {};
    var hiddenClass = typeof opts.hiddenClass === 'string' && opts.hiddenClass ? opts.hiddenClass : 'hidden';

    if (!panel.id) {
      if (typeof opts.panelId === 'string' && opts.panelId) {
        panel.id = opts.panelId;
      } else {
        disclosureCounter += 1;
        panel.id = 'ord-disclosure-panel-' + disclosureCounter;
      }
    }

    var isExpanded;
    if (typeof expanded === 'boolean') {
      isExpanded = expanded;
      panel.classList.toggle(hiddenClass, !isExpanded);
    } else {
      isExpanded = !panel.classList.contains(hiddenClass);
    }

    trigger.setAttribute('aria-controls', panel.id);
    trigger.setAttribute('aria-expanded', isExpanded ? 'true' : 'false');
    return isExpanded;
  }

  function syncRangeValueText(input, valueText, options) {
    if (!input) {
      return '';
    }
    var opts = options || {};
    if (opts.value !== undefined && opts.value !== null) {
      input.value = String(opts.value);
    }
    var normalized = String(valueText == null ? '' : valueText).replace(/\s+/g, ' ').trim();
    if (normalized) {
      input.setAttribute('aria-valuetext', normalized);
    } else {
      input.removeAttribute('aria-valuetext');
    }
    return normalized;
  }

  function resolveElement(target, fallbackSelector) {
    if (target && typeof target === 'object' && target.nodeType === 1) {
      return target;
    }
    if (!global.document) {
      return null;
    }
    if (typeof target === 'string' && target) {
      return global.document.querySelector(target);
    }
    if (typeof fallbackSelector === 'string' && fallbackSelector) {
      return global.document.querySelector(fallbackSelector);
    }
    return null;
  }

  function bindStickyMobileMenu(options) {
    if (!global.document) {
      return null;
    }
    var doc = global.document;
    var root = doc.documentElement;
    var opts = options || {};
    var trigger = resolveElement(opts.trigger, '#mobile-menu-btn');
    var panel = resolveElement(opts.panel, '#mobile-menu');
    if (!trigger || !panel) {
      return null;
    }
    var header = resolveElement(opts.header, '.ord-header');
    if (!header && typeof trigger.closest === 'function') {
      header = trigger.closest('header');
    }
    var hiddenClass = typeof opts.hiddenClass === 'string' && opts.hiddenClass ? opts.hiddenClass : 'hidden';
    var desktopBreakpoint = typeof opts.desktopBreakpoint === 'number' && opts.desktopBreakpoint > 0
      ? opts.desktopBreakpoint
      : 900;
    var offsetPadding = typeof opts.offsetPadding === 'number' && opts.offsetPadding >= 0
      ? opts.offsetPadding
      : 16;

    function isExpanded() {
      return !panel.classList.contains(hiddenClass);
    }

    function clearStickyOffset() {
      if (root && root.style) {
        root.style.removeProperty('--sticky-header-offset');
      }
    }

    function isHeaderSticky() {
      if (!header || typeof global.getComputedStyle !== 'function') {
        return false;
      }
      var position = global.getComputedStyle(header).position;
      return position === 'sticky' || position === 'fixed';
    }

    function syncStickyOffset() {
      if (!isExpanded() || !header || !root || !root.style) {
        clearStickyOffset();
        return;
      }
      if (typeof global.innerWidth === 'number' && global.innerWidth >= desktopBreakpoint) {
        clearStickyOffset();
        return;
      }
      if (!isHeaderSticky()) {
        clearStickyOffset();
        return;
      }
      var rect = header.getBoundingClientRect();
      var height = Math.ceil(rect ? rect.height : 0);
      if (height > 0) {
        root.style.setProperty('--sticky-header-offset', (height + offsetPadding) + 'px');
      } else {
        clearStickyOffset();
      }
    }

    function setExpanded(expanded) {
      var nextState = syncDisclosure(trigger, panel, Boolean(expanded), { hiddenClass: hiddenClass });
      syncStickyOffset();
      return nextState;
    }

    syncDisclosure(trigger, panel, undefined, { hiddenClass: hiddenClass });
    syncStickyOffset();

    function onTriggerClick() {
      setExpanded(!isExpanded());
    }

    function onDocumentKeydown(event) {
      if (event.key === 'Escape' && isExpanded()) {
        var focusInMenu = panel.contains(doc.activeElement);
        setExpanded(false);
        if (focusInMenu) {
          trigger.focus();
        }
      }
    }

    function onHeaderFocusout(event) {
      if (!isExpanded() || !header) {
        return;
      }
      var nextTarget = event.relatedTarget;
      if (nextTarget && typeof header.contains === 'function' && header.contains(nextTarget)) {
        return;
      }
      if (nextTarget) {
        setExpanded(false);
      }
    }

    function onDocumentFocusin(event) {
      if (!isExpanded() || !header) {
        return;
      }
      if (event.target && typeof header.contains === 'function' && !header.contains(event.target)) {
        setExpanded(false);
      }
    }

    function onWindowResize() {
      if (isExpanded() && typeof global.innerWidth === 'number' && global.innerWidth >= desktopBreakpoint) {
        setExpanded(false);
        return;
      }
      syncStickyOffset();
    }

    trigger.addEventListener('click', onTriggerClick);
    doc.addEventListener('keydown', onDocumentKeydown);
    doc.addEventListener('focusin', onDocumentFocusin);
    if (header) {
      header.addEventListener('focusout', onHeaderFocusout);
    }
    if (typeof global.addEventListener === 'function') {
      global.addEventListener('resize', onWindowResize);
    }

    return {
      isExpanded: isExpanded,
      setExpanded: setExpanded,
      syncOffset: syncStickyOffset,
      destroy: function () {
        trigger.removeEventListener('click', onTriggerClick);
        doc.removeEventListener('keydown', onDocumentKeydown);
        doc.removeEventListener('focusin', onDocumentFocusin);
        if (header) {
          header.removeEventListener('focusout', onHeaderFocusout);
        }
        if (typeof global.removeEventListener === 'function') {
          global.removeEventListener('resize', onWindowResize);
        }
        clearStickyOffset();
      },
    };
  }

  global.OrdAriaState = {
    syncPressedGroup: syncPressedGroup,
    syncCurrentGroup: syncCurrentGroup,
    syncDisclosure: syncDisclosure,
    syncRangeValueText: syncRangeValueText,
    bindStickyMobileMenu: bindStickyMobileMenu,
  };
})(window);
