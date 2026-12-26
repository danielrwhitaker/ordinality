/* Synchronized direct-manipulation state controller for the 1280px Ordinality Home Workbench.
 * Couples auto-snapshot Working Copy file inspection, per-hunk Revert/Restore diff controls,
 * interactive `ord` CLI execution, dynamic clickable SVG DAG nodes, and the timeline scrubber
 * across a unified per-repository reactive workspace store.
 */
(function (global) {
  'use strict';

  const fixtures = global.HOME_WORKBENCH_FIXTURES;
  if (!fixtures) {
    return;
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const BASE_VIEWBOX_WIDTH = 1200;
  const BASE_VIEWBOX_HEIGHT = 130;
  const MAX_FIT_NODES = 5;
  const NODE_SPACING_SCROLL = 240;
  const BASE_MIN_WIDTH_REM = 72;

  function cloneState(obj) {
    return JSON.parse(JSON.stringify(obj));
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function createSvgElement(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (key) {
        el.setAttribute(key, String(attrs[key]));
      });
    }
    return el;
  }

  function recomputeFileStatusFromHunks(fileEntry) {
    if (!fileEntry.hunks || fileEntry.hunks.length === 0) {
      fileEntry.status = 'CLEAN';
      return;
    }
    const allReverted = fileEntry.hunks.every(function (h) {
      return h.status === 'reverted';
    });
    if (allReverted) {
      fileEntry.status = 'REVERTED';
      return;
    }
    fileEntry.status = 'M';
  }

  function buildWorkspaceStore() {
    const store = {};
    const repoWorkspaces = fixtures.repoWorkspaces || {};

    fixtures.repositories.forEach(function (repo) {
      const raw = repoWorkspaces[repo.id] || {
        fileOrder: fixtures.fileOrder || [],
        defaultRevisionIndex: fixtures.defaultRevisionIndex || 0,
        nextSnapshotNumber: 4093,
        revisions: fixtures.revisions || [],
      };
      const revisions = cloneState(raw.revisions);
      revisions.forEach(function (rev, idx) {
        rev.index = idx;
        raw.fileOrder.forEach(function (filePath) {
          if (rev.files && rev.files[filePath]) {
            recomputeFileStatusFromHunks(rev.files[filePath]);
          }
        });
      });
      const defaultIdx = Math.max(0, Math.min(revisions.length - 1, raw.defaultRevisionIndex || 0));
      const defaultRev = revisions[defaultIdx];
      store[repo.id] = {
        repoId: repo.id,
        fileOrder: raw.fileOrder.slice(),
        revisions: revisions,
        selectedRevIndex: defaultIdx,
        selectedFile: (defaultRev && defaultRev.defaultFile) || raw.fileOrder[0] || '',
        nextSnapshotNumber: raw.nextSnapshotNumber || 4093,
      };
    });

    return store;
  }

  let workspaceStore = buildWorkspaceStore();

  const state = {
    repoId: fixtures.defaultRepoId,
    activeVerb: 'ord status',
    lastExitCode: 0,
    lastOutput: '',
  };

  // DOM references
  const repoSelector = document.getElementById('repo-selector');
  const paletteForm = document.getElementById('command-palette-form');
  const paletteInput = document.getElementById('command-palette-input');
  const fileTreeList = document.getElementById('file-tree-list');
  const wcChangeCounter = document.getElementById('wc-change-counter');
  const wcHeadLabel = document.getElementById('wc-head-label');
  const wcSyncLabel = document.getElementById('wc-sync-label');
  const activeFileLabel = document.getElementById('active-file-label');
  const diffContainer = document.getElementById('diff-container');
  const cmdStatusCode = document.getElementById('cmd-status-code');
  const commandOutputPre = document.getElementById('command-output-pre');
  const verbButtons = Array.from(document.querySelectorAll('.ord-verb-btn'));
  const selectedRevSummary = document.getElementById('selected-revision-summary');
  const dagContainer = document.querySelector('.svg-dag-container');
  const dagSvg = document.getElementById('dag-svg');
  const scrubber = document.getElementById('timeline-scrubber');
  const scrubberReadout = document.getElementById('scrubber-readout');

  function getActiveRepo() {
    return (
      fixtures.repositories.find(function (r) {
        return r.id === state.repoId;
      }) || fixtures.repositories[0]
    );
  }

  function getActiveWorkspace() {
    return workspaceStore[state.repoId] || workspaceStore[fixtures.defaultRepoId];
  }

  function getCurrentRevision() {
    const ws = getActiveWorkspace();
    return ws.revisions[ws.selectedRevIndex];
  }

  function getStatusPayload() {
    const repo = getActiveRepo();
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    const changes = [];
    const conflicts = [];
    const clean = [];

    ws.fileOrder.forEach(function (filePath) {
      const entry = rev.files[filePath];
      if (!entry) return;
      if (entry.status === 'M') {
        changes.push({ path: filePath, kind: 'modified' });
      } else if (entry.status === 'C') {
        conflicts.push({ path: filePath, kind: 'content' });
      } else {
        clean.push(filePath);
      }
    });

    return {
      repo: repo.repo,
      branch: repo.branch,
      working_copy: rev.changeId,
      head: rev.id,
      changes: changes,
      conflicts: conflicts,
      clean: clean,
    };
  }

  function formatStatusJson() {
    const p = getStatusPayload();
    return JSON.stringify(
      {
        repo: p.repo,
        working_copy: p.working_copy,
        head: p.head,
        branch: p.branch,
        changes: p.changes,
        conflicts: p.conflicts,
      },
      null,
      0
    ).replace(/,"/g, ', "').replace(/":/g, '": ').replace(/^\{/, '{ ').replace(/\}$/, ' }');
  }

  function renderAsciiLogGraph() {
    // Mirrors crates/pqvcs-cli/src/commands/log_graph.rs (topological newest-first, @ for working copy, o for others)
    const ws = getActiveWorkspace();
    const lines = [];
    for (let i = ws.revisions.length - 1; i >= 0; i -= 1) {
      const r = ws.revisions[i];
      const symbol = i === ws.selectedRevIndex ? '@' : 'o';
      const statusTag = r.reverted ? ' [reverted]' : i === ws.selectedRevIndex ? ' (HEAD)' : '';
      lines.push(symbol + ' ' + r.id + ' ' + r.label + ' [' + r.actor + ']' + statusTag);
    }
    return lines.join('\n');
  }

  function renderLiveDiffText() {
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    const entry = rev.files[ws.selectedFile];
    if (!entry || entry.hunks.length === 0) {
      return 'No diff hunks for ' + ws.selectedFile + ' at ' + rev.id + ' (working copy clean).';
    }
    const parts = ['diff --ord a/' + ws.selectedFile + ' b/' + ws.selectedFile];
    entry.hunks.forEach(function (hunk) {
      parts.push(hunk.header + ' [' + hunk.status.toUpperCase() + ']');
      if (hunk.status === 'reverted') {
        parts.push('  (hunk reverted in working copy)');
      } else {
        hunk.lines.forEach(function (line) {
          parts.push(line.text);
        });
      }
    });
    return parts.join('\n');
  }

  function announceStatus(message) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceStatus === 'function') {
      global.OrdLiveAnnouncer.announceStatus(message);
    }
  }

  function announceAlert(message) {
    if (global.OrdLiveAnnouncer && typeof global.OrdLiveAnnouncer.announceAlert === 'function') {
      global.OrdLiveAnnouncer.announceAlert(message);
    }
  }

  function setCommandOutput(text, exitCode, announcement) {
    state.lastOutput = text;
    state.lastExitCode = exitCode;
    commandOutputPre.textContent = text;
    cmdStatusCode.textContent = 'exit ' + exitCode;
    cmdStatusCode.classList.toggle('is-error', exitCode !== 0);
    if (announcement === false) {
      return;
    }
    if (exitCode !== 0) {
      announceAlert(announcement || text);
    } else if (typeof announcement === 'string' && announcement.trim()) {
      announceStatus(announcement);
    }
  }

  function setActiveVerbButton(verb) {
    state.activeVerb = verb;
    verbButtons.forEach(function (btn) {
      const isMatch = btn.dataset.ordCmd === verb;
      btn.classList.toggle('is-active', isMatch);
      btn.setAttribute('aria-pressed', isMatch ? 'true' : 'false');
    });
  }

  function preserveFocus(container, renderFn, options) {
    if (global.OrdFocusManager && typeof global.OrdFocusManager.preserveFocus === 'function') {
      return global.OrdFocusManager.preserveFocus(container, renderFn, options);
    }
    renderFn();
    return null;
  }

  function computeSnapshotDigest(snapshotNum, changedFiles) {
    let acc = (snapshotNum * 2654435761) >>> 0;
    const seed = changedFiles.join(',');
    for (let i = 0; i < seed.length; i += 1) {
      acc = ((acc << 5) - acc + seed.charCodeAt(i)) >>> 0;
    }
    const hexA = acc.toString(16).padStart(8, '0');
    const hexB = ((acc ^ 0x5a3c9f1d) >>> 0).toString(16).padStart(8, '0');
    return 'sha384:' + hexA + hexB;
  }

  function renderFileTree() {
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    let modifiedCount = 0;

    preserveFocus(fileTreeList, function () {
      fileTreeList.innerHTML = '';

      ws.fileOrder.forEach(function (filePath) {
        const entry = rev.files[filePath];
        if (!entry) return;
        recomputeFileStatusFromHunks(entry);
        if (entry.status === 'M') {
          modifiedCount += 1;
        }

        const isSelected = filePath === ws.selectedFile;
        const li = document.createElement('li');
        li.className = 'file-row' + (isSelected ? ' is-selected' : '');
        li.dataset.file = filePath;

        const selectBtn = document.createElement('button');
        selectBtn.type = 'button';
        selectBtn.className = 'file-select-btn';
        selectBtn.dataset.file = filePath;
        selectBtn.setAttribute('aria-pressed', isSelected ? 'true' : 'false');

        const nameSpan = document.createElement('span');
        nameSpan.className = 'file-name';
        nameSpan.textContent = filePath;

        const badge = document.createElement('span');
        let badgeClass = 'file-badge';
        if (entry.status === 'M') {
          badgeClass += ' is-modified';
        } else if (entry.status === 'REVERTED') {
          badgeClass += ' is-reverted';
        }
        badge.className = badgeClass;
        badge.textContent = entry.status;

        selectBtn.appendChild(nameSpan);
        selectBtn.appendChild(badge);
        selectBtn.addEventListener('click', function () {
          selectFile(filePath);
        });

        li.appendChild(selectBtn);

        li.addEventListener('click', function (e) {
          if (e.target && e.target.closest('button')) return;
          selectFile(filePath);
        });

        fileTreeList.appendChild(li);
      });
    });

    wcChangeCounter.textContent = modifiedCount + ' modified';
    wcHeadLabel.textContent = 'HEAD: ' + rev.id;
    wcSyncLabel.textContent = rev.reverted ? 'run reverted' : '.git synced';
  }

  function renderDiffPane() {
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    const entry = rev.files[ws.selectedFile];
    activeFileLabel.textContent = ws.selectedFile;
    const diffLabel = 'File diff code for ' + ws.selectedFile;
    if (window.OrdKeyboardWidgets && typeof window.OrdKeyboardWidgets.enhanceScrollRegion === 'function') {
      window.OrdKeyboardWidgets.enhanceScrollRegion(diffContainer, diffLabel);
    } else {
      diffContainer.setAttribute('tabindex', '0');
      diffContainer.setAttribute('role', 'region');
      diffContainer.setAttribute('aria-label', diffLabel);
    }

    preserveFocus(
      diffContainer,
      function () {
        diffContainer.innerHTML = '';

        if (!entry) {
          return;
        }

        if (!entry.hunks || entry.hunks.length === 0) {
          const header = document.createElement('div');
          header.className = 'hunk-header';
          header.innerHTML =
            '<span class="hunk-range">Working copy clean · ' +
            escapeHtml(rev.id) +
            '</span>' +
            '<span class="hunk-status-pill is-clean" data-hunk-status="clean">CLEAN</span>';
          diffContainer.appendChild(header);

          const linesWrap = document.createElement('div');
          linesWrap.className = 'diff-lines';
          linesWrap.id = document.getElementById('view-action-log') ? 'wc-diff-lines' : 'diff-lines';

          (entry.cleanLines || []).forEach(function (line) {
            const row = document.createElement('div');
            row.className = 'diff-line diff-line-ctx';
            row.innerHTML =
              '<span class="line-num">' +
              line.num +
              '</span><span class="line-num">' +
              line.num +
              '</span><span class="line-code">' +
              escapeHtml(line.text) +
              '</span>';
            linesWrap.appendChild(row);
          });

          diffContainer.appendChild(linesWrap);
          return;
        }

        entry.hunks.forEach(function (hunk, idx) {
          const hunkBlock = document.createElement('div');
          hunkBlock.className = 'hunk-block';
          hunkBlock.dataset.hunkId = hunk.id;

          const header = document.createElement('div');
          header.className = 'hunk-header';

          const headerLeft = document.createElement('div');
          headerLeft.className = 'hunk-header-left';

          const rangeSpan = document.createElement('span');
          rangeSpan.className = 'hunk-range';
          rangeSpan.textContent = hunk.header;

          const statusPill = document.createElement('span');
          statusPill.className = 'hunk-status-pill is-' + hunk.status;
          statusPill.dataset.hunkStatus = hunk.status;
          if (idx === 0) {
            statusPill.id = 'hunk-status-badge';
          }
          statusPill.textContent = hunk.status.toUpperCase();

          headerLeft.appendChild(rangeSpan);
          headerLeft.appendChild(statusPill);

          const actions = document.createElement('div');
          actions.className = 'hunk-actions';

          const revertBtn = document.createElement('button');
          revertBtn.type = 'button';
          revertBtn.className = 'btn-hunk btn-hunk-revert';
          if (idx === 0) {
            revertBtn.id = 'btn-revert-hunk';
          }
          revertBtn.dataset.hunkAction = 'revert';
          revertBtn.textContent = hunk.status === 'reverted' ? 'Restore Hunk' : 'Revert Hunk';

          revertBtn.addEventListener('click', function () {
            if (hunk.status === 'reverted') {
              hunk.status = 'modified';
              recomputeFileStatusFromHunks(entry);
              renderFileTree();
              renderDiffPane();
              setCommandOutput(
                'Restored hunk ' + hunk.header + ' in ' + ws.selectedFile + '\n' + formatStatusJson(),
                0,
                'Restored hunk ' + hunk.header + ' in ' + ws.selectedFile + '. ' + wcChangeCounter.textContent + '.'
              );
            } else {
              hunk.status = 'reverted';
              recomputeFileStatusFromHunks(entry);
              renderFileTree();
              renderDiffPane();
              setCommandOutput(
                'Reverted hunk ' + hunk.header + ' in ' + ws.selectedFile + '\n' + formatStatusJson(),
                0,
                'Reverted hunk ' + hunk.header + ' in ' + ws.selectedFile + '. ' + wcChangeCounter.textContent + '.'
              );
            }
          });

          actions.appendChild(revertBtn);

          header.appendChild(headerLeft);
          header.appendChild(actions);
          hunkBlock.appendChild(header);

          const linesWrap = document.createElement('div');
          linesWrap.className = 'diff-lines' + (hunk.status === 'reverted' ? ' is-reverted' : '');
          if (idx === 0) {
            linesWrap.id = document.getElementById('view-action-log') ? 'wc-diff-lines' : 'diff-lines';
          }

          hunk.lines.forEach(function (line) {
            const row = document.createElement('div');
            row.className = 'diff-line diff-line-' + line.type;

            const oldNum = document.createElement('span');
            oldNum.className = 'line-num' + (line.type === 'del' ? ' is-del' : '');
            oldNum.textContent = line.oldLine !== null ? String(line.oldLine) : '';

            const newNum = document.createElement('span');
            newNum.className = 'line-num' + (line.type === 'add' ? ' is-add' : '');
            newNum.textContent = line.newLine !== null ? String(line.newLine) : '';

            const code = document.createElement('span');
            code.className = 'line-code';
            code.textContent = line.text;

            row.appendChild(oldNum);
            row.appendChild(newNum);
            row.appendChild(code);
            linesWrap.appendChild(row);
          });

          hunkBlock.appendChild(linesWrap);
          diffContainer.appendChild(hunkBlock);
        });
      },
      {
        resolveFallback: function (container, snapshot) {
          const hunkId = snapshot.attrs['data-hunk-id'];
          if (hunkId) {
            const escapedId = String(hunkId).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
            const block = container.querySelector('[data-hunk-id="' + escapedId + '"]');
            if (block) {
              return [
                block.querySelector('[data-hunk-action="revert"]'),
                block.querySelector('button'),
              ];
            }
          }
          return [container.querySelector('button:not([disabled])')];
        },
      }
    );
  }

  function renderDagAndScrubber() {
    const ws = getActiveWorkspace();
    const revisions = ws.revisions;
    const count = revisions.length;
    const idx = ws.selectedRevIndex;
    const rev = getCurrentRevision();

    const maxIndex = Math.max(0, count - 1);
    if (scrubber) {
      scrubber.max = String(maxIndex);
      const valueText =
        'Rev ' + (idx + 1) + ' of ' + count + ', ' + rev.id + ' ' + rev.label;
      if (window.OrdAriaState && typeof window.OrdAriaState.syncRangeValueText === 'function') {
        window.OrdAriaState.syncRangeValueText(scrubber, valueText, { value: idx });
      } else {
        scrubber.value = String(idx);
        scrubber.setAttribute('aria-valuetext', valueText);
      }
    }

    if (scrubberReadout) {
      scrubberReadout.textContent = 'Rev ' + (idx + 1) + ' / ' + count + ' (' + rev.id + ')';
    }

    if (selectedRevSummary) {
      selectedRevSummary.innerHTML =
        'Selected: <strong class="summary-highlight">' +
        escapeHtml(rev.id + ' ' + rev.label) +
        '</strong> (' +
        escapeHtml(rev.changedFilesLabel) +
        ')';
    }

    if (!dagSvg) {
      return;
    }

    const viewBoxWidth = count <= MAX_FIT_NODES ? BASE_VIEWBOX_WIDTH : count * NODE_SPACING_SCROLL;
    const step = count > 0 ? viewBoxWidth / count : BASE_VIEWBOX_WIDTH;
    const positions = revisions.map(function (_, nodeIdx) {
      return Math.round(step * (nodeIdx + 0.5));
    });
    const activeX = positions[idx] || 600;

    dagSvg.setAttribute('viewBox', '0 0 ' + viewBoxWidth + ' ' + BASE_VIEWBOX_HEIGHT);
    if (count > MAX_FIT_NODES) {
      const scaledRem = (BASE_MIN_WIDTH_REM * (viewBoxWidth / BASE_VIEWBOX_WIDTH)).toFixed(3) + 'rem';
      dagSvg.style.minWidth = scaledRem;
      dagSvg.style.width = scaledRem;
    } else {
      dagSvg.style.minWidth = '';
      dagSvg.style.width = '';
    }

    const focusedNode =
      document.activeElement && dagSvg.contains(document.activeElement)
        ? document.activeElement.closest('.dag-node')
        : null;
    const focusedNodeId = focusedNode ? focusedNode.getAttribute('data-id') : null;

    dagSvg.innerHTML = '';

    // 1. Connector edges
    for (let i = 0; i < count - 1; i += 1) {
      dagSvg.appendChild(
        createSvgElement('line', {
          stroke: 'var(--graph-edge, #64748B)',
          'stroke-width': 2,
          x1: positions[i],
          x2: positions[i + 1],
          y1: 45,
          y2: 45,
        })
      );
    }

    // 2. Selected revision cobalt ring
    dagSvg.appendChild(
      createSvgElement('circle', {
        id: 'active-ring',
        cx: activeX,
        cy: 45,
        r: 15,
        fill: 'none',
        stroke: '#2151DA',
        'stroke-width': 2,
      })
    );

    // 3. Revision nodes
    const hitWidth = Math.min(180, Math.max(80, Math.floor(step - 20)));
    let selectedNodeEl = null;
    let nodeToRefocus = null;

    revisions.forEach(function (nodeRev, nodeIdx) {
      const nodeX = positions[nodeIdx];
      const isSelected = nodeIdx === idx;
      const ariaLabel = nodeRev.id + ' ' + nodeRev.label + (nodeRev.reverted ? ' (reverted)' : '');

      const g = createSvgElement('g', {
        class: 'dag-node' + (isSelected ? ' is-selected' : '') + (nodeRev.reverted ? ' is-reverted' : ''),
        'data-id': nodeRev.id,
        'data-label': nodeRev.label,
        'data-rev': nodeIdx,
        role: 'button',
        tabindex: '0',
        'aria-label': ariaLabel,
        'aria-pressed': isSelected ? 'true' : 'false',
      });

      g.appendChild(
        createSvgElement('rect', {
          x: Math.round(nodeX - hitWidth / 2),
          y: 22,
          width: hitWidth,
          height: 62,
          fill: 'transparent',
          'pointer-events': 'all',
        })
      );

      let dotFill = 'var(--panel, #FFFFFF)';
      let dotStroke = 'var(--graph-edge, #64748B)';
      if (isSelected) {
        dotFill = 'var(--cobalt, #2151DA)';
        dotStroke = 'var(--panel, #FFFFFF)';
      } else if (nodeRev.reverted) {
        dotFill = 'var(--reverted-dot-bg, #FEF2F2)';
        dotStroke = 'var(--reverted-dot-stroke, #DC2626)';
      }

      const dotAttrs = {
        class: 'dag-dot',
        cx: nodeX,
        cy: 45,
        r: 10,
        fill: dotFill,
        stroke: dotStroke,
        'stroke-width': 2,
      };
      if (nodeRev.reverted) {
        dotAttrs['stroke-dasharray'] = '3 2';
      }
      g.appendChild(createSvgElement('circle', dotAttrs));

      if (nodeRev.reverted) {
        const markStroke = isSelected
          ? 'var(--panel, #FFFFFF)'
          : 'var(--reverted-dot-mark, #991B1B)';
        g.appendChild(
          createSvgElement('line', {
            class: 'dag-reverted-mark',
            x1: nodeX - 4,
            y1: 41,
            x2: nodeX + 4,
            y2: 49,
            stroke: markStroke,
            'stroke-width': 2,
            'pointer-events': 'none',
            'aria-hidden': 'true',
          })
        );
        g.appendChild(
          createSvgElement('line', {
            class: 'dag-reverted-mark',
            x1: nodeX + 4,
            y1: 41,
            x2: nodeX - 4,
            y2: 49,
            stroke: markStroke,
            'stroke-width': 2,
            'pointer-events': 'none',
            'aria-hidden': 'true',
          })
        );
      }

      const labelEl = createSvgElement('text', {
        class: 'dag-label',
        x: nodeX,
        y: 75,
        'text-anchor': 'middle',
        fill: isSelected
          ? 'var(--cobalt, #2151DA)'
          : nodeRev.reverted
            ? 'var(--reverted-label, #B91C1C)'
            : 'var(--ink, #0F172A)',
        'font-weight': isSelected ? '600' : '400',
        'aria-hidden': 'true',
      });
      labelEl.textContent = nodeRev.id + ' ' + nodeRev.label + (nodeRev.reverted ? ' (reverted)' : '');
      g.appendChild(labelEl);

      g.addEventListener('click', function () {
        selectRevision(nodeIdx);
      });
      g.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          selectRevision(nodeIdx);
        }
      });

      dagSvg.appendChild(g);

      if (isSelected) {
        selectedNodeEl = g;
      }
      if (focusedNodeId && nodeRev.id === focusedNodeId) {
        nodeToRefocus = g;
      }
    });

    // 4. Expanded tooltip clamped inside viewBoxWidth
    const tooltipWidth = 220;
    const clampedX = Math.max(10, Math.min(viewBoxWidth - tooltipWidth - 10, activeX - tooltipWidth / 2));
    const tooltipGroup = createSvgElement('g', {
      id: 'dag-tooltip',
      transform: 'translate(' + clampedX + ', 86)',
    });
    tooltipGroup.appendChild(
      createSvgElement('rect', {
        x: 0,
        y: 0,
        width: tooltipWidth,
        height: 32,
        fill: '#FFFFFF',
        stroke: '#2151DA',
        'stroke-width': 1,
      })
    );
    const tooltipTextEl = createSvgElement('text', {
      id: 'dag-tooltip-text',
      class: 'dag-tooltip-text',
      x: tooltipWidth / 2,
      y: 20,
      fill: '#0F172A',
      'text-anchor': 'middle',
    });
    const statusWord = rev.reverted ? 'reverted' : rev.tooltipStatus;
    tooltipTextEl.textContent = rev.changedFilesLabel + ' · ' + statusWord;
    tooltipGroup.appendChild(tooltipTextEl);
    dagSvg.appendChild(tooltipGroup);

    if (nodeToRefocus && typeof nodeToRefocus.focus === 'function') {
      try {
        nodeToRefocus.focus({ preventScroll: true });
      } catch (_err) {
        nodeToRefocus.focus();
      }
    }

    if (dagContainer && dagContainer.scrollWidth > dagContainer.clientWidth) {
      let targetScrollLeft = (activeX / viewBoxWidth) * dagContainer.scrollWidth - dagContainer.clientWidth / 2;
      if (selectedNodeEl && typeof selectedNodeEl.getBoundingClientRect === 'function') {
        const containerRect = dagContainer.getBoundingClientRect();
        const nodeRect = selectedNodeEl.getBoundingClientRect();
        if (nodeRect.width > 0) {
          const nodeCenterInContainer =
            nodeRect.left - containerRect.left + dagContainer.scrollLeft + nodeRect.width / 2;
          targetScrollLeft = nodeCenterInContainer - dagContainer.clientWidth / 2;
        }
      }
      dagContainer.scrollLeft = Math.max(
        0,
        Math.min(dagContainer.scrollWidth - dagContainer.clientWidth, targetScrollLeft)
      );
    } else if (dagContainer) {
      dagContainer.scrollLeft = 0;
    }
  }

  function selectFile(filePath) {
    const ws = getActiveWorkspace();
    ws.selectedFile = filePath;
    renderFileTree();
    renderDiffPane();
    const rev = getCurrentRevision();
    const entry = rev.files[filePath];
    const hunkCount = entry && Array.isArray(entry.hunks) ? entry.hunks.length : 0;
    announceStatus(
      'Selected ' +
        filePath +
        ' (' +
        hunkCount +
        (hunkCount === 1 ? ' diff hunk).' : ' diff hunks).')
    );
  }

  function notifyChange(source) {
    if (typeof CustomEvent !== 'function') return;
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();
    document.dispatchEvent(
      new CustomEvent('ord:working-copy-change', {
        detail: {
          repoId: state.repoId,
          revId: rev.id.replace(/^#/, ''),
          revIndex: ws.selectedRevIndex,
          source: source || 'working-copy',
        },
      })
    );
  }

  function selectRevision(index, options) {
    const opts = options || {};
    const ws = getActiveWorkspace();
    if (index < 0 || index >= ws.revisions.length) return;
    ws.selectedRevIndex = index;
    const rev = getCurrentRevision();
    ws.selectedFile = rev.defaultFile || ws.fileOrder[0] || '';
    renderDagAndScrubber();
    renderFileTree();
    renderDiffPane();
    setActiveVerbButton('ord status');
    if (paletteInput) {
      paletteInput.value = '$ ord status --json';
    }
    setCommandOutput(
      formatStatusJson(),
      0,
      opts.silent
        ? false
        : 'Selected ' + rev.id + ' ' + rev.label + ' (' + rev.changedFilesLabel + '). ' + wcChangeCounter.textContent + '.'
    );
    if (!opts.silent) {
      notifyChange('revision');
    }
  }

  function selectRevisionById(revId, options) {
    const ws = getActiveWorkspace();
    const normalized = String(revId || '').replace(/^#/, '');
    const idx = ws.revisions.findIndex(function (r) {
      return r.id.replace(/^#/, '') === normalized;
    });
    if (idx !== -1 && idx !== ws.selectedRevIndex) {
      selectRevision(idx, options);
    }
  }

  function setRepo(repoId, options) {
    const opts = options || {};
    const match = fixtures.repositories.find(function (r) {
      return r.id === repoId;
    });
    if (!match) return;
    state.repoId = match.id;
    if (repoSelector && repoSelector.value !== match.id) {
      repoSelector.value = match.id;
    }
    renderDagAndScrubber();
    renderFileTree();
    renderDiffPane();
    setActiveVerbButton('ord status');
    if (paletteInput) {
      paletteInput.value = '$ ord status --json';
    }
    setCommandOutput(
      formatStatusJson(),
      0,
      opts.silent
        ? false
        : 'Switched repository to ' + match.repo + ' on ' + match.branch + '. ' + wcChangeCounter.textContent + '.'
    );
    if (!opts.silent) {
      notifyChange('repo');
    }
  }

  function resetWorkingCopy() {
    workspaceStore = buildWorkspaceStore();
    state.repoId = fixtures.defaultRepoId;
    state.activeVerb = 'ord status';
    if (repoSelector) {
      repoSelector.value = state.repoId;
    }
    if (paletteInput) {
      paletteInput.value = '$ ord status --json';
    }
    renderDagAndScrubber();
    renderFileTree();
    renderDiffPane();
    setActiveVerbButton('ord status');
    setCommandOutput(formatStatusJson(), 0, false);
  }

  function parseUndoTargetId(cleaned) {
    const tokens = cleaned.split(/\s+/).slice(2);
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok || tok === '--run') continue;
      if (/^#?\d+$/.test(tok)) {
        return tok.charAt(0) === '#' ? tok : '#' + tok;
      }
    }
    return null;
  }

  function executeCommand(rawCmd) {
    const cleaned = rawCmd.replace(/^\$\s*/, '').trim();
    if (!cleaned) {
      setCommandOutput('Usage: ord <status|diff|save|undo --run 8f2a|log|proof verify>', 1);
      return;
    }

    paletteInput.value = '$ ' + cleaned;
    const ws = getActiveWorkspace();
    const rev = getCurrentRevision();

    if (cleaned === 'ord status' || cleaned === 'ord status --json') {
      setActiveVerbButton('ord status');
      const statusPayload = getStatusPayload();
      setCommandOutput(
        formatStatusJson(),
        0,
        'ord status exited 0. ' +
          statusPayload.head +
          ', ' +
          statusPayload.changes.length +
          ' modified, ' +
          statusPayload.conflicts.length +
          ' conflicts.'
      );
      return;
    }

    if (cleaned === 'ord diff' || cleaned.indexOf('ord diff ') === 0) {
      setActiveVerbButton('ord diff');
      const diffEntry = rev.files[ws.selectedFile];
      const hunkCount = diffEntry && diffEntry.hunks ? diffEntry.hunks.length : 0;
      const diffSummary =
        hunkCount === 0
          ? 'ord diff exited 0. No diff hunks for ' + ws.selectedFile + ' at ' + rev.id + '.'
          : 'ord diff exited 0. Showing ' +
            hunkCount +
            ' hunk' +
            (hunkCount === 1 ? '' : 's') +
            ' for ' +
            ws.selectedFile +
            ' at ' +
            rev.id +
            '.';
      setCommandOutput(renderLiveDiffText(), 0, diffSummary);
      return;
    }

    if (cleaned === 'ord save' || cleaned.indexOf('ord save ') === 0) {
      setActiveVerbButton('ord save');
      const payload = getStatusPayload();
      const allowEmpty = cleaned.indexOf('--allow-empty') !== -1;
      if (payload.changes.length === 0 && !allowEmpty) {
        setCommandOutput(
          'Working copy clean at ' + rev.id + '. Pass --allow-empty to record an empty snapshot.',
          1
        );
        return;
      }
      const changedPaths = payload.changes.map(function (item) {
        return item.path;
      });
      const snapshotNum = ws.nextSnapshotNumber;
      ws.nextSnapshotNumber += 1;
      const nextId = '#' + snapshotNum;
      const changedFilesLabel =
        changedPaths.length + ' changed file' + (changedPaths.length === 1 ? '' : 's');
      const defaultFile =
        changedPaths.indexOf(ws.selectedFile) !== -1
          ? ws.selectedFile
          : changedPaths[0] || ws.selectedFile;

      const clonedFiles = cloneState(rev.files);
      ws.fileOrder.forEach(function (filePath) {
        if (clonedFiles[filePath]) {
          recomputeFileStatusFromHunks(clonedFiles[filePath]);
        }
      });

      const newRev = {
        index: ws.revisions.length,
        id: nextId,
        changeId: 'ord-change-' + snapshotNum,
        label: 'Local Snapshot',
        actor: 'human:local',
        parents: [rev.id],
        changedFilesLabel: changedFilesLabel,
        tooltipStatus: 'verified',
        proofDigest: computeSnapshotDigest(snapshotNum, changedPaths),
        reverted: false,
        defaultFile: defaultFile,
        files: clonedFiles,
      };

      ws.revisions.push(newRev);
      ws.selectedRevIndex = ws.revisions.length - 1;
      ws.selectedFile = newRev.defaultFile;

      renderDagAndScrubber();
      renderFileTree();
      renderDiffPane();

      const saveMsg =
        'Saved local snapshot ' +
        nextId +
        ' (' +
        changedPaths.length +
        ' modified file' +
        (changedPaths.length === 1 ? '' : 's') +
        (changedPaths.length > 0 ? ': ' + changedPaths.join(', ') : '') +
        '; auto-snapshot signed locally, .git synced).';
      setCommandOutput(saveMsg, 0, 'ord save exited 0. ' + saveMsg);
      return;
    }

    if (cleaned.indexOf('ord undo --run ') === 0 || cleaned === 'ord undo' || cleaned.indexOf('ord undo ') === 0) {
      setActiveVerbButton('ord undo --run 8f2a');
      const explicitTargetId = parseUndoTargetId(cleaned);
      let targetIdx = ws.selectedRevIndex;

      if (explicitTargetId) {
        targetIdx = ws.revisions.findIndex(function (r) {
          return r.id === explicitTargetId;
        });
        if (targetIdx === -1) {
          setCommandOutput(
            'Cannot undo ' + explicitTargetId + ': revision not found in ' + getActiveRepo().label + '.',
            1
          );
          return;
        }
      }

      const targetRev = ws.revisions[targetIdx];
      if (!targetRev) {
        setCommandOutput('Cannot undo: no active revision selected.', 1);
        return;
      }

      if (targetRev.reverted) {
        setCommandOutput(
          'Cannot undo ' + targetRev.id + ' (' + targetRev.label + '): revision is already reverted.',
          1
        );
        return;
      }

      const parentId = targetRev.parents && targetRev.parents.length > 0 ? targetRev.parents[0] : null;
      if (!parentId) {
        setCommandOutput(
          'Cannot undo root revision ' + targetRev.id + ' (' + targetRev.label + '): no parent revision exists.',
          1
        );
        return;
      }

      const parentIdx = ws.revisions.findIndex(function (r) {
        return r.id === parentId;
      });
      if (parentIdx === -1) {
        setCommandOutput(
          'Cannot undo ' + targetRev.id + ': parent revision ' + parentId + ' not found.',
          1
        );
        return;
      }

      const parentRev = ws.revisions[parentIdx];
      targetRev.reverted = true;
      targetRev.tooltipStatus = 'reverted';
      ws.selectedRevIndex = parentIdx;
      ws.selectedFile = parentRev.defaultFile || ws.fileOrder[0] || '';

      renderDagAndScrubber();
      renderFileTree();
      renderDiffPane();

      const undoMsg =
        'Reverted ' +
        targetRev.label +
        ' (' +
        targetRev.id +
        ') -> restored working copy to ' +
        parentRev.id +
        ' (' +
        parentRev.label +
        ').';
      setCommandOutput(undoMsg, 0, 'ord undo exited 0. ' + undoMsg);
      notifyChange('undo');
      return;
    }

    if (cleaned === 'ord log' || cleaned.indexOf('ord log ') === 0) {
      setActiveVerbButton('ord log');
      setCommandOutput(
        renderAsciiLogGraph(),
        0,
        'ord log exited 0. Showing ' + ws.revisions.length + ' revisions; HEAD at ' + rev.id + ' ' + rev.label + '.'
      );
      return;
    }

    if (cleaned === 'ord proof verify' || cleaned.indexOf('ord proof verify') === 0) {
      setActiveVerbButton('ord proof verify');
      const proofMsg =
        'Proof OK (offline): ML-DSA-87 + ECDSA P-384 composite signature + SHA-384 tree digest ' +
        rev.proofDigest +
        ' verified for ' +
        rev.id +
        ' (' +
        rev.changeId +
        ', early-preview draft format).';
      setCommandOutput(proofMsg, 0, 'ord proof verify exited 0. ' + proofMsg);
      return;
    }

    setCommandOutput(
      'Unknown command: "' +
        cleaned +
        '". Try: ord status --json, ord diff, ord save, ord undo --run 8f2a, ord log, ord proof verify',
      1
    );
  }

  // Event bindings
  if (repoSelector) {
    repoSelector.addEventListener('change', function () {
      setRepo(repoSelector.value);
    });
  }

  if (paletteForm) {
    paletteForm.addEventListener('submit', function (e) {
      e.preventDefault();
      executeCommand(paletteInput.value);
    });
  }

  verbButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      executeCommand(btn.dataset.ordCmd || '');
    });
  });

  if (scrubber) {
    scrubber.addEventListener('input', function (e) {
      selectRevision(parseInt(e.target.value, 10));
    });
    scrubber.addEventListener('change', function (e) {
      selectRevision(parseInt(e.target.value, 10));
    });
  }

  // Initial render
  renderDagAndScrubber();
  renderFileTree();
  renderDiffPane();
  setActiveVerbButton('ord status');
  setCommandOutput(formatStatusJson(), 0, false);

  global.OrdWorkingCopy = {
    getState: function () {
      const ws = getActiveWorkspace();
      const rev = getCurrentRevision();
      return {
        repoId: state.repoId,
        revId: rev.id.replace(/^#/, ''),
        revIndex: ws.selectedRevIndex,
      };
    },
    setRepo: setRepo,
    selectRevisionById: selectRevisionById,
    selectRevisionIndex: selectRevision,
    executeCommand: executeCommand,
    reset: resetWorkingCopy,
  };
})(window);
