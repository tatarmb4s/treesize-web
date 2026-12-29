(function () {
  const csrf = (function () {
    const match = document.cookie.match(/(?:^|; )ts_csrf=([^;]+)/);
    return match ? decodeURIComponent(match[1]) : '';
  })();

  const baseEl = document.getElementById('base');
  const scanBtn = document.getElementById('scanBtn');
  const tbody = document.querySelector('#results tbody');
  const statusEl = document.getElementById('status');
  const totalSummaryEl = document.getElementById('totalSummary');
  const errorBanner = document.getElementById('errorBanner');
  const toastContainer = document.getElementById('toastContainer');
  const debugPanel = document.getElementById('debugPanel');
  const breadcrumb = document.getElementById('breadcrumb');
  const goUpBtn = document.getElementById('goUpBtn');
  const suggestionsBox = document.getElementById('suggestions');
  const filterInput = document.getElementById('filterByName');
  const clearFilterBtn = document.getElementById('clearFilterBtn');
  const selectAllCheckbox = document.getElementById('selectAllCheckbox');
  const selectionSummaryEl = document.getElementById('selectionSummary');
  const selectFilteredBtn = document.getElementById('selectFilteredBtn');
  const deselectAllBtn = document.getElementById('deselectAllBtn');
  const deleteSelectedBtn = document.getElementById('deleteSelectedBtn');
  const themeSelect = document.getElementById('themeSelect');
  const emptyStateEl = document.getElementById('emptyState');

  const deleteModal = document.getElementById('deleteModal');
  const deleteModalCloseBtn = document.getElementById('deleteModalCloseBtn');
  const cancelDeleteBtn = document.getElementById('cancelDeleteBtn');
  const confirmDeleteBtn = document.getElementById('confirmDeleteBtn');
  const deleteModalLoading = document.getElementById('deleteModalLoading');
  const deleteModalError = document.getElementById('deleteModalError');
  const deleteSummaryGrid = document.getElementById('deleteSummaryGrid');
  const deleteListWrap = document.getElementById('deleteListWrap');

  let suggestionItems = [];
  let activeIndex = -1;
  let suggestionRequestSeq = 0;

  let sortKey = 'size';
  let sortOrder = 'desc';
  let currentRows = [];
  let currentScannedBase = '';
  const selectedPaths = new Set();
  let allowHistoryUpdates = false;

  let modalItems = [];
  let modalIncludedPaths = new Set();
  let modalBusy = false;

  const ICONS = {
    folder: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>',
    file: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="13 2 13 9 20 9"/></svg>',
    chevronRight: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="9 18 15 12 9 6"/></svg>',
    trash: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/><path d="M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/></svg>'
  };

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, function (ch) {
      return {
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
      }[ch];
    });
  }

  function setError(message) {
    if (!message) {
      errorBanner.classList.add('hidden');
      errorBanner.textContent = '';
      return;
    }
    errorBanner.textContent = message;
    errorBanner.classList.remove('hidden');
  }

  function showToast(message, isError) {
    const toast = document.createElement('div');
    toast.className = isError ? 'toast toast-error' : 'toast';
    toast.textContent = message;
    toastContainer.appendChild(toast);
    window.setTimeout(function () {
      toast.remove();
    }, 4000);
  }

  function formatBytes(bytes) {
    const value = Number(bytes) || 0;
    const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let idx = 0;
    let scaled = value;
    while (scaled >= 1024 && idx < units.length - 1) {
      scaled /= 1024;
      idx += 1;
    }
    return idx === 0 ? `${Math.round(scaled)} B` : `${scaled.toFixed(1)} ${units[idx]}`;
  }

  function formatNumber(n) {
    return (Number(n) || 0).toLocaleString();
  }

  function formatDate(iso) {
    if (!iso || iso.startsWith('1970-01-01')) {
      return '—';
    }
    return iso.replace('T', ' ').slice(0, 16);
  }

  function setDebugPanelVisible(visible) {
    debugPanel.classList.toggle('hidden', !visible);
  }

  async function loadDebug() {
    try {
      const res = await fetch('/api/csrf-debug', { headers: { 'X-CSRF-Token': csrf } });
      if (!res.ok) return;
      const data = await res.json();
      debugPanel.textContent = JSON.stringify({
        csrfCookie: data.cookieToken,
        headerRequired: data.headerRequired,
        authUser: data.user || '',
        cspMode: (document.currentScript && document.currentScript.nonce) ? 'nonce' : 'strict-self'
      }, null, 2);
      setDebugPanelVisible(true);
    } catch (_err) {
      setDebugPanelVisible(false);
    }
  }

  function updateSortHeaders() {
    document.querySelectorAll('th.sortable').forEach(function (th) {
      const key = th.dataset.key;
      const indicator = th.querySelector('.sort-indicator');
      const isActive = key === sortKey;
      th.classList.toggle('sort-active', isActive);
      if (indicator) {
        indicator.textContent = isActive ? (sortOrder === 'asc' ? '▲' : '▼') : '';
      }
    });
  }

  function getFilterText() {
    return ((filterInput && filterInput.value) || '').trim().toLowerCase();
  }

  function getVisibleRows() {
    const query = getFilterText();
    return query
      ? currentRows.filter(function (row) { return row.name.toLowerCase().includes(query); })
      : currentRows.slice();
  }

  function updateSelectionUI() {
    const visible = getVisibleRows();
    const visibleSelectedCount = visible.filter(function (r) { return selectedPaths.has(r.path); }).length;
    const totalSelectedCount = selectedPaths.size;

    if (selectAllCheckbox) {
      selectAllCheckbox.disabled = visible.length === 0;
      selectAllCheckbox.checked = visible.length > 0 && visibleSelectedCount === visible.length;
      selectAllCheckbox.indeterminate = visibleSelectedCount > 0 && visibleSelectedCount < visible.length;
    }

    if (deselectAllBtn) {
      deselectAllBtn.disabled = totalSelectedCount === 0;
    }

    if (deleteSelectedBtn) {
      deleteSelectedBtn.disabled = totalSelectedCount === 0;
      deleteSelectedBtn.textContent = totalSelectedCount > 0
        ? `Delete selected (${totalSelectedCount})`
        : 'Delete selected';
    }

    if (selectionSummaryEl) {
      if (totalSelectedCount > 0) {
        let selectedBytes = 0;
        currentRows.forEach(function (row) {
          if (selectedPaths.has(row.path)) {
            selectedBytes += Number(row.sizeBytes) || 0;
          }
        });
        selectionSummaryEl.textContent = `${totalSelectedCount} selected · ${formatBytes(selectedBytes)}`;
        selectionSummaryEl.classList.remove('hidden');
      } else {
        selectionSummaryEl.textContent = '';
        selectionSummaryEl.classList.add('hidden');
      }
    }
  }

  function updateStatusSummary(rows) {
    const visible = getVisibleRows();
    const totalBytes = rows.reduce(function (acc, r) { return acc + (Number(r.sizeBytes) || 0); }, 0);
    if (getFilterText()) {
      statusEl.textContent = `${visible.length} of ${rows.length} items`;
    } else {
      statusEl.textContent = `${rows.length} ${rows.length === 1 ? 'item' : 'items'}`;
    }
    totalSummaryEl.textContent = `Total: ${formatBytes(totalBytes)}`;
    totalSummaryEl.classList.toggle('hidden', rows.length === 0);
  }

  function navigateToFolder(path) {
    const normalized = path === '/' ? '/' : (path.endsWith('/') ? path : path + '/');
    if (filterInput) {
      filterInput.value = '';
      if (clearFilterBtn) clearFilterBtn.classList.add('hidden');
    }
    selectedPaths.clear();
    baseEl.blur();
    setPath(normalized, { openSuggestions: false });
    scan();
  }

  function renderRows(rows) {
    updateSortHeaders();
    updateStatusSummary(currentRows);

    if (rows.length === 0) {
      tbody.innerHTML = '';
      emptyStateEl.textContent = currentRows.length === 0
        ? 'This folder is empty or contains no readable items.'
        : 'No items match the current name filter.';
      emptyStateEl.classList.remove('hidden');
      updateSelectionUI();
      return;
    }

    emptyStateEl.classList.add('hidden');

    tbody.innerHTML = rows.map(function (row) {
      const pct = Math.max(0, Math.min(100, Number(row.percentOfParent) || 0));
      const barWidth = pct > 0 && pct < 1 ? 1 : Number(pct.toFixed(2));
      const isSelected = selectedPaths.has(row.path);
      const escapedPath = escapeHtml(row.path);
      const escapedName = escapeHtml(row.name);
      const rowClasses = [row.isDir ? 'is-dir' : 'is-file', isSelected ? 'is-selected' : ''].filter(Boolean).join(' ');
      const nameHtml = row.isDir
        ? `<button type="button" class="name-btn" data-action="open" data-path="${escapedPath}" title="Open ${escapedName}"><span class="name-text">${escapedName}</span></button>`
        : `<span class="name-text" title="${escapedName}">${escapedName}</span>`;
      const inaccessibleHtml = row.inaccessible
        ? '<span class="inaccessible-tag" title="Some entries could not be read">Restricted</span>'
        : '';

      return (
        `<tr class="${rowClasses}" data-path="${escapedPath}" data-is-dir="${row.isDir ? '1' : '0'}">
          <td class="col-check">
            <input type="checkbox" data-path="${escapedPath}" ${isSelected ? 'checked' : ''} aria-label="Select ${escapedName}">
          </td>
          <td class="col-name">
            <div class="name-wrap">
              <span class="entry-icon ${row.isDir ? 'is-folder' : 'is-file'}">${row.isDir ? ICONS.folder : ICONS.file}</span>
              ${nameHtml}
              ${inaccessibleHtml}
            </div>
          </td>
          <td class="col-type">
            <span class="type-badge ${row.isDir ? 'is-folder' : 'is-file'}">${row.isDir ? 'Folder' : 'File'}</span>
          </td>
          <td class="col-num">${formatBytes(row.sizeBytes)}</td>
          <td class="col-num">${formatBytes(row.allocatedBytes)}</td>
          <td class="col-num">${formatNumber(row.numFiles)}</td>
          <td class="col-num">${formatNumber(row.numDirs)}</td>
          <td class="col-percent">
            <div class="percent-wrap" title="${pct.toFixed(2)}% of parent folder">
              <svg class="percent-svg" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true">
                <rect class="percent-track" x="0" y="0" width="100" height="8" rx="4"></rect>
                <rect class="percent-fill${pct >= 50 ? ' is-high' : ''}" x="0" y="0" width="${barWidth}" height="8" rx="4"></rect>
              </svg>
              <span class="percent-label">${pct.toFixed(1)}%</span>
            </div>
          </td>
          <td class="col-date" title="${escapeHtml(row.modifiedIso)}">${escapeHtml(formatDate(row.modifiedIso))}</td>
          <td class="col-actions">
            <button type="button" class="btn btn-danger-ghost btn-xs" data-action="delete" data-path="${escapedPath}">Delete</button>
          </td>
        </tr>`
      );
    }).join('');

    tbody.querySelectorAll('button[data-action="delete"]').forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        openDeleteModal([btn.dataset.path]);
      });
    });

    tbody.querySelectorAll('button[data-action="open"]').forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        e.stopPropagation();
        navigateToFolder(btn.dataset.path);
      });
    });

    tbody.querySelectorAll('input[type="checkbox"][data-path]').forEach(function (cb) {
      cb.addEventListener('click', function (e) {
        e.stopPropagation();
      });
      cb.addEventListener('change', function () {
        const p = cb.dataset.path;
        const tr = cb.closest('tr');
        if (cb.checked) {
          selectedPaths.add(p);
        } else {
          selectedPaths.delete(p);
        }
        if (tr) {
          tr.classList.toggle('is-selected', cb.checked);
        }
        updateSelectionUI();
      });
    });

    tbody.querySelectorAll('tr[data-is-dir="1"]').forEach(function (tr) {
      tr.addEventListener('dblclick', function (e) {
        if (e.target.closest('input, button')) return;
        navigateToFolder(tr.dataset.path);
      });
    });

    updateSelectionUI();
  }

  function applyFilterAndRender() {
    if (clearFilterBtn) {
      clearFilterBtn.classList.toggle('hidden', !getFilterText());
    }
    renderRows(getVisibleRows());
  }

  async function scan() {
    const basePath = baseEl.value.trim();
    if (!basePath) {
      setError('Enter a base path.');
      return;
    }
    closeSuggestions();
    scanBtn.disabled = true;
    statusEl.textContent = 'Scanning…';
    setError('');
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ basePath: basePath, sort: sortKey, order: sortOrder })
      });
      if (!res.ok) {
        const text = await res.text();
        let message = text;
        try {
          const parsed = JSON.parse(text);
          if (parsed && parsed.error) message = parsed.error;
        } catch (_ignored) {
          message = text;
        }
        throw new Error(message);
      }
      const data = await res.json();
      if (currentScannedBase && currentScannedBase !== basePath) {
        selectedPaths.clear();
      }
      currentScannedBase = basePath;
      currentRows = data;
      const existingPaths = new Set(data.map(function (r) { return r.path; }));
      Array.from(selectedPaths).forEach(function (p) {
        if (!existingPaths.has(p)) selectedPaths.delete(p);
      });
      applyFilterAndRender();
    } catch (err) {
      statusEl.textContent = 'Error';
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      scanBtn.disabled = false;
    }
  }

  function closeDeleteModal() {
    if (modalBusy) return;
    deleteModal.classList.add('hidden');
    document.body.classList.remove('modal-open');
    modalItems = [];
    modalIncludedPaths.clear();
  }

  function updateModalTotalsAndButton() {
    const activeItems = modalItems.filter(function (item) {
      return item.ok && modalIncludedPaths.has(item.path);
    });
    const totalFiles = activeItems.reduce(function (acc, item) { return acc + (Number(item.numFiles) || 0); }, 0);
    const totalDirs = activeItems.reduce(function (acc, item) {
      return acc + (item.isDir ? 1 : 0) + (Number(item.numDirs) || 0);
    }, 0);
    const totalBytes = activeItems.reduce(function (acc, item) { return acc + (Number(item.sizeBytes) || 0); }, 0);

    deleteSummaryGrid.innerHTML =
      `<div class="summary-stat">
        <div class="summary-stat-label">Targets to delete</div>
        <div class="summary-stat-value">${formatNumber(activeItems.length)}</div>
      </div>
      <div class="summary-stat">
        <div class="summary-stat-label">Files / Folders</div>
        <div class="summary-stat-value">${formatNumber(totalFiles)} / ${formatNumber(totalDirs)}</div>
      </div>
      <div class="summary-stat">
        <div class="summary-stat-label">Space to free</div>
        <div class="summary-stat-value is-danger">${formatBytes(totalBytes)}</div>
      </div>`;

    confirmDeleteBtn.disabled = modalBusy || activeItems.length === 0;
    confirmDeleteBtn.textContent = activeItems.length > 0
      ? `Delete Permanently (${activeItems.length} · ${formatBytes(totalBytes)})`
      : 'Delete Permanently';
  }

  function renderDeletePreview(items) {
    modalItems = items;
    modalIncludedPaths = new Set(
      items.filter(function (item) { return item.ok; }).map(function (item) { return item.path; })
    );

    const autoExpandChildren = items.length === 1 || (items.length <= 2 && items.every(function (i) { return (i.totalChildEntries || 0) <= 40; }));

    deleteListWrap.innerHTML = items.map(function (item, idx) {
      const escapedPath = escapeHtml(item.path);
      const isChecked = item.ok && modalIncludedPaths.has(item.path);
      const cardClasses = [
        'delete-item-card',
        !item.ok ? 'is-invalid' : '',
        item.ok && !isChecked ? 'is-excluded' : ''
      ].filter(Boolean).join(' ');

      const metaParts = [];
      metaParts.push(item.isDir ? 'Folder' : (item.isSymlink ? 'Symlink' : 'File'));
      if (item.ok) {
        metaParts.push(formatBytes(item.sizeBytes));
        if (item.isDir) {
          metaParts.push(`${formatNumber(item.numFiles)} ${item.numFiles === 1 ? 'file' : 'files'}`);
          metaParts.push(`${formatNumber(item.numDirs)} ${item.numDirs === 1 ? 'subfolder' : 'subfolders'}`);
        }
      }

      let childrenHtml = '';
      if (item.ok && item.isDir) {
        const children = Array.isArray(item.children) ? item.children : [];
        if (children.length === 0) {
          childrenHtml =
            `<div class="delete-children-details">
              <div class="delete-truncated-note">Empty folder (0 nested items).</div>
            </div>`;
        } else {
          const rowsHtml = children.map(function (child) {
            return (
              `<div class="delete-child-row">
                <span class="delete-child-name">
                  <span class="entry-icon ${child.isDir ? 'is-folder' : 'is-file'}">${child.isDir ? ICONS.folder : ICONS.file}</span>
                  <span>${escapeHtml(child.relPath)}${child.isDir ? '/' : ''}</span>
                </span>
                <span class="delete-child-size">${child.isDir ? 'Folder' : formatBytes(child.sizeBytes)}</span>
              </div>`
            );
          }).join('');
          const truncatedHtml = item.truncatedCount > 0
            ? `<div class="delete-truncated-note">…and ${formatNumber(item.truncatedCount)} additional nested item(s) inside this folder will also be permanently deleted.</div>`
            : '';
          childrenHtml =
            `<details class="delete-children-details" ${autoExpandChildren ? 'open' : ''}>
              <summary class="delete-children-summary">Exact contents inside folder (${formatNumber(item.totalChildEntries)} ${item.totalChildEntries === 1 ? 'entry' : 'entries'})</summary>
              <div class="delete-children-list">${rowsHtml}</div>
              ${truncatedHtml}
            </details>`;
        }
      }

      return (
        `<div class="${cardClasses}" data-modal-index="${idx}">
          <div class="delete-item-head">
            <input type="checkbox" class="delete-item-check" data-modal-path="${escapedPath}" ${isChecked ? 'checked' : ''} ${item.ok ? '' : 'disabled'} aria-label="Include ${escapedPath} in deletion">
            <span class="entry-icon ${item.isDir ? 'is-folder' : 'is-file'}">${item.isDir ? ICONS.folder : ICONS.file}</span>
            <div class="delete-item-info">
              <div class="delete-item-path">${escapedPath}</div>
              <div class="delete-item-meta">${metaParts.map(function (part) { return `<span>${escapeHtml(part)}</span>`; }).join('<span>·</span>')}</div>
              ${item.error ? `<div class="delete-item-error">${escapeHtml(item.error)}</div>` : ''}
            </div>
          </div>
          ${childrenHtml}
        </div>`
      );
    }).join('');

    deleteListWrap.querySelectorAll('input.delete-item-check').forEach(function (cb) {
      cb.addEventListener('change', function () {
        const targetPath = cb.dataset.modalPath;
        const card = cb.closest('.delete-item-card');
        if (cb.checked) {
          modalIncludedPaths.add(targetPath);
        } else {
          modalIncludedPaths.delete(targetPath);
        }
        if (card) {
          card.classList.toggle('is-excluded', !cb.checked);
        }
        updateModalTotalsAndButton();
      });
    });

    deleteSummaryGrid.classList.remove('hidden');
    deleteListWrap.classList.remove('hidden');
    updateModalTotalsAndButton();
  }

  async function openDeleteModal(paths) {
    const basePath = baseEl.value.trim();
    if (!basePath) {
      setError('Enter a base path first.');
      return;
    }
    if (!paths || paths.length === 0) {
      setError('No items selected.');
      return;
    }

    closeSuggestions();
    deleteModal.classList.remove('hidden');
    document.body.classList.add('modal-open');
    deleteModalLoading.classList.remove('hidden');
    deleteModalError.classList.add('hidden');
    deleteModalError.textContent = '';
    deleteSummaryGrid.classList.add('hidden');
    deleteListWrap.classList.add('hidden');
    confirmDeleteBtn.disabled = true;
    confirmDeleteBtn.textContent = 'Delete Permanently';

    try {
      const res = await fetch('/api/delete-preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ basePath: basePath, paths: paths })
      });
      if (!res.ok) {
        const text = await res.text();
        let message = text;
        try {
          const parsed = JSON.parse(text);
          if (parsed && parsed.error) message = parsed.error;
        } catch (_ignored) {
          message = text;
        }
        throw new Error(message);
      }
      const data = await res.json();
      deleteModalLoading.classList.add('hidden');
      renderDeletePreview(data.items || []);
    } catch (err) {
      deleteModalLoading.classList.add('hidden');
      deleteModalError.textContent = `Could not inspect full folder contents: ${err instanceof Error ? err.message : String(err)}`;
      deleteModalError.classList.remove('hidden');
      const fallback = paths.map(function (p) {
        const row = currentRows.find(function (r) { return r.path === p; });
        return {
          path: p,
          name: row ? row.name : p,
          ok: true,
          error: null,
          isDir: row ? Boolean(row.isDir) : false,
          isSymlink: false,
          sizeBytes: row ? Number(row.sizeBytes) || 0 : 0,
          numFiles: row ? Number(row.numFiles) || 0 : 0,
          numDirs: row ? Number(row.numDirs) || 0 : 0,
          children: [],
          totalChildEntries: 0,
          truncatedCount: 0
        };
      });
      renderDeletePreview(fallback);
    }
  }

  async function executeConfirmedDelete() {
    const basePath = baseEl.value.trim();
    const pathsToDelete = modalItems
      .filter(function (item) { return item.ok && modalIncludedPaths.has(item.path); })
      .map(function (item) { return item.path; });

    if (!basePath || pathsToDelete.length === 0) return;

    modalBusy = true;
    confirmDeleteBtn.disabled = true;
    cancelDeleteBtn.disabled = true;
    deleteModalCloseBtn.disabled = true;
    confirmDeleteBtn.textContent = 'Deleting…';
    deleteModalError.classList.add('hidden');

    try {
      const res = await fetch('/api/delete', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
        body: JSON.stringify({ basePath: basePath, paths: pathsToDelete })
      });
      if (!res.ok) {
        const text = await res.text();
        throw new Error(text);
      }
      const data = await res.json();
      const results = Array.isArray(data.results) ? data.results : [];
      const succeeded = results.filter(function (r) { return r.ok; });
      const failed = results.filter(function (r) { return !r.ok; });

      succeeded.forEach(function (r) {
        selectedPaths.delete(r.path);
      });

      modalBusy = false;
      cancelDeleteBtn.disabled = false;
      deleteModalCloseBtn.disabled = false;
      closeDeleteModal();

      if (succeeded.length > 0) {
        showToast(`Deleted ${succeeded.length} ${succeeded.length === 1 ? 'item' : 'items'}.`, false);
      }
      if (failed.length > 0) {
        const details = failed.map(function (f) { return `${f.path}: ${f.error || 'failed'}`; }).join(' | ');
        setError(`Failed to delete ${failed.length} item(s): ${details}`);
      }
      await scan();
    } catch (err) {
      modalBusy = false;
      cancelDeleteBtn.disabled = false;
      deleteModalCloseBtn.disabled = false;
      deleteModalError.textContent = err instanceof Error ? err.message : String(err);
      deleteModalError.classList.remove('hidden');
      updateModalTotalsAndButton();
    }
  }

  function buildCrumbs(path) {
    breadcrumb.innerHTML = '';
    const cleaned = (path || '/').replace(/\/+/g, '/');
    const parts = cleaned.split('/').filter(Boolean);
    const accum = [];

    const rootBtn = document.createElement('button');
    rootBtn.type = 'button';
    rootBtn.className = parts.length === 0 ? 'crumb is-current' : 'crumb';
    rootBtn.innerHTML = `<span class="crumb-icon">${ICONS.folder}</span><span>/</span>`;
    rootBtn.addEventListener('click', function () {
      navigateToFolder('/');
    });
    breadcrumb.appendChild(rootBtn);

    parts.forEach(function (part, idx) {
      accum.push(part);
      const full = '/' + accum.join('/');
      const sep = document.createElement('span');
      sep.className = 'crumb-sep';
      sep.innerHTML = ICONS.chevronRight;
      breadcrumb.appendChild(sep);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = idx === parts.length - 1 ? 'crumb is-current' : 'crumb';
      btn.innerHTML = `<span class="crumb-icon">${ICONS.folder}</span><span>${escapeHtml(part)}</span>`;
      btn.addEventListener('click', function () {
        navigateToFolder(full);
      });
      breadcrumb.appendChild(btn);
    });
  }

  async function validatePath(path) {
    try {
      const res = await fetch(`/api/list-dir?path=${encodeURIComponent(path)}`);
      return res.ok;
    } catch (_err) {
      return false;
    }
  }

  function closeSuggestions() {
    suggestionRequestSeq += 1;
    suggestionsBox.classList.add('hidden');
    suggestionsBox.innerHTML = '';
    suggestionItems = [];
    activeIndex = -1;
  }

  function setPath(path, options) {
    const opts = options || {};
    baseEl.value = path;
    buildCrumbs(path);
    if (opts.openSuggestions) {
      refreshSuggestions(path);
    } else {
      closeSuggestions();
    }
    validatePath(path).then(function (ok) {
      if (baseEl.value === path) {
        baseEl.classList.toggle('invalid', !ok);
      }
    });
    if (allowHistoryUpdates && window.history && window.history.pushState) {
      const url = new URL(window.location.href);
      if (url.searchParams.get('path') !== path) {
        url.searchParams.set('path', path);
        window.history.pushState({ path: path }, '', url.toString());
      }
    }
  }

  function showSuggestions(items) {
    if (!items || items.length === 0 || document.activeElement !== baseEl) {
      suggestionsBox.classList.add('hidden');
      suggestionsBox.innerHTML = '';
      suggestionItems = [];
      activeIndex = -1;
      return;
    }
    suggestionsBox.innerHTML = items.map(function (it) {
      const escapedPath = escapeHtml(it.path);
      return (
        `<div class="suggestion-item" role="option" data-path="${escapedPath}" data-type="${escapeHtml(it.type)}">
          <span class="entry-icon ${it.type === 'dir' ? 'is-folder' : 'is-file'}">${it.type === 'dir' ? ICONS.folder : ICONS.file}</span>
          <span>${escapedPath}</span>
        </div>`
      );
    }).join('');
    suggestionsBox.classList.remove('hidden');
    suggestionItems = Array.from(suggestionsBox.querySelectorAll('.suggestion-item'));
    activeIndex = -1;
    suggestionItems.forEach(function (el, idx) {
      el.addEventListener('mouseenter', function () { setActiveIndex(idx); });
      el.addEventListener('mousedown', function (e) {
        e.preventDefault();
        acceptActive(idx);
      });
    });
  }

  function setActiveIndex(idx) {
    if (activeIndex >= 0 && activeIndex < suggestionItems.length) {
      suggestionItems[activeIndex].classList.remove('active');
    }
    activeIndex = idx;
    if (activeIndex >= 0 && activeIndex < suggestionItems.length) {
      suggestionItems[activeIndex].classList.add('active');
      suggestionItems[activeIndex].scrollIntoView({ block: 'nearest' });
    }
  }

  function acceptActive(idx) {
    if (idx < 0 || idx >= suggestionItems.length) return;
    const el = suggestionItems[idx];
    const p = el.getAttribute('data-path');
    const t = el.getAttribute('data-type');
    const isDir = t === 'dir';
    const nextPath = isDir && p !== '/' ? (p.endsWith('/') ? p : p + '/') : p;
    baseEl.focus();
    setPath(nextPath, { openSuggestions: isDir });
  }

  async function tryAcceptTyped() {
    const val = baseEl.value.trim();
    if (!val) return false;
    try {
      const res = await fetch(`/api/list-dir?path=${encodeURIComponent(val)}`);
      if (res.ok) {
        const withSlash = val === '/' ? '/' : (val.endsWith('/') ? val : val + '/');
        setPath(withSlash, { openSuggestions: false });
        return true;
      }
    } catch (_err) {
      return false;
    }
    return false;
  }

  async function refreshSuggestions(path) {
    if (document.activeElement !== baseEl) {
      closeSuggestions();
      return;
    }
    const reqId = ++suggestionRequestSeq;
    const normalized = path || '/';
    const parent = normalized === '/' ? '/' : (normalized.split('/').slice(0, -1).join('/') || '/');
    try {
      const res = await fetch(`/api/list-dir?path=${encodeURIComponent(parent)}`);
      if (!res.ok || reqId !== suggestionRequestSeq || document.activeElement !== baseEl) return;
      const data = await res.json();
      if (reqId !== suggestionRequestSeq || document.activeElement !== baseEl) return;
      const items = (data.entries || []).map(function (entry) {
        return {
          path: parent === '/' ? '/' + entry.name : parent + '/' + entry.name,
          type: entry.type
        };
      });
      const val = baseEl.value;
      const filtered = items.filter(function (it) { return it.path.startsWith(val); });
      showSuggestions(filtered);
    } catch (_err) {
      if (reqId === suggestionRequestSeq) {
        closeSuggestions();
      }
    }
  }

  function onHeaderClick(e) {
    const th = e.currentTarget;
    const key = th.dataset.key;
    if (sortKey === key) {
      sortOrder = sortOrder === 'asc' ? 'desc' : 'asc';
    } else {
      sortKey = key;
      sortOrder = key === 'name' ? 'asc' : 'desc';
    }
    scan();
  }

  function initTheme() {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    function applyThemePreference(pref) {
      document.documentElement.classList.remove('dark', 'theme-light', 'theme-dark');
      if (pref === 'light') {
        document.documentElement.classList.add('theme-light');
      } else if (pref === 'dark') {
        document.documentElement.classList.add('dark', 'theme-dark');
      } else if (mq.matches) {
        document.documentElement.classList.add('dark', 'theme-dark');
      } else {
        document.documentElement.classList.add('theme-light');
      }
    }
    const saved = localStorage.getItem('ts_theme_pref') || 'dark';
    if (themeSelect) themeSelect.value = saved;
    applyThemePreference(saved);
    mq.addEventListener('change', function () {
      const cur = (themeSelect && themeSelect.value) || 'system';
      if (cur === 'system') applyThemePreference('system');
    });
    if (themeSelect) {
      themeSelect.addEventListener('change', function () {
        const val = themeSelect.value;
        localStorage.setItem('ts_theme_pref', val);
        applyThemePreference(val);
      });
    }
  }

  function init() {
    initTheme();
    document.querySelectorAll('th.sortable').forEach(function (th) {
      th.addEventListener('click', onHeaderClick);
    });
    scanBtn.addEventListener('click', scan);

    if (goUpBtn) {
      goUpBtn.addEventListener('click', function () {
        const cur = baseEl.value || '/';
        if (cur === '/') return;
        const parent = cur.replace(/\/+$/, '').split('/').slice(0, -1).join('/') || '/';
        navigateToFolder(parent);
      });
    }

    if (filterInput) {
      filterInput.addEventListener('input', applyFilterAndRender);
    }

    if (clearFilterBtn) {
      clearFilterBtn.addEventListener('click', function () {
        filterInput.value = '';
        applyFilterAndRender();
        filterInput.focus();
      });
    }

    if (selectAllCheckbox) {
      selectAllCheckbox.addEventListener('change', function () {
        const visible = getVisibleRows();
        if (selectAllCheckbox.checked) {
          visible.forEach(function (r) { selectedPaths.add(r.path); });
        } else {
          visible.forEach(function (r) { selectedPaths.delete(r.path); });
        }
        applyFilterAndRender();
      });
    }

    if (selectFilteredBtn) {
      selectFilteredBtn.addEventListener('click', function () {
        getVisibleRows().forEach(function (r) { selectedPaths.add(r.path); });
        applyFilterAndRender();
      });
    }

    if (deselectAllBtn) {
      deselectAllBtn.addEventListener('click', function () {
        selectedPaths.clear();
        applyFilterAndRender();
      });
    }

    if (deleteSelectedBtn) {
      deleteSelectedBtn.addEventListener('click', function () {
        if (selectedPaths.size === 0) {
          setError('No items selected.');
          return;
        }
        openDeleteModal(Array.from(selectedPaths));
      });
    }

    deleteModalCloseBtn.addEventListener('click', closeDeleteModal);
    cancelDeleteBtn.addEventListener('click', closeDeleteModal);
    confirmDeleteBtn.addEventListener('click', executeConfirmedDelete);
    deleteModal.addEventListener('click', function (e) {
      if (e.target === deleteModal) closeDeleteModal();
    });

    baseEl.addEventListener('keydown', function (e) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (suggestionItems.length > 0) {
          setActiveIndex(Math.min(suggestionItems.length - 1, activeIndex + 1));
        }
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (suggestionItems.length > 0) {
          setActiveIndex(Math.max(-1, activeIndex - 1));
        }
      } else if (e.key === 'Enter') {
        e.preventDefault();
        if (e.ctrlKey) {
          closeSuggestions();
          scan();
          return;
        }
        if (activeIndex >= 0) {
          acceptActive(activeIndex);
        } else {
          tryAcceptTyped().then(function () {
            closeSuggestions();
            scan();
          });
        }
      } else if (e.key === 'Escape') {
        closeSuggestions();
        baseEl.blur();
      }
    });

    baseEl.addEventListener('input', function () {
      refreshSuggestions(baseEl.value);
    });

    baseEl.addEventListener('focus', function () {
      refreshSuggestions(baseEl.value);
    });

    document.addEventListener('click', function (e) {
      if (!suggestionsBox.contains(e.target) && e.target !== baseEl) {
        closeSuggestions();
      }
    });

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !deleteModal.classList.contains('hidden')) {
        closeDeleteModal();
      }
    });

    window.addEventListener('popstate', function () {
      const url = new URL(window.location.href);
      const paramPath = url.searchParams.get('path') || '/';
      allowHistoryUpdates = false;
      setPath(paramPath, { openSuggestions: false });
      allowHistoryUpdates = true;
      scan();
    });

    const url = new URL(window.location.href);
    const hadParam = url.searchParams.has('path');
    const paramPath = hadParam ? url.searchParams.get('path') : null;
    const initial = (hadParam && paramPath) ? paramPath : (baseEl.value || '/');
    setPath(initial, { openSuggestions: false });
    scan();
    if (hadParam && window.history && window.history.replaceState) {
      const updatedUrl = new URL(window.location.href);
      updatedUrl.searchParams.set('path', initial);
      window.history.replaceState({ path: initial }, '', updatedUrl.toString());
    }
    allowHistoryUpdates = true;

    const debugFlag = document.querySelector('meta[name="debug-ui"]');
    if (debugFlag) {
      loadDebug();
    }
  }

  init();
})();
