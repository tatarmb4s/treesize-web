import base64
import json
import logging
import os
import secrets
import subprocess
import threading
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from flask import Flask, Response, jsonify, make_response, request
from werkzeug.security import check_password_hash

try:
    from systemd.journal import JournalHandler
    _HAS_JOURNAL = True
except Exception:
    _HAS_JOURNAL = False


class RateLimiter:
    """In-memory token bucket limiter keyed by client and route."""

    def __init__(self, capacity: int, refill_per_second: float) -> None:
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self._buckets: Dict[str, Tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, tokens: float = 1.0) -> bool:
        """Consume tokens for a rate-limit key and return whether allowed."""
        now = time.monotonic()
        with self._lock:
            last, level = self._buckets.get(key, (now, self.capacity))
            elapsed = max(0.0, now - last)
            level = min(self.capacity, level + elapsed * self.refill_per_second)
            if level < tokens:
                self._buckets[key] = (now, level)
                return False
            self._buckets[key] = (now, level - tokens)
            return True


def configure_logging() -> logging.Logger:
    """Configure journald or stderr logging for the app."""
    logger = logging.getLogger("treesize-web")
    logger.setLevel(logging.INFO)
    if _HAS_JOURNAL:
        handler: logging.Handler = JournalHandler()
    else:
        handler = logging.StreamHandler()
    fmt = logging.Formatter("%(levelname)s %(message)s")
    handler.setFormatter(fmt)
    if not logger.handlers:
        logger.addHandler(handler)
    return logger


def b64_decode(data: str) -> bytes:
    """Decode base64 with missing padding tolerated."""
    padding = "=" * (-len(data) % 4)
    return base64.b64decode(data + padding)


def read_env_text(name: str, default: Optional[str] = None) -> str:
    """Read a required environment variable, with optional default."""
    value = os.environ.get(name, default)
    if value is None:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def load_env_file(path: str = ".env") -> None:
    """Load environment variables from a .env file if present."""
    try:
        if not os.path.isfile(path):
            return
        with open(path, "r", encoding="utf-8") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip("'\"")
                if key and key not in os.environ:
                    os.environ[key] = val
    except Exception:
        pass


def get_client_identity() -> str:
    """Return the remote IP address string."""
    return request.remote_addr or "unknown"


def parse_basic_auth(header: str) -> Optional[Tuple[str, str]]:
    """Parse an HTTP Basic Authorization header into username and password."""
    if not header.lower().startswith("basic "):
        return None
    try:
        raw = b64_decode(header.split(" ", 1)[1])
        decoded = raw.decode("utf-8", "strict")
        if ":" not in decoded:
            return None
        user, pwd = decoded.split(":", 1)
        return user, pwd
    except Exception:
        return None


def constant_time_equals(a: str, b: str) -> bool:
    """Constant-time string comparison wrapper."""
    return secrets.compare_digest(a.encode(), b.encode())


def require_auth(app_logger: logging.Logger) -> Optional[Response]:
    """Validate HTTP Basic credentials from the request or return a 401 response."""
    auth_header = request.headers.get("Authorization", "")
    parsed = parse_basic_auth(auth_header)
    if not parsed:
        resp = make_response("Unauthorized", 401)
        resp.headers["WWW-Authenticate"] = "Basic realm=treesize-web"
        return resp
    user, pwd = parsed
    expected_user = read_env_text("TREESIZE_USER", "admin")
    pass_hash = read_env_text("TREESIZE_PASS_HASH", "")
    if not constant_time_equals(user, expected_user) or not check_password_hash(pass_hash, pwd):
        app_logger.warning("auth_failed user=%s ip=%s", user, get_client_identity())
        resp = make_response("Unauthorized", 401)
        resp.headers["WWW-Authenticate"] = "Basic realm=treesize-web"
        return resp
    return None


def generate_csrf_token() -> str:
    """Create a random CSRF token."""
    return secrets.token_urlsafe(32)


def get_csrf_from_request() -> Tuple[str, str]:
    """Read CSRF cookie and header values from the request."""
    cookie = request.cookies.get("ts_csrf", "")
    header = request.headers.get("X-CSRF-Token", "")
    return cookie, header


def verify_csrf() -> Optional[Response]:
    """Enforce CSRF by comparing cookie and header tokens."""
    cookie, header = get_csrf_from_request()
    if not cookie or not header or not constant_time_equals(cookie, header):
        return make_response(jsonify({"error": "CSRF token invalid"}), 403)
    return None


DENYLIST_BASE_PREFIXES = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/lost+found",
)


def normalize_path(p: str) -> str:
    """Normalize and resolve a filesystem path."""
    return os.path.realpath(os.path.abspath(p))


def ensure_valid_base(base_path: str) -> str:
    """Validate a base directory against existence and denylist."""
    real = normalize_path(base_path)
    if not os.path.isdir(real):
        raise ValueError("Base path must be an existing directory")
    for prefix in DENYLIST_BASE_PREFIXES:
        if real == prefix or real.startswith(prefix + os.sep):
            raise ValueError("Base path is not allowed")
    return real


def is_within_base(base: str, target: str) -> bool:
    """Return True if target is inside base after realpath resolution."""
    try:
        base_real = normalize_path(base)
        target_real = normalize_path(target)
        common = os.path.commonpath([base_real, target_real])
        return common == base_real
    except Exception:
        return False


def format_ts(ts: float) -> str:
    """Format a POSIX timestamp to ISO 8601 string."""
    return datetime.fromtimestamp(ts).isoformat(timespec="seconds")


def safe_stat(path: str) -> Optional[os.stat_result]:
    """Return lstat result or None on error."""
    try:
        return os.lstat(path)
    except Exception:
        return None


def compute_entry_size(path: str) -> Tuple[int, int, int, int, bool]:
    """Compute recursive sizes and counts for a file tree without following symlinks."""
    size = 0
    allocated = 0
    files = 0
    dirs = 0
    inaccessible = False
    stack: List[str] = [path]
    while stack:
        current = stack.pop()
        st = safe_stat(current)
        if st is None:
            inaccessible = True
            continue
        if os.path.islink(current):
            files += 1
            size += getattr(st, "st_size", 0)
            allocated += getattr(st, "st_blocks", 0) * 512
            continue
        if not os.path.isdir(current):
            size += getattr(st, "st_size", 0)
            allocated += getattr(st, "st_blocks", 0) * 512
            files += 1
            continue
        dirs += 1
        try:
            with os.scandir(current) as it:
                for entry in it:
                    stack.append(entry.path)
        except Exception:
            inaccessible = True
    return size, allocated, files, dirs, inaccessible


def inspect_delete_target(real_base: str, raw_path: str, max_children: int = 300) -> Dict[str, Any]:
    """Collect exact metadata and nested entries for a deletion candidate."""
    target = normalize_path(str(raw_path))
    name = os.path.basename(target.rstrip(os.sep)) or target
    if not is_within_base(real_base, target):
        return {
            "rawPath": raw_path,
            "path": target,
            "name": name,
            "ok": False,
            "error": "Path is outside the current base directory",
            "isDir": False,
            "isSymlink": False,
            "sizeBytes": 0,
            "allocatedBytes": 0,
            "numFiles": 0,
            "numDirs": 0,
            "inaccessible": False,
            "children": [],
            "totalChildEntries": 0,
            "truncatedCount": 0,
        }
    if target == real_base:
        return {
            "rawPath": raw_path,
            "path": target,
            "name": name,
            "ok": False,
            "error": "Refusing to delete the base directory itself",
            "isDir": True,
            "isSymlink": False,
            "sizeBytes": 0,
            "allocatedBytes": 0,
            "numFiles": 0,
            "numDirs": 0,
            "inaccessible": False,
            "children": [],
            "totalChildEntries": 0,
            "truncatedCount": 0,
        }
    st = safe_stat(target)
    if st is None:
        return {
            "rawPath": raw_path,
            "path": target,
            "name": name,
            "ok": False,
            "error": "Path no longer exists or cannot be accessed",
            "isDir": False,
            "isSymlink": False,
            "sizeBytes": 0,
            "allocatedBytes": 0,
            "numFiles": 0,
            "numDirs": 0,
            "inaccessible": True,
            "children": [],
            "totalChildEntries": 0,
            "truncatedCount": 0,
        }

    is_symlink = os.path.islink(target)
    is_dir = os.path.isdir(target) and not is_symlink
    if not is_dir:
        size = int(getattr(st, "st_size", 0))
        allocated = int(getattr(st, "st_blocks", 0) * 512)
        return {
            "rawPath": raw_path,
            "path": target,
            "name": name,
            "ok": True,
            "error": None,
            "isDir": False,
            "isSymlink": is_symlink,
            "sizeBytes": size,
            "allocatedBytes": allocated,
            "numFiles": 1,
            "numDirs": 0,
            "inaccessible": False,
            "children": [],
            "totalChildEntries": 0,
            "truncatedCount": 0,
        }

    total_size = 0
    total_allocated = 0
    num_files = 0
    num_dirs = 0
    inaccessible = False
    children: List[Dict[str, Any]] = []
    total_child_entries = 0
    stack: List[str] = [target]

    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                entries = sorted(list(it), key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))
        except Exception:
            inaccessible = True
            continue
        for entry in reversed(entries):
            child_path = entry.path
            child_st = safe_stat(child_path)
            child_is_link = os.path.islink(child_path)
            child_is_dir = entry.is_dir(follow_symlinks=False) and not child_is_link
            child_size = int(getattr(child_st, "st_size", 0)) if child_st is not None else 0
            child_alloc = int(getattr(child_st, "st_blocks", 0) * 512) if child_st is not None else 0
            rel_path = os.path.relpath(child_path, target)
            total_child_entries += 1
            if child_is_dir:
                num_dirs += 1
                stack.append(child_path)
            else:
                num_files += 1
                total_size += child_size
                total_allocated += child_alloc
            if len(children) < max_children:
                children.append(
                    {
                        "relPath": rel_path,
                        "path": child_path,
                        "isDir": child_is_dir,
                        "isSymlink": child_is_link,
                        "sizeBytes": child_size,
                    }
                )

    children.sort(key=lambda c: (c["relPath"].lower(),))
    truncated_count = max(0, total_child_entries - len(children))
    return {
        "rawPath": raw_path,
        "path": target,
        "name": name,
        "ok": True,
        "error": None,
        "isDir": True,
        "isSymlink": False,
        "sizeBytes": total_size,
        "allocatedBytes": total_allocated,
        "numFiles": num_files,
        "numDirs": num_dirs,
        "inaccessible": inaccessible,
        "children": children,
        "totalChildEntries": total_child_entries,
        "truncatedCount": truncated_count,
    }


def list_immediate_children(base_path: str) -> List[Dict[str, Any]]:
    """Scan immediate children of base_path and return recursive size metadata."""
    items: List[Dict[str, Any]] = []
    try:
        with os.scandir(base_path) as it:
            for entry in it:
                st = safe_stat(entry.path)
                if st is None:
                    items.append(
                        {
                            "name": entry.name,
                            "path": entry.path,
                            "isDir": False,
                            "sizeBytes": 0,
                            "allocatedBytes": 0,
                            "numFiles": 0,
                            "numDirs": 0,
                            "modified": 0.0,
                            "inaccessible": True,
                        }
                    )
                    continue
                if entry.is_dir(follow_symlinks=False):
                    size, allocated, files, dirs, bad = compute_entry_size(entry.path)
                    items.append(
                        {
                            "name": entry.name,
                            "path": entry.path,
                            "isDir": True,
                            "sizeBytes": int(size),
                            "allocatedBytes": int(allocated),
                            "numFiles": int(files),
                            "numDirs": max(0, int(dirs) - 1),
                            "modified": getattr(st, "st_mtime", 0.0),
                            "inaccessible": bad,
                        }
                    )
                else:
                    size = getattr(st, "st_size", 0)
                    allocated = getattr(st, "st_blocks", 0) * 512
                    items.append(
                        {
                            "name": entry.name,
                            "path": entry.path,
                            "isDir": False,
                            "sizeBytes": int(size),
                            "allocatedBytes": int(allocated),
                            "numFiles": 1,
                            "numDirs": 0,
                            "modified": getattr(st, "st_mtime", 0.0),
                            "inaccessible": False,
                        }
                    )
    except PermissionError:
        return items
    return items


def sort_items(items: List[Dict[str, Any]], key: str, order: str) -> List[Dict[str, Any]]:
    """Sort entries by the requested key and order."""
    reverse = order == "desc"
    if key == "size":
        return sorted(items, key=lambda x: (x.get("sizeBytes", 0), x.get("name", "")), reverse=reverse)
    if key == "allocated":
        return sorted(items, key=lambda x: (x.get("allocatedBytes", 0), x.get("name", "")), reverse=reverse)
    if key == "mtime":
        return sorted(items, key=lambda x: (x.get("modified", 0.0), x.get("name", "")), reverse=reverse)
    if key == "files":
        return sorted(items, key=lambda x: (x.get("numFiles", 0), x.get("name", "")), reverse=reverse)
    if key == "folders":
        return sorted(items, key=lambda x: (x.get("numDirs", 0), x.get("name", "")), reverse=reverse)
    return sorted(items, key=lambda x: x.get("name", "").lower(), reverse=reverse)


def render_lite_html(nonce: str, csrf: str, default_path: str) -> str:
    """Build the minimal emergency lite HTML page."""
    html = """<!doctype html>
<html class="dark theme-dark" lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="dark light">
    <title>TreeSize Web (Lite)</title>
    <style nonce="%%NONCE%%">body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;background:#090d16;color:#f1f5f9}header{display:flex;align-items:center;gap:12px;padding:12px 16px;background:#0f172a;border-bottom:1px solid #1e293b;position:sticky;top:0;z-index:1}input[type=text]{width:520px;max-width:70vw;padding:8px 10px;border:1px solid #334155;border-radius:6px;background:#0b1220;color:#f1f5f9}button{padding:8px 12px;border:1px solid #3b82f6;background:#3b82f6;color:#fff;border-radius:6px;cursor:pointer}button.danger{background:#dc2626;border-color:#dc2626}button:disabled{opacity:.5;cursor:not-allowed}main{padding:12px 16px}table{width:100%;border-collapse:collapse;background:#0f172a;color:#f1f5f9}th,td{padding:8px 10px;border-bottom:1px solid #1e293b;text-align:left;font-size:14px}th.num,td.num{text-align:right;font-variant-numeric:tabular-nums}th.sortable{cursor:pointer;user-select:none}.muted{color:#94a3b8;font-size:12px}#errorBanner{display:none;background:#7f1d1d;color:#fecaca;padding:8px 12px;border-bottom:1px solid #ef4444}</style>
  </head>
  <body>
    <div id="errorBanner"></div>
    <header>
      <label for="base">Base path</label>
      <input id="base" type="text" placeholder="/" value="%%DEFAULT_PATH%%"/>
      <button id="scanBtn">Scan</button>
      <span id="status" class="muted"></span>
    </header>
    <main>
      <table id="results">
        <thead>
          <tr>
            <th></th>
            <th class="sortable" data-key="name">Name</th>
            <th>Type</th>
            <th class="sortable num" data-key="size">Size</th>
            <th class="sortable num" data-key="allocated">Allocated</th>
            <th class="num">Files</th>
            <th class="num">Folders</th>
            <th class="num">% of parent</th>
            <th class="sortable num" data-key="mtime">Modified</th>
            <th class="num">Actions</th>
          </tr>
        </thead>
        <tbody></tbody>
      </table>
    </main>
    <script nonce="%%NONCE%%">const csrf=%%CSRF%%;document.cookie=`ts_csrf=${csrf}; Path=/; SameSite=Strict`;let sortKey='size';let sortOrder='desc';const baseEl=document.getElementById('base');const scanBtn=document.getElementById('scanBtn');const tbody=document.querySelector('#results tbody');const statusEl=document.getElementById('status');const errorBanner=document.getElementById('errorBanner');function esc(s){return String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}function setError(m){if(!m){errorBanner.style.display='none';errorBanner.textContent='';return}errorBanner.textContent=m;errorBanner.style.display='block'}document.querySelectorAll('th.sortable').forEach(th=>{th.addEventListener('click',()=>{const key=th.dataset.key;if(sortKey===key){sortOrder=sortOrder==='asc'?'desc':'asc'}else{sortKey=key;sortOrder='desc'}scan()})});scanBtn.addEventListener('click',scan);async function scan(){const basePath=baseEl.value.trim();if(!basePath){setError('Enter a base path.');return}scanBtn.disabled=true;statusEl.textContent='Scanning…';tbody.innerHTML='';setError('');try{const res=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({basePath,sort:sortKey,order:sortOrder})});if(!res.ok){const t=await res.text();throw new Error(t)}const data=await res.json();render(data);statusEl.textContent=`${data.length} items`}catch(e){statusEl.textContent='Error';setError(String(e))}finally{scanBtn.disabled=false}}function render(rows){tbody.innerHTML=rows.map(r=>`<tr><td><input type="checkbox" data-path="${esc(r.path)}"></td><td>${esc(r.name)}</td><td>${r.isDir?'Folder':'File'}</td><td class="num">${formatBytes(r.sizeBytes)}</td><td class="num">${formatBytes(r.allocatedBytes)}</td><td class="num">${r.numFiles}</td><td class="num">${r.numDirs}</td><td class="num">${Number(r.percentOfParent||0).toFixed(1)}%</td><td class="num">${esc(r.modifiedIso)}</td><td class="num"><button class="danger" data-action="delete" data-path="${esc(r.path)}">Delete</button></td></tr>`).join('');tbody.querySelectorAll('button[data-action=delete]').forEach(btn=>btn.addEventListener('click',()=>del([btn.dataset.path])))}function formatBytes(n){const u=['B','KB','MB','GB','TB','PB'];let i=0;let v=n;while(v>=1024&&i<u.length-1){v/=1024;i++}return`${v.toFixed(1)} ${u[i]}`}async function del(paths){const basePath=baseEl.value.trim();if(!basePath){setError('Enter base path first');return}const listing=paths.map(p=>`- ${p}`).join('\n');if(!confirm(`Permanently delete ${paths.length} item(s)?\n\n${listing}`))return;try{const res=await fetch('/api/delete',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({basePath,paths})});if(!res.ok){const t=await res.text();throw new Error(t)}await scan()}catch(e){setError(String(e))}}scan();</script>
  </body>
</html>"""
    return (
        html.replace("%%NONCE%%", nonce)
        .replace("%%CSRF%%", json.dumps(csrf))
        .replace("%%DEFAULT_PATH%%", default_path)
    )


def render_main_html(debug_ui: bool, default_path: str) -> str:
    """Build the primary TreeSize Web HTML document."""
    debug_meta = '<meta name="debug-ui" content="1">' if debug_ui else ""
    html = """<!doctype html>
<html class="dark theme-dark" lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="color-scheme" content="dark light">
    <title>TreeSize Web</title>
    %%DEBUG_META%%
    <link rel="stylesheet" href="/static/app.css">
  </head>
  <body>
    <div id="errorBanner" class="banner banner-error hidden" role="alert"></div>
    <div id="toastContainer" class="toast-container" aria-live="polite"></div>

    <header class="app-header glass">
      <div class="header-inner">
        <div class="header-top">
          <div class="brand">
            <span class="brand-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/>
                <polyline points="3.27 6.96 12 12.01 20.73 6.96"/>
                <line x1="12" y1="22.08" x2="12" y2="12"/>
              </svg>
            </span>
            <span class="brand-title">TreeSize Web</span>
          </div>
          <nav id="breadcrumb" class="breadcrumb" aria-label="Breadcrumb"></nav>
          <div class="header-utilities">
            <select id="themeSelect" class="theme-select" title="Theme" aria-label="Theme">
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </div>
        </div>

        <div class="path-row">
          <button id="goUpBtn" type="button" class="btn btn-secondary" title="Up one folder">
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <line x1="12" y1="19" x2="12" y2="5"/>
              <polyline points="5 12 12 5 19 12"/>
            </svg>
            <span>Up</span>
          </button>
          <div id="pathInputWrap" class="input-wrap">
            <input id="base" type="text" autocomplete="off" spellcheck="false" placeholder="/path/to/scan" value="%%DEFAULT_PATH%%" aria-label="Base directory path"/>
            <div id="suggestions" class="suggestions hidden" role="listbox" aria-label="Path suggestions"></div>
          </div>
          <button id="scanBtn" type="button" class="btn btn-primary">
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="23 4 23 10 17 10"/>
              <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>
            </svg>
            <span>Scan</span>
          </button>
          <div class="status-group">
            <span id="status" class="status-pill">Ready</span>
            <span id="totalSummary" class="status-pill status-pill-muted hidden"></span>
          </div>
        </div>

        <div class="controls-row">
          <div class="controls-left">
            <div class="filter-wrap">
              <svg class="filter-icon" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <circle cx="11" cy="11" r="8"/>
                <line x1="21" y1="21" x2="16.65" y2="16.65"/>
              </svg>
              <input id="filterByName" type="text" autocomplete="off" placeholder="Filter items by name…" aria-label="Filter items by name"/>
              <button id="clearFilterBtn" type="button" class="icon-clear-btn hidden" title="Clear filter" aria-label="Clear filter">
                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <line x1="18" y1="6" x2="6" y2="18"/>
                  <line x1="6" y1="6" x2="18" y2="18"/>
                </svg>
              </button>
            </div>
          </div>
          <div class="controls-right">
            <span id="selectionSummary" class="selection-summary hidden"></span>
            <button id="selectFilteredBtn" type="button" class="btn btn-secondary btn-sm">Select visible</button>
            <button id="deselectAllBtn" type="button" class="btn btn-secondary btn-sm" disabled>Deselect</button>
            <button id="deleteSelectedBtn" type="button" class="btn btn-danger btn-sm" disabled>Delete selected</button>
          </div>
        </div>
      </div>
    </header>

    <main class="app-main">
      <div class="table-card">
        <div class="table-scroll">
          <table id="results">
            <thead>
              <tr>
                <th class="col-check">
                  <input type="checkbox" id="selectAllCheckbox" aria-label="Select all visible items"/>
                </th>
                <th class="sortable col-name" data-key="name">
                  <span class="th-inner"><span>Name</span><span class="sort-indicator" aria-hidden="true"></span></span>
                </th>
                <th class="col-type">Type</th>
                <th class="sortable col-num" data-key="size">
                  <span class="th-inner th-inner-right"><span>Size</span><span class="sort-indicator" aria-hidden="true"></span></span>
                </th>
                <th class="sortable col-num" data-key="allocated">
                  <span class="th-inner th-inner-right"><span>Allocated</span><span class="sort-indicator" aria-hidden="true"></span></span>
                </th>
                <th class="sortable col-num" data-key="files">
                  <span class="th-inner th-inner-right"><span>Files</span><span class="sort-indicator" aria-hidden="true"></span></span>
                </th>
                <th class="sortable col-num" data-key="folders">
                  <span class="th-inner th-inner-right"><span>Folders</span><span class="sort-indicator" aria-hidden="true"></span></span>
                </th>
                <th class="col-percent">% of parent</th>
                <th class="sortable col-date" data-key="mtime">
                  <span class="th-inner th-inner-right"><span>Modified</span><span class="sort-indicator" aria-hidden="true"></span></span>
                </th>
                <th class="col-actions">Actions</th>
              </tr>
            </thead>
            <tbody></tbody>
          </table>
        </div>
        <div id="emptyState" class="empty-state hidden"></div>
      </div>
      <section id="debugPanel" class="debug-panel hidden"></section>
    </main>

    <div id="deleteModal" class="modal-backdrop hidden" role="dialog" aria-modal="true" aria-labelledby="deleteModalTitle">
      <div class="modal-card">
        <div class="modal-header">
          <div class="modal-title-wrap">
            <span class="modal-danger-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/>
                <line x1="12" y1="9" x2="12" y2="13"/>
                <line x1="12" y1="17" x2="12.01" y2="17"/>
              </svg>
            </span>
            <div>
              <h2 id="deleteModalTitle" class="modal-title">Confirm Permanent Deletion</h2>
              <p class="modal-subtitle">Review the exact files and folders below. Deleted items cannot be recovered.</p>
            </div>
          </div>
          <button id="deleteModalCloseBtn" type="button" class="modal-close-btn" aria-label="Close dialog">
            <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <line x1="18" y1="6" x2="6" y2="18"/>
              <line x1="6" y1="6" x2="18" y2="18"/>
            </svg>
          </button>
        </div>

        <div class="modal-body">
          <div id="deleteModalLoading" class="modal-loading hidden">
            <span class="spinner" aria-hidden="true"></span>
            <span>Inspecting exact files and folder contents…</span>
          </div>
          <div id="deleteModalError" class="modal-error hidden"></div>
          <div id="deleteSummaryGrid" class="delete-summary-grid hidden"></div>
          <div id="deleteListWrap" class="delete-list-wrap hidden"></div>
        </div>

        <div class="modal-footer">
          <button id="cancelDeleteBtn" type="button" class="btn btn-secondary">Cancel</button>
          <button id="confirmDeleteBtn" type="button" class="btn btn-danger" disabled>Delete Permanently</button>
        </div>
      </div>
    </div>

    <script src="/static/app.js"></script>
  </body>
</html>"""
    return html.replace("%%DEBUG_META%%", debug_meta).replace("%%DEFAULT_PATH%%", default_path)


def create_app() -> Flask:
    """Create and configure the Flask application instance."""
    load_env_file()
    app = Flask(__name__)
    app_logger = configure_logging()
    limiter = RateLimiter(capacity=40, refill_per_second=10.0)
    debug_ui = os.environ.get("DEBUG_UI", "").lower() in {"1", "true", "yes", "on"}

    @app.after_request
    def set_security_headers(resp: Response) -> Response:
        """Apply defensive HTTP security headers to all responses."""
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        resp.headers.setdefault("Cache-Control", "no-store")
        if request.headers.get("X-Forwarded-Proto", "http") == "https":
            resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return resp

    @app.route("/", methods=["GET"])
    def index() -> Response:
        """Serve the main or emergency lite TreeSize Web UI."""
        unauth = require_auth(app_logger)
        if unauth is not None:
            return unauth
        lite = request.args.get("lite", "") == "1"
        nonce = secrets.token_urlsafe(16)
        csrf = generate_csrf_token()
        default_path = os.environ.get("TREESIZE_DEFAULT_PATH", "/")
        if lite:
            html = render_lite_html(nonce, csrf, default_path)
            resp = make_response(html)
            resp.set_cookie("ts_csrf", csrf, secure=False, httponly=False, samesite="Strict")
            resp.headers["Content-Security-Policy"] = (
                f"default-src 'self'; script-src 'self' 'nonce-{nonce}'; style-src 'self' 'nonce-{nonce}'; "
                "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
            )
            return resp
        html = render_main_html(debug_ui, default_path)
        resp = make_response(html)
        resp.set_cookie("ts_csrf", csrf, secure=False, httponly=False, samesite="Strict")
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self'; "
            "font-src 'self' data:; "
            "img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        return resp

    @app.route("/api/scan", methods=["POST"])
    def api_scan() -> Response:
        """Scan immediate children of basePath and return sorted size metrics."""
        unauth = require_auth(app_logger)
        if unauth is not None:
            return unauth
        csrf_err = verify_csrf()
        if csrf_err is not None:
            return csrf_err
        key = f"scan:{get_client_identity()}"
        if not limiter.allow(key):
            return make_response(jsonify({"error": "Too many requests"}), 429)
        try:
            payload = request.get_json(force=True)
        except Exception:
            return make_response(jsonify({"error": "Invalid JSON"}), 400)
        base_path = str(payload.get("basePath", ""))
        sort_key = str(payload.get("sort", "size"))
        sort_order = str(payload.get("order", "desc"))
        try:
            real_base = ensure_valid_base(base_path)
        except Exception as exc:
            return make_response(jsonify({"error": str(exc)}), 400)
        if not is_within_base(real_base, real_base):
            return make_response(jsonify({"error": "Invalid base path"}), 400)
        items = list_immediate_children(real_base)
        total = sum(max(0, int(i.get("sizeBytes", 0))) for i in items) or 1
        enriched: List[Dict[str, Any]] = []
        for it in items:
            enriched.append(
                {
                    **it,
                    "percentOfParent": round(100.0 * max(0, int(it.get("sizeBytes", 0))) / total, 2),
                    "modifiedIso": format_ts(float(it.get("modified", 0.0))),
                }
            )
        ordered = sort_items(enriched, sort_key, sort_order)
        return make_response(jsonify(ordered))

    @app.route("/api/list-dir", methods=["GET"])
    def api_list_dir() -> Response:
        """List directory entries for path autocomplete and validation."""
        unauth = require_auth(app_logger)
        if unauth is not None:
            return unauth
        path = request.args.get("path", "/")
        try:
            real = normalize_path(path)
        except Exception:
            return make_response(jsonify({"error": "invalid path"}), 400)
        entries: List[Dict[str, Any]] = []
        try:
            with os.scandir(real) as it:
                for entry in it:
                    is_dir = entry.is_dir(follow_symlinks=False)
                    accessible = True
                    try:
                        _ = entry.stat(follow_symlinks=False)
                    except Exception:
                        accessible = False
                    entries.append(
                        {
                            "name": entry.name,
                            "path": entry.path,
                            "type": "dir" if is_dir else "file",
                            "accessible": bool(accessible),
                        }
                    )
        except PermissionError:
            return make_response(jsonify({"error": "permission denied"}), 403)
        except FileNotFoundError:
            return make_response(jsonify({"error": "not found"}), 404)
        except NotADirectoryError:
            return make_response(jsonify({"error": "not a directory"}), 400)
        entries.sort(key=lambda e: (e["type"] != "dir", e["name"].lower()))
        return make_response(jsonify({"entries": entries}))

    @app.route("/api/delete-preview", methods=["POST"])
    def api_delete_preview() -> Response:
        """Inspect and list exact files and folders slated for deletion."""
        unauth = require_auth(app_logger)
        if unauth is not None:
            return unauth
        csrf_err = verify_csrf()
        if csrf_err is not None:
            return csrf_err
        key = f"preview:{get_client_identity()}"
        if not limiter.allow(key):
            return make_response(jsonify({"error": "Too many requests"}), 429)
        try:
            payload = request.get_json(force=True)
        except Exception:
            return make_response(jsonify({"error": "Invalid JSON"}), 400)
        base_path = str(payload.get("basePath", ""))
        paths = payload.get("paths", [])
        if not isinstance(paths, list) or not paths:
            return make_response(jsonify({"error": "paths must be a non-empty array"}), 400)
        try:
            real_base = ensure_valid_base(base_path)
        except Exception as exc:
            return make_response(jsonify({"error": str(exc)}), 400)

        seen: Set[str] = set()
        items: List[Dict[str, Any]] = []
        max_children_per_target = 300 if len(paths) <= 5 else 100
        for raw in paths:
            normalized = normalize_path(str(raw))
            if normalized in seen:
                continue
            seen.add(normalized)
            items.append(inspect_delete_target(real_base, str(raw), max_children=max_children_per_target))

        valid_items = [item for item in items if item["ok"]]
        totals = {
            "targetCount": len(items),
            "validTargetCount": len(valid_items),
            "totalFiles": sum(item["numFiles"] for item in valid_items),
            "totalDirs": sum((1 if item["isDir"] else 0) + item["numDirs"] for item in valid_items),
            "totalSizeBytes": sum(item["sizeBytes"] for item in valid_items),
            "totalAllocatedBytes": sum(item["allocatedBytes"] for item in valid_items),
        }
        return make_response(jsonify({"basePath": real_base, "items": items, "totals": totals}))

    def attempt_delete_local(path: str) -> Optional[str]:
        """Attempt deletion without sudo, returning an error string on failure."""
        try:
            st = safe_stat(path)
            if st is None:
                return None
            if os.path.islink(path):
                os.unlink(path)
                return None
            if os.path.isdir(path):
                for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
                    for name in files:
                        try:
                            os.unlink(os.path.join(root, name))
                        except Exception as exc:
                            return str(exc)
                    for name in dirs:
                        p = os.path.join(root, name)
                        try:
                            if os.path.islink(p):
                                os.unlink(p)
                            else:
                                os.rmdir(p)
                        except Exception as exc:
                            return str(exc)
                os.rmdir(path)
                return None
            os.unlink(path)
            return None
        except PermissionError as exc:
            return str(exc)
        except Exception as exc:
            return str(exc)

    @app.route("/api/delete", methods=["POST"])
    def api_delete() -> Response:
        """Delete validated paths within basePath, falling back to privileged helper."""
        unauth = require_auth(app_logger)
        if unauth is not None:
            return unauth
        csrf_err = verify_csrf()
        if csrf_err is not None:
            return csrf_err
        key = f"delete:{get_client_identity()}"
        if not limiter.allow(key):
            return make_response(jsonify({"error": "Too many requests"}), 429)
        try:
            payload = request.get_json(force=True)
        except Exception:
            return make_response(jsonify({"error": "Invalid JSON"}), 400)
        base_path = str(payload.get("basePath", ""))
        paths = payload.get("paths", [])
        if not isinstance(paths, list) or not paths:
            return make_response(jsonify({"error": "paths must be a non-empty array"}), 400)
        try:
            real_base = ensure_valid_base(base_path)
        except Exception as exc:
            return make_response(jsonify({"error": str(exc)}), 400)
        results: List[Dict[str, Any]] = []
        for raw in paths:
            target = normalize_path(str(raw))
            if not is_within_base(real_base, target):
                results.append({"path": raw, "ok": False, "error": "outside base"})
                continue
            if target == real_base:
                results.append({"path": raw, "ok": False, "error": "cannot delete base directory"})
                continue
            err = attempt_delete_local(target)
            if err is None:
                app_logger.info("deleted_local path=%s", target)
                results.append({"path": raw, "ok": True, "via": "local"})
                continue
            helper = "/usr/local/bin/treesize-delete-helper"
            try:
                completed = subprocess.run(
                    [
                        "sudo",
                        "-n",
                        helper,
                        "--base",
                        real_base,
                        "--path",
                        target,
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                ok = completed.returncode == 0
                if ok:
                    app_logger.info("deleted_sudo path=%s", target)
                    results.append({"path": raw, "ok": True, "via": "sudo"})
                else:
                    results.append(
                        {
                            "path": raw,
                            "ok": False,
                            "error": completed.stderr.strip() or completed.stdout.strip() or "helper_failed",
                        }
                    )
            except Exception as exc:
                results.append({"path": raw, "ok": False, "error": str(exc)})
        return make_response(jsonify({"results": results}))

    @app.route("/api/csrf-debug", methods=["GET"])
    def api_csrf_debug() -> Response:
        """Return CSRF and authenticated user diagnostic info when enabled."""
        unauth = require_auth(app_logger)
        if unauth is not None:
            return unauth
        cookie = request.cookies.get("ts_csrf", "")
        auth_header = request.headers.get("Authorization", "")
        parsed = parse_basic_auth(auth_header)
        user = parsed[0] if parsed else ""
        return make_response(jsonify({"cookieToken": cookie, "headerRequired": True, "user": user}))

    return app


def main() -> None:
    """Run the development server."""
    app = create_app()
    host = os.environ.get("TREESIZE_HOST", "0.0.0.0")
    port_str = os.environ.get("TREESIZE_PORT", "5327")
    try:
        port = int(port_str)
    except Exception:
        port = 5327
    app.run(host=host, port=port)


if __name__ == "__main__":
    main()
