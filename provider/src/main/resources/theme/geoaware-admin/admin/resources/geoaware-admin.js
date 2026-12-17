/**
 * GeoAware Admin Console User Tab extension.
 *
 * Exposes the reusable <geoaware-user-logins> Custom Element (compatible with
 * Keycloak 27's UiScriptProvider context model) and mounts it inside the
 * Declarative UI User tab (/:realm/users/:id/geoaware) on Keycloak 26.8.x.
 */

const TAB_ROUTE_REGEX = /^#?\/([^/]+)\/users\/([^/]+)\/geoaware(?:\/|\?|$)/;
const STYLE_ID = "geoaware-admin-styles";

// --- Admin environment & in-memory Bearer token observer ---

function readEnvironment() {
  const el = document.getElementById("environment");
  if (!el || !el.textContent) {
    return { adminBaseUrl: window.location.origin };
  }
  try {
    return JSON.parse(el.textContent);
  } catch {
    return { adminBaseUrl: window.location.origin };
  }
}

const ENV = readEnvironment();
const ADMIN_BASE_URL = (ENV.adminBaseUrl || window.location.origin).replace(/\/+$/, "");

let latestAccessToken = null;
const tokenWaiters = [];

function notifyTokenCaptured(token) {
  latestAccessToken = token;
  while (tokenWaiters.length > 0) {
    const resolve = tokenWaiters.shift();
    resolve(token);
  }
}

function extractBearer(headers) {
  if (!headers) return null;
  let auth = null;
  if (headers instanceof Headers) {
    auth = headers.get("authorization");
  } else if (Array.isArray(headers)) {
    const pair = headers.find(([k]) => String(k).toLowerCase() === "authorization");
    auth = pair ? pair[1] : null;
  } else if (typeof headers === "object") {
    for (const [k, v] of Object.entries(headers)) {
      if (k.toLowerCase() === "authorization") {
        auth = v;
        break;
      }
    }
  }
  if (typeof auth === "string" && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return null;
}

function installFetchTokenObserver() {
  if (window.__geoawareFetchObserved) return;
  window.__geoawareFetchObserved = true;

  const originalFetch = window.fetch.bind(window);
  window.fetch = function (input, init) {
    try {
      const url = typeof input === "string" ? input : (input instanceof Request ? input.url : String(input));
      if (url.startsWith(ADMIN_BASE_URL + "/admin/") || url.startsWith("/admin/")) {
        const token = extractBearer(init?.headers) || (input instanceof Request ? extractBearer(input.headers) : null);
        if (token) {
          notifyTokenCaptured(token);
        }
      }
    } catch {
      // Never interfere with Admin Console requests
    }
    return originalFetch(input, init);
  };
}

function defaultGetAccessToken(timeoutMs = 5000) {
  if (latestAccessToken) {
    return Promise.resolve(latestAccessToken);
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      const idx = tokenWaiters.indexOf(onToken);
      if (idx !== -1) tokenWaiters.splice(idx, 1);
      resolve(latestAccessToken);
    }, timeoutMs);
    function onToken(tok) {
      clearTimeout(timer);
      resolve(tok);
    }
    tokenWaiters.push(onToken);
  });
}

// --- Scoped minimal helper styles (builds on PatternFly 5 loaded by keycloak.v2) ---

function ensureStyles() {
  if (document.getElementById(STYLE_ID)) return;
  const style = document.createElement("style");
  style.id = STYLE_ID;
  style.textContent = `
    .ga-root { position: relative; }
    .ga-dropdown-wrap { position: relative; display: inline-block; }
    .ga-dropdown-panel {
      position: absolute;
      top: calc(100% + 4px);
      left: 0;
      z-index: 300;
      width: min(520px, 90vw);
      padding: var(--pf-v5-global--spacer--md, 1rem);
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      border: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
      box-shadow: var(--pf-v5-global--BoxShadow--md, 0 4px 8px rgba(0,0,0,.15));
    }
    .ga-mono {
      font-family: var(--pf-v5-global--FontFamily--monospace, monospace);
      font-size: 0.9em;
    }
    .ga-ua-text {
      word-break: break-all;
      white-space: pre-wrap;
    }
    .ga-muted {
      color: var(--pf-v5-global--Color--200, #6a6e73);
    }
    .ga-toolbar-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      padding: 0.75rem 1rem;
      border-bottom: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
    }
    .ga-toolbar-left, .ga-toolbar-right {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
    }
    .ga-chips-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem;
      padding: 0.5rem 1rem;
      border-bottom: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
    }
    .ga-form-grid {
      display: grid;
      grid-template-columns: 120px 1fr;
      gap: 0.5rem 0.75rem;
      align-items: center;
    }
    .ga-form-actions {
      display: flex;
      gap: 0.5rem;
      margin-top: 1rem;
    }
    .ga-expand-btn {
      background: none;
      border: none;
      cursor: pointer;
      color: inherit;
      padding: 0.25rem 0.5rem;
      font-size: 0.85rem;
    }
    .ga-details-box {
      padding: 0.75rem 1.5rem;
      background: var(--pf-v5-global--BackgroundColor--200, #f5f5f5);
    }
    .ga-pagination {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      font-size: 0.875rem;
    }
    .ga-pagination-bottom {
      display: flex;
      justify-content: flex-end;
      padding: 0.75rem 1rem;
      border-top: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
    }
    .ga-select {
      padding: 0.25rem 0.5rem;
      border: 1px solid var(--pf-v5-global--BorderColor--100, #8a8d90);
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      color: inherit;
      border-radius: 3px;
    }
    .ga-input {
      width: 100%;
      padding: 0.375rem 0.5rem;
      border: 1px solid var(--pf-v5-global--BorderColor--100, #8a8d90);
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      color: inherit;
      border-radius: 3px;
      box-sizing: border-box;
    }
    .ga-center {
      display: flex;
      justify-content: center;
      padding: 2rem;
    }
    .ga-badge {
      display: inline-block;
      margin-left: 0.4rem;
      padding: 0.05rem 0.4rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      background: #faeae8;
      color: #a30000;
    }
    .pf-v5-theme-dark .ga-badge {
      background: #470000;
      color: #ff9999;
    }
    .ga-badge-warning {
      display: inline-block;
      margin-left: 0.4rem;
      padding: 0.05rem 0.45rem;
      border-radius: 999px;
      font-size: 0.75rem;
      font-weight: 600;
      background: #fdf7e7;
      color: #795600;
      border: 1px solid var(--pf-v5-global--warning-color--100, #f0ab00);
    }
    .pf-v5-theme-dark .ga-badge-warning {
      background: #463200;
      color: #f4c145;
      border-color: var(--pf-v5-global--warning-color--100, #f0ab00);
    }
    .ga-row-email-sent,
    .ga-row-email-sent > td {
      background-color: #fdf7e7 !important;
    }
    .pf-v5-theme-dark .ga-row-email-sent,
    .pf-v5-theme-dark .ga-row-email-sent > td {
      background-color: rgba(240, 171, 0, 0.16) !important;
    }
    .ga-row-email-sent > td:first-child {
      box-shadow: inset 4px 0 0 var(--pf-v5-global--warning-color--100, #f0ab00);
    }
    .ga-details-email-sent {
      border-left: 4px solid var(--pf-v5-global--warning-color--100, #f0ab00);
    }
    .ga-kc-events {
      margin-top: 1rem;
      padding-top: 0.75rem;
      border-top: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
    }
    .ga-kc-events-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem;
      margin-bottom: 0.5rem;
      font-weight: 600;
    }
    .ga-kc-event-card {
      padding: 0.5rem 0.75rem;
      margin-top: 0.5rem;
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      border: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
      border-radius: 3px;
    }
    .ga-kc-event-meta {
      display: flex;
      flex-wrap: wrap;
      gap: 0.5rem 1.25rem;
      font-size: 0.85rem;
      margin-bottom: 0.35rem;
    }
    .ga-kc-details-list {
      display: grid;
      grid-template-columns: max-content 1fr;
      gap: 0.15rem 0.75rem;
      font-size: 0.82rem;
      margin: 0.35rem 0 0 0;
    }
    .ga-kc-details-list dt {
      font-weight: 600;
      color: var(--pf-v5-global--Color--200, #6a6e73);
    }
    .ga-kc-details-list dd {
      margin: 0;
      word-break: break-all;
    }
  `;
  document.head.appendChild(style);
}

// --- DOM helper (strictly textContent-based, zero unsafe innerHTML) ---

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs || {})) {
    if (val === null || val === undefined || val === false) continue;
    if (key === "className") {
      el.className = val;
    } else if (key.startsWith("on") && typeof val === "function") {
      el.addEventListener(key.slice(2).toLowerCase(), val);
    } else if (key === "value") {
      el.value = val;
    } else if (key === "disabled") {
      el.disabled = Boolean(val);
    } else {
      el.setAttribute(key, String(val));
    }
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    el.appendChild(typeof child === "string" || typeof child === "number"
      ? document.createTextNode(String(child))
      : child);
  }
  return el;
}

const FILTER_LABELS = {
  ipAddress: "IP address",
  countryCode: "Country",
  asn: "ASN",
  dateFrom: "Date (from)",
  dateTo: "Date (to)",
  search: "Search",
  emailSent: "Notification",
};

const KC_EVENT_MATCH_WINDOW_MS = 3000;
const KC_PAGE_SIZE_STORAGE_KEY = "pageSize";
const DEFAULT_PAGE_SIZE = 20;
const PAGE_SIZE_OPTIONS = [10, 20, 50, 100];

function readStoredPageSize() {
  try {
    const raw = window.localStorage.getItem(KC_PAGE_SIZE_STORAGE_KEY);
    if (raw !== null) {
      const parsed = Number(JSON.parse(raw));
      if (Number.isInteger(parsed) && parsed > 0 && parsed <= 100) {
        return parsed;
      }
    }
  } catch {
    // Ignore storage access or parse errors
  }
  return DEFAULT_PAGE_SIZE;
}

function writeStoredPageSize(size) {
  try {
    window.localStorage.setItem(KC_PAGE_SIZE_STORAGE_KEY, JSON.stringify(size));
  } catch {
    // Ignore storage quota or access errors
  }
}

function extractDownloadFilename(response, fallback) {
  const header = response.headers.get("content-disposition") || "";
  const match = header.match(/filename="([^"]+)"/i) || header.match(/filename=([^;\s]+)/i);
  return match && match[1] ? match[1] : fallback;
}

const DATE_FORMATTER = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

// --- Reusable Custom Element <geoaware-user-logins> ---

class GeoAwareUserLoginsElement extends HTMLElement {
  constructor() {
    super();
    this._realm = "";
    this._userId = "";
    this._adminBaseUrl = ADMIN_BASE_URL;
    this._getAccessToken = defaultGetAccessToken;

    this._items = [];
    this._total = 0;
    this._first = 0;
    this._max = readStoredPageSize();
    this._loading = false;
    this._exporting = false;
    this._error = null;
    this._dropdownOpen = false;
    this._expandedIds = new Set();
    this._eventsCache = new Map();
    this._filters = {
      ipAddress: "",
      countryCode: "",
      asn: "",
      dateFrom: "",
      dateTo: "",
      search: "",
      emailSent: "",
    };
    this._draftFilters = { ...this._filters };
    this._requestSeq = 0;

    this._onDocumentClick = (e) => {
      if (this._dropdownOpen && !this.querySelector(".ga-dropdown-wrap")?.contains(e.target)) {
        this._dropdownOpen = false;
        this._render();
      }
    };

    this._onStorage = (e) => {
      if (e.storageArea === window.localStorage && (e.key === null || e.key === KC_PAGE_SIZE_STORAGE_KEY)) {
        const nextMax = readStoredPageSize();
        if (nextMax !== this._max) {
          this._max = nextMax;
          this._first = 0;
          this._expandedIds.clear();
          if (this.isConnected && this._realm && this._userId) {
            this._fetchLogins();
          }
        }
      }
    };
  }

  /**
   * Accepts a Keycloak 27 UiScriptProvider-compatible context object.
   */
  set context(ctx) {
    if (!ctx) return;
    this.configure({
      realm: ctx.realm ?? this._realm,
      userId: ctx.userId ?? this._userId,
      adminBaseUrl: ctx.adminBaseUrl ?? ctx.adminUrl ?? this._adminBaseUrl,
      getAccessToken: ctx.getAccessToken ?? this._getAccessToken,
    });
  }

  configure({ realm, userId, adminBaseUrl, getAccessToken }) {
    const changed = realm !== this._realm || userId !== this._userId;
    this._realm = realm || "";
    this._userId = userId || "";
    if (adminBaseUrl) this._adminBaseUrl = adminBaseUrl.replace(/\/+$/, "");
    if (getAccessToken) this._getAccessToken = getAccessToken;
    if (changed && this.isConnected) {
      this._first = 0;
      this._expandedIds.clear();
      this._eventsCache.clear();
      this._fetchLogins();
    }
  }

  connectedCallback() {
    ensureStyles();
    this._max = readStoredPageSize();
    document.addEventListener("click", this._onDocumentClick);
    window.addEventListener("storage", this._onStorage);
    if (!this._realm) this._realm = this.getAttribute("realm") || "";
    if (!this._userId) this._userId = this.getAttribute("user-id") || "";
    this._render();
    if (this._realm && this._userId) {
      this._fetchLogins();
    }
  }

  disconnectedCallback() {
    document.removeEventListener("click", this._onDocumentClick);
    window.removeEventListener("storage", this._onStorage);
  }

  async _fetchLogins() {
    const seq = ++this._requestSeq;
    this._loading = true;
    this._error = null;
    this._render();

    try {
      const token = await this._getAccessToken();
      if (!token) {
        throw new Error("Admin access token is not yet available. Click Refresh to retry.");
      }

      const params = new URLSearchParams();
      params.set("first", String(this._first));
      params.set("max", String(this._max));
      for (const [key, value] of Object.entries(this._filters)) {
        if (value && value.trim()) {
          params.set(key, value.trim());
        }
      }

      const url = `${this._adminBaseUrl}/admin/realms/${encodeURIComponent(this._realm)}/geoaware/users/${encodeURIComponent(this._userId)}/logins?${params.toString()}`;
      const response = await fetch(url, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
        },
      });

      if (seq !== this._requestSeq) return;

      if (!response.ok) {
        let message = `Request failed (${response.status})`;
        try {
          const body = await response.json();
          if (body?.errorMessage) message = body.errorMessage;
          else if (body?.error) message = body.error;
        } catch {
          // ignore parse errors
        }
        throw new Error(message);
      }

      const data = await response.json();
      this._items = Array.isArray(data.items) ? data.items : [];
      this._total = typeof data.total === "number" ? data.total : this._items.length;
    } catch (err) {
      if (seq !== this._requestSeq) return;
      this._error = err?.message || "Failed to load GeoAware login records.";
      this._items = [];
      this._total = 0;
    } finally {
      if (seq === this._requestSeq) {
        this._loading = false;
        this._render();
      }
    }
  }

  async _exportCsv() {
    if (this._exporting || !this._realm || !this._userId) return;
    this._exporting = true;
    this._error = null;
    this._render();

    try {
      const token = await this._getAccessToken();
      if (!token) {
        throw new Error("Admin access token is not yet available. Click Refresh to retry.");
      }

      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(this._filters)) {
        if (value && value.trim()) {
          params.set(key, value.trim());
        }
      }

      const query = params.toString();
      const url = `${this._adminBaseUrl}/admin/realms/${encodeURIComponent(this._realm)}/geoaware/users/${encodeURIComponent(this._userId)}/logins/export${query ? `?${query}` : ""}`;
      const response = await fetch(url, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "text/csv",
        },
      });

      if (!response.ok) {
        let message = `Export failed (${response.status})`;
        try {
          const body = await response.json();
          if (body?.errorMessage) message = body.errorMessage;
          else if (body?.error) message = body.error;
        } catch {
          // ignore non-JSON error body
        }
        throw new Error(message);
      }

      const blob = await response.blob();
      const filename = extractDownloadFilename(response, `geoaware-logins-${this._userId}.csv`);
      const objectUrl = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = objectUrl;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
    } catch (err) {
      this._error = err?.message || "Failed to export GeoAware login records.";
    } finally {
      this._exporting = false;
      this._render();
    }
  }

  _applyFilters(e) {
    if (e) e.preventDefault();
    this._filters = { ...this._draftFilters };
    this._first = 0;
    this._dropdownOpen = false;
    this._expandedIds.clear();
    this._fetchLogins();
  }

  _resetFilters() {
    const empty = { ipAddress: "", countryCode: "", asn: "", dateFrom: "", dateTo: "", search: "", emailSent: "" };
    this._filters = { ...empty };
    this._draftFilters = { ...empty };
    this._first = 0;
    this._dropdownOpen = false;
    this._expandedIds.clear();
    this._fetchLogins();
  }

  _removeFilter(key) {
    this._filters[key] = "";
    this._draftFilters[key] = "";
    this._first = 0;
    this._fetchLogins();
  }

  _setPage(newFirst) {
    this._first = Math.max(0, newFirst);
    this._expandedIds.clear();
    this._fetchLogins();
  }

  _setPageSize(newMax) {
    this._max = newMax;
    writeStoredPageSize(newMax);
    this._first = 0;
    this._expandedIds.clear();
    this._fetchLogins();
  }

  _toggleExpand(item) {
    if (this._expandedIds.has(item.id)) {
      this._expandedIds.delete(item.id);
      this._render();
      return;
    }
    this._expandedIds.add(item.id);
    if (!this._eventsCache.has(item.id)) {
      this._fetchMatchingKeycloakEvents(item);
    }
    this._render();
  }

  async _fetchMatchingKeycloakEvents(item) {
    if (!item || item.id == null) return;
    const cacheKey = item.id;
    this._eventsCache.set(cacheKey, { status: "loading", events: [], error: null });

    try {
      const token = await this._getAccessToken();
      if (!token) {
        throw new Error("Admin access token is not available.");
      }

      const params = new URLSearchParams();
      params.set("type", "LOGIN");
      params.set("user", this._userId);
      params.set("max", "10");
      params.set("direction", "desc");
      if (item.ipAddress) {
        params.set("ipAddress", item.ipAddress);
      }
      if (typeof item.timestamp === "number" && item.timestamp > 0) {
        params.set("dateFrom", String(Math.max(0, item.timestamp - KC_EVENT_MATCH_WINDOW_MS)));
        params.set("dateTo", String(item.timestamp + KC_EVENT_MATCH_WINDOW_MS));
      }

      const url = `${this._adminBaseUrl}/admin/realms/${encodeURIComponent(this._realm)}/events?${params.toString()}`;
      const response = await fetch(url, {
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
        },
      });

      if (response.status === 403) {
        throw new Error("Missing 'view-events' permission to query Keycloak events.");
      }
      if (!response.ok) {
        throw new Error(`Keycloak Events API returned HTTP ${response.status}`);
      }

      const rawEvents = await response.json();
      const events = (Array.isArray(rawEvents) ? rawEvents : []).sort((a, b) => {
        const da = Math.abs((a.time || 0) - (item.timestamp || 0));
        const db = Math.abs((b.time || 0) - (item.timestamp || 0));
        return da - db;
      });
      this._eventsCache.set(cacheKey, { status: "loaded", events, error: null });
    } catch (err) {
      this._eventsCache.set(cacheKey, {
        status: "error",
        events: [],
        error: err?.message || "Failed to load matching Keycloak events.",
      });
    }

    if (this._expandedIds.has(cacheKey)) {
      this._render();
    }
  }

  _buildUserEventsHref() {
    const path = `/${encodeURIComponent(this._realm)}/users/${encodeURIComponent(this._userId)}/events`;
    return (window.location.hash || "").startsWith("#/") ? `#${path}` : path;
  }

  _renderKeycloakEventsSection(item) {
    const entry = this._eventsCache.get(item.id);
    const eventsLink = h("a", {
      href: this._buildUserEventsHref(),
      className: "pf-v5-c-button pf-m-link pf-m-inline",
    }, "Open user Events ↗");

    const header = h("div", { className: "ga-kc-events-header" },
      h("span", {}, "Matching Keycloak LOGIN event(s)"),
      eventsLink
    );

    if (!entry || entry.status === "loading") {
      return h("div", { className: "ga-kc-events" },
        header,
        h("div", { className: "ga-muted" }, "Loading matching Keycloak events…")
      );
    }

    if (entry.status === "error") {
      return h("div", { className: "ga-kc-events" },
        header,
        h("div", { className: "ga-muted" }, entry.error)
      );
    }

    if (entry.events.length === 0) {
      return h("div", { className: "ga-kc-events" },
        header,
        h("div", { className: "ga-muted" }, "No matching Keycloak LOGIN event found (±3s window — events may have expired or been cleared).")
      );
    }

    const cards = entry.events.map((ev) => {
      const evTime = ev.time ? DATE_FORMATTER.format(new Date(ev.time)) : "—";
      const detailsEntries = ev.details && typeof ev.details === "object" ? Object.entries(ev.details) : [];
      return h("div", { className: "ga-kc-event-card" },
        h("div", { className: "ga-kc-event-meta" },
          h("span", {}, h("strong", {}, "Client: "), h("span", { className: "ga-mono" }, ev.clientId || "—")),
          h("span", {}, h("strong", {}, "Time: "), evTime),
          ev.sessionId ? h("span", {}, h("strong", {}, "Session: "), h("span", { className: "ga-mono" }, ev.sessionId)) : null,
          ev.id ? h("span", {}, h("strong", {}, "Event ID: "), h("span", { className: "ga-mono" }, ev.id)) : null
        ),
        detailsEntries.length > 0
          ? h("dl", { className: "ga-kc-details-list" },
              ...detailsEntries.flatMap(([k, v]) => [
                h("dt", { className: "ga-mono" }, k),
                h("dd", { className: "ga-mono" },
                  k === "geoaware_email_sent" && String(v) === "true"
                    ? h("span", { className: "ga-badge-warning", style: "margin-left: 0;" }, "true")
                    : String(v)
                ),
              ])
            )
          : null
      );
    });

    return h("div", { className: "ga-kc-events" }, header, ...cards);
  }

  _activeFilterEntries() {
    return Object.entries(this._filters).filter(([, v]) => v && v.trim());
  }

  _renderPagination() {
    const total = this._total;
    const start = total === 0 ? 0 : this._first + 1;
    const end = Math.min(this._first + this._max, total);
    const hasPrev = this._first > 0;
    const hasNext = this._first + this._max < total;
    const lastPageFirst = total > 0 ? Math.floor((total - 1) / this._max) * this._max : 0;

    return h("div", { className: "ga-pagination" },
      h("span", {}, `${start} - ${end} of ${total}`),
      h("select", {
        className: "ga-select",
        "aria-label": "Items per page",
        onChange: (e) => this._setPageSize(Number(e.target.value)),
      }, ...(PAGE_SIZE_OPTIONS.includes(this._max)
        ? PAGE_SIZE_OPTIONS
        : [...PAGE_SIZE_OPTIONS, this._max].sort((a, b) => a - b)
      ).map((size) => {
        const opt = h("option", { value: String(size) }, `${size} / page`);
        if (size === this._max) opt.selected = true;
        return opt;
      })),
      h("button", {
        type: "button",
        className: "pf-v5-c-button pf-m-plain",
        title: "First page",
        "aria-label": "First page",
        disabled: !hasPrev || this._loading,
        onClick: () => this._setPage(0),
      }, "«"),
      h("button", {
        type: "button",
        className: "pf-v5-c-button pf-m-plain",
        title: "Previous page",
        "aria-label": "Previous page",
        disabled: !hasPrev || this._loading,
        onClick: () => this._setPage(this._first - this._max),
      }, "‹"),
      h("button", {
        type: "button",
        className: "pf-v5-c-button pf-m-plain",
        title: "Next page",
        "aria-label": "Next page",
        disabled: !hasNext || this._loading,
        onClick: () => this._setPage(this._first + this._max),
      }, "›"),
      h("button", {
        type: "button",
        className: "pf-v5-c-button pf-m-plain",
        title: "Last page",
        "aria-label": "Last page",
        disabled: !hasNext || this._loading,
        onClick: () => this._setPage(lastPageFirst),
      }, "»")
    );
  }

  _renderFilterDropdown() {
    const toggle = h("button", {
      type: "button",
      className: `pf-v5-c-menu-toggle${this._dropdownOpen ? " pf-m-expanded" : ""}`,
      "aria-expanded": String(this._dropdownOpen),
      onClick: (e) => {
        e.stopPropagation();
        this._dropdownOpen = !this._dropdownOpen;
        if (this._dropdownOpen) {
          this._draftFilters = { ...this._filters };
        }
        this._render();
      },
    },
      h("span", { className: "pf-v5-c-menu-toggle__text" }, "Search GeoAware logins"),
      h("span", { className: "pf-v5-c-menu-toggle__controls" },
        h("span", { className: "pf-v5-c-menu-toggle__toggle-icon" }, this._dropdownOpen ? "▴" : "▾")
      )
    );

    const children = [toggle];
    if (this._dropdownOpen) {
      const form = h("form", {
        className: "ga-dropdown-panel",
        onSubmit: (e) => this._applyFilters(e),
        onClick: (e) => e.stopPropagation(),
      },
        h("div", { className: "ga-form-grid" },
          h("label", { for: "ga-f-ip" }, "IP address"),
          h("input", {
            id: "ga-f-ip",
            type: "text",
            className: "ga-input",
            placeholder: "e.g. 143.50. or 193.170.x.x",
            value: this._draftFilters.ipAddress,
            onInput: (e) => { this._draftFilters.ipAddress = e.target.value; },
          }),

          h("label", { for: "ga-f-country" }, "Country code"),
          h("input", {
            id: "ga-f-country",
            type: "text",
            className: "ga-input",
            maxlength: "2",
            placeholder: "e.g. AT, DE, US",
            value: this._draftFilters.countryCode,
            onInput: (e) => { this._draftFilters.countryCode = e.target.value; },
          }),

          h("label", { for: "ga-f-asn" }, "ASN"),
          h("input", {
            id: "ga-f-asn",
            type: "text",
            className: "ga-input",
            placeholder: "e.g. AS1205 or 1205",
            value: this._draftFilters.asn,
            onInput: (e) => { this._draftFilters.asn = e.target.value; },
          }),

          h("label", { for: "ga-f-from" }, "Date (from)"),
          h("input", {
            id: "ga-f-from",
            type: "date",
            className: "ga-input",
            value: this._draftFilters.dateFrom,
            onInput: (e) => { this._draftFilters.dateFrom = e.target.value; },
          }),

          h("label", { for: "ga-f-to" }, "Date (to)"),
          h("input", {
            id: "ga-f-to",
            type: "date",
            className: "ga-input",
            value: this._draftFilters.dateTo,
            onInput: (e) => { this._draftFilters.dateTo = e.target.value; },
          }),

          h("label", { for: "ga-f-search" }, "Search"),
          h("input", {
            id: "ga-f-search",
            type: "text",
            className: "ga-input",
            placeholder: "Provider, domain, browser, OS, User-Agent",
            value: this._draftFilters.search,
            onInput: (e) => { this._draftFilters.search = e.target.value; },
          }),

          h("label", { for: "ga-f-email" }, "Notification"),
          h("select", {
            id: "ga-f-email",
            className: "ga-input",
            onChange: (e) => { this._draftFilters.emailSent = e.target.value; },
          }, ...[
            ["", "All logins"],
            ["true", "Email sent"],
            ["false", "No email sent"],
          ].map(([val, label]) => {
            const opt = h("option", { value: val }, label);
            if (this._draftFilters.emailSent === val) opt.selected = true;
            return opt;
          }))
        ),
        h("div", { className: "ga-form-actions" },
          h("button", { type: "submit", className: "pf-v5-c-button pf-m-primary" }, "Search"),
          h("button", {
            type: "button",
            className: "pf-v5-c-button pf-m-secondary",
            onClick: () => this._resetFilters(),
          }, "Reset")
        )
      );
      children.push(form);
    }

    return h("div", { className: "ga-dropdown-wrap" }, ...children);
  }

  _renderChips() {
    const active = this._activeFilterEntries();
    if (active.length === 0) return null;

    return h("div", { className: "ga-chips-row" },
      ...active.map(([key, value]) =>
        h("div", { className: "pf-v5-c-chip-group pf-m-category" },
          h("div", { className: "pf-v5-c-chip-group__main" },
            h("span", { className: "pf-v5-c-chip-group__label" }, FILTER_LABELS[key] || key),
            h("ul", { className: "pf-v5-c-chip-group__list", role: "list" },
              h("li", { className: "pf-v5-c-chip-group__list-item" },
                h("div", { className: "pf-v5-c-chip" },
                  h("span", { className: "pf-v5-c-chip__text" },
                    key === "emailSent" ? (value === "true" ? "Email sent" : "No email sent") : value
                  ),
                  h("span", { className: "pf-v5-c-chip__actions" },
                    h("button", {
                      type: "button",
                      className: "pf-v5-c-button pf-m-plain",
                      "aria-label": `Remove ${FILTER_LABELS[key] || key}`,
                      onClick: () => this._removeFilter(key),
                    }, "×")
                  )
                )
              )
            )
          )
        )
      ),
      h("button", {
        type: "button",
        className: "pf-v5-c-button pf-m-link",
        onClick: () => this._resetFilters(),
      }, "Clear all filters")
    );
  }

  _formatCountry(item) {
    if (item.country && item.countryCode) return `${item.country} (${item.countryCode})`;
    return item.country || item.countryCode || "—";
  }

  _formatProvider(item) {
    if (item.asName && item.asn) return `${item.asName} (${item.asn})`;
    return item.asName || item.asDomain || item.asn || "—";
  }

  _formatDevice(item) {
    const os = [item.deviceOs, item.deviceOsVersion].filter(Boolean).join(" ");
    if (item.deviceBrowser && os) return `${item.deviceBrowser} @ ${os}`;
    return item.deviceBrowser || os || item.deviceType || "—";
  }

  _renderDetailGroup(term, value, extraClass = "") {
    return h("div", { className: "pf-v5-c-description-list__group" },
      h("dt", { className: "pf-v5-c-description-list__term" },
        h("span", { className: "pf-v5-c-description-list__text" }, term)
      ),
      h("dd", { className: "pf-v5-c-description-list__description" },
        h("div", { className: `pf-v5-c-description-list__text ${extraClass}`.trim() }, value ?? "—")
      )
    );
  }

  _renderTable() {
    if (this._loading) {
      return h("div", { className: "ga-center" },
        h("span", { className: "pf-v5-c-spinner pf-m-lg", role: "progressbar", "aria-label": "Loading login history" },
          h("span", { className: "pf-v5-c-spinner__clipper" }),
          h("span", { className: "pf-v5-c-spinner__lead-ball" }),
          h("span", { className: "pf-v5-c-spinner__tail-ball" })
        )
      );
    }

    if (this._error) {
      return h("div", { className: "pf-v5-u-p-md" },
        h("div", { className: "pf-v5-c-alert pf-m-danger pf-m-inline", role: "alert" },
          h("h4", { className: "pf-v5-c-alert__title" }, "Could not load GeoAware logins"),
          h("div", { className: "pf-v5-c-alert__description" }, this._error)
        )
      );
    }

    if (this._items.length === 0) {
      const hasFilters = this._activeFilterEntries().length > 0;
      return h("div", { className: "pf-v5-c-empty-state pf-m-sm" },
        h("div", { className: "pf-v5-c-empty-state__content" },
          h("h2", { className: "pf-v5-c-title pf-m-lg" }, hasFilters ? "No matching GeoAware logins" : "No GeoAware logins recorded"),
          h("div", { className: "pf-v5-c-empty-state__body" },
            hasFilters
              ? "Try adjusting or clearing your search filters."
              : "GeoAware login records for this user will appear here after they sign in."
          ),
          h("div", { className: "pf-v5-c-empty-state__footer" },
            h("button", {
              type: "button",
              className: "pf-v5-c-button pf-m-primary",
              onClick: () => (hasFilters ? this._resetFilters() : this._fetchLogins()),
            }, hasFilters ? "Clear all filters" : "Refresh")
          )
        )
      );
    }

    const thead = h("thead", { className: "pf-v5-c-table__thead" },
      h("tr", { className: "pf-v5-c-table__tr" },
        h("th", { className: "pf-v5-c-table__th", scope: "col", style: "width: 40px;" }),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Time"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "IP address"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Country"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Provider"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Device")
      )
    );

    const tbodies = this._items.map((item) => {
      const expanded = this._expandedIds.has(item.id);
      const isStudo = typeof item.userAgent === "string" && item.userAgent.includes("StudoBrowser");
      const emailSent = Boolean(item.emailSent);
      const timeText = item.timestamp ? DATE_FORMATTER.format(new Date(item.timestamp)) : "—";

      const summaryRow = h("tr", { className: `pf-v5-c-table__tr${emailSent ? " ga-row-email-sent" : ""}` },
        h("td", { className: "pf-v5-c-table__td pf-v5-c-table__toggle" },
          h("button", {
            type: "button",
            className: "ga-expand-btn",
            "aria-expanded": String(expanded),
            "aria-label": expanded ? "Collapse row" : "Expand row",
            onClick: () => this._toggleExpand(item),
          }, expanded ? "▾" : "▸")
        ),
        h("td", { className: "pf-v5-c-table__td", "data-label": "Time" }, timeText),
        h("td", { className: "pf-v5-c-table__td ga-mono", "data-label": "IP address" }, item.ipAddress || "—"),
        h("td", { className: "pf-v5-c-table__td", "data-label": "Country" },
          this._formatCountry(item),
          emailSent ? h("span", { className: "ga-badge-warning", title: "Unknown-location warning email was sent for this login" }, "Email sent") : null
        ),
        h("td", { className: "pf-v5-c-table__td", "data-label": "Provider" }, this._formatProvider(item)),
        h("td", { className: "pf-v5-c-table__td", "data-label": "Device" },
          this._formatDevice(item),
          isStudo ? h("span", { className: "ga-badge" }, "Studo App") : null
        )
      );

      const rows = [summaryRow];
      if (expanded) {
        const uaText = item.userAgent || "Not recorded (migrated v1 record)";
        const uaClass = item.userAgent ? "ga-mono ga-ua-text" : "ga-muted";
        const detailRow = h("tr", { className: "pf-v5-c-table__tr pf-v5-c-table__expandable-row pf-m-expanded" },
          h("td", { className: "pf-v5-c-table__td", colspan: "6" },
            h("div", { className: `ga-details-box${emailSent ? " ga-details-email-sent" : ""}` },
              h("dl", { className: "pf-v5-c-description-list pf-m-horizontal pf-m-compact" },
                this._renderDetailGroup("Notification email", emailSent ? "Sent" : "Not sent"),
                this._renderDetailGroup("User-Agent", uaText, uaClass),
                this._renderDetailGroup("ASN", item.asn || "—"),
                this._renderDetailGroup("AS Domain", item.asDomain || "—"),
                this._renderDetailGroup("AS Name", item.asName || "—"),
                this._renderDetailGroup("OS", [item.deviceOs, item.deviceOsVersion].filter(Boolean).join(" ") || "—"),
                this._renderDetailGroup("Browser", item.deviceBrowser || "—"),
                this._renderDetailGroup("Device Type", item.deviceType || "—"),
                this._renderDetailGroup("Mobile", item.deviceIsMobile === null || item.deviceIsMobile === undefined ? "—" : (item.deviceIsMobile ? "Yes" : "No")),
                this._renderDetailGroup("Record ID", item.id != null ? String(item.id) : "—", "ga-mono")
              ),
              this._renderKeycloakEventsSection(item)
            )
          )
        );
        rows.push(detailRow);
      }

      return h("tbody", { className: `pf-v5-c-table__tbody${expanded ? " pf-m-expanded" : ""}` }, ...rows);
    });

    return h("table", {
      className: "pf-v5-c-table pf-m-grid-md pf-m-compact",
      role: "grid",
      "aria-label": "GeoAware user login history",
    }, thead, ...tbodies);
  }

  _render() {
    this.textContent = "";
    const root = h("div", { className: "ga-root" },
      h("div", { className: "ga-toolbar-row" },
        h("div", { className: "ga-toolbar-left" },
          this._renderFilterDropdown(),
          h("button", {
            type: "button",
            className: "pf-v5-c-button pf-m-secondary",
            disabled: this._loading,
            onClick: () => {
              this._eventsCache.clear();
              this._fetchLogins();
            },
          }, "Refresh"),
          h("button", {
            type: "button",
            className: "pf-v5-c-button pf-m-secondary",
            disabled: this._loading || this._exporting || this._total === 0,
            title: this._activeFilterEntries().length > 0
              ? "Export all matching login records as CSV"
              : "Export all login records for this user as CSV",
            onClick: () => this._exportCsv(),
          }, this._exporting
            ? "Exporting…"
            : (this._activeFilterEntries().length > 0 ? "Export CSV (filtered)" : "Export CSV"))
        ),
        h("div", { className: "ga-toolbar-right" }, this._renderPagination())
      ),
      this._renderChips(),
      this._renderTable(),
      this._items.length > 0
        ? h("div", { className: "ga-pagination-bottom" }, this._renderPagination())
        : null
    );
    this.appendChild(root);
  }
}

if (!customElements.get("geoaware-user-logins")) {
  customElements.define("geoaware-user-logins", GeoAwareUserLoginsElement);
}

// --- Keycloak 26.8.x Declarative UI Tab mount shim ---

function parseGeoAwareUserRoute() {
  const hash = window.location.hash || "";
  const match = hash.match(TAB_ROUTE_REGEX) || window.location.pathname.match(TAB_ROUTE_REGEX);
  if (!match) return null;
  return {
    realm: decodeURIComponent(match[1]),
    userId: decodeURIComponent(match[2]),
  };
}

function findActiveTabSection() {
  const panels = document.querySelectorAll("section.pf-v5-c-tab-content");
  for (const panel of panels) {
    if (!panel.hidden && panel.offsetParent !== null) {
      const form = panel.querySelector("form.keycloak__form");
      if (form) {
        return form.closest("section.pf-v5-c-page__main-section") || form.parentElement;
      }
    }
  }
  return null;
}

let mountedElement = null;
let hiddenForm = null;

function syncMount() {
  const route = parseGeoAwareUserRoute();
  if (!route) {
    if (mountedElement && mountedElement.parentNode) {
      mountedElement.parentNode.removeChild(mountedElement);
    }
    if (hiddenForm) {
      hiddenForm.style.display = "";
      hiddenForm = null;
    }
    mountedElement = null;
    return;
  }

  const container = findActiveTabSection();
  if (!container) return;

  // Hide the empty Declarative UI PageHandler form without removing React-owned DOM nodes
  const form = container.querySelector("form.keycloak__form");
  if (form && form.style.display !== "none") {
    form.style.display = "none";
    hiddenForm = form;
  }

  if (!mountedElement || mountedElement.parentNode !== container) {
    if (mountedElement && mountedElement.parentNode) {
      mountedElement.parentNode.removeChild(mountedElement);
    }
    mountedElement = document.createElement("geoaware-user-logins");
    container.appendChild(mountedElement);
  }

  mountedElement.configure({
    realm: route.realm,
    userId: route.userId,
    adminBaseUrl: ADMIN_BASE_URL,
    getAccessToken: defaultGetAccessToken,
  });
}

installFetchTokenObserver();

let syncScheduled = false;
function scheduleSync() {
  if (syncScheduled) return;
  syncScheduled = true;
  requestAnimationFrame(() => {
    syncScheduled = false;
    syncMount();
  });
}

window.addEventListener("hashchange", scheduleSync);
window.addEventListener("popstate", scheduleSync);

const observer = new MutationObserver(() => {
  if (parseGeoAwareUserRoute()) {
    scheduleSync();
  } else if (mountedElement) {
    scheduleSync();
  }
});

if (document.body) {
  observer.observe(document.body, { childList: true, subtree: true });
  scheduleSync();
} else {
  document.addEventListener("DOMContentLoaded", () => {
    observer.observe(document.body, { childList: true, subtree: true });
    scheduleSync();
  });
}
