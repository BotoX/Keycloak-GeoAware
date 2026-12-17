/**
 * GeoAware Admin Console UI extension.
 *
 * Exposes two reusable Custom Elements (compatible with Keycloak 27's UiScriptProvider
 * context model) and mounts them via Keycloak 26.8.x Declarative UI SPI:
 *   - <geoaware-user-logins>  on /:realm/users/:id/geoaware
 *   - <geoaware-realm-logins> on /:realm/page-section/geoaware
 */

const USER_TAB_ROUTE_REGEX = /^#?\/([^/]+)\/users\/([^/]+)\/geoaware(?:\/|\?|$)/;
const REALM_PAGE_ROUTE_REGEX = /^#?\/([^/]+)\/page-section\/geoaware(?:\/|\?|$)/;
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

let cachedKeycloakAuth = null;

function extractFiberFromDom(el) {
  if (!el) return null;
  for (const key of Object.keys(el)) {
    if (key.startsWith("__reactFiber$") || key.startsWith("__reactInternalInstance$")) {
      return el[key];
    }
    if (key.startsWith("__reactContainer$")) {
      const container = el[key];
      return container?.current || container;
    }
  }
  return null;
}

function extractAuthFromFiber(fiber) {
  const val = fiber?.memoizedProps?.value;
  if (!val || typeof val !== "object") return null;
  const kc = val.keycloak && typeof val.keycloak.updateToken === "function" ? val.keycloak : null;
  const ac = val.adminClient && typeof val.adminClient.getAccessToken === "function" ? val.adminClient : null;
  if (kc || ac) {
    return { keycloak: kc, adminClient: ac };
  }
  return null;
}

function findKeycloakAuthContext() {
  if (cachedKeycloakAuth) {
    return cachedKeycloakAuth;
  }
  try {
    // Fast path: walk up the return chain from <main> to AdminClientProvider
    const mainEl = document.querySelector("main") || document.getElementById("main-page");
    let fiber = extractFiberFromDom(mainEl);
    for (let steps = 0; fiber && steps < 100; steps++) {
      const found = extractAuthFromFiber(fiber);
      if (found) {
        cachedKeycloakAuth = found;
        return found;
      }
      fiber = fiber.return;
    }

    // Fallback: shallow BFS from #app React root container
    const rootFiber = extractFiberFromDom(document.getElementById("app"));
    if (rootFiber) {
      const queue = [rootFiber];
      for (let visited = 0; queue.length > 0 && visited < 300; visited++) {
        const node = queue.shift();
        const found = extractAuthFromFiber(node);
        if (found) {
          cachedKeycloakAuth = found;
          return found;
        }
        if (node.child) queue.push(node.child);
        if (node.sibling) queue.push(node.sibling);
      }
    }
  } catch {
    // Ignore fiber traversal errors and fall back to fetch observer
  }
  return null;
}

function isJwtExpired(token, minValiditySeconds = 5) {
  if (!token || typeof token !== "string") return true;
  const parts = token.split(".");
  if (parts.length < 2) return false;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const payload = JSON.parse(atob(padded));
    if (typeof payload.exp !== "number") return false;
    return payload.exp - Math.floor(Date.now() / 1000) <= minValiditySeconds;
  } catch {
    return false;
  }
}

async function defaultGetAccessToken(forceRefresh = false, timeoutMs = 5000) {
  const authCtx = findKeycloakAuthContext();
  if (authCtx) {
    try {
      if (forceRefresh && authCtx.keycloak) {
        await authCtx.keycloak.updateToken(-1);
        if (authCtx.keycloak.token) {
          notifyTokenCaptured(authCtx.keycloak.token);
          return authCtx.keycloak.token;
        }
      }
      if (authCtx.adminClient) {
        const token = await authCtx.adminClient.getAccessToken();
        if (token) {
          notifyTokenCaptured(token);
          return token;
        }
      }
      if (authCtx.keycloak) {
        await authCtx.keycloak.updateToken(5);
        if (authCtx.keycloak.token) {
          notifyTokenCaptured(authCtx.keycloak.token);
          return authCtx.keycloak.token;
        }
      }
    } catch {
      // Fall through to cached/observed token check
    }
  }

  if (forceRefresh) {
    latestAccessToken = null;
  }
  if (latestAccessToken && !isJwtExpired(latestAccessToken, 5)) {
    return latestAccessToken;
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
    .ga-realm-host > :not(geoaware-realm-logins):not(:has([data-testid="view-header"])) {
      display: none !important;
    }
    .ga-summary-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.5rem 1rem;
      padding: 0.65rem 1rem;
      background: var(--pf-v5-global--BackgroundColor--200, #f5f5f5);
      border-bottom: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
      font-size: 0.875rem;
    }
    .ga-summary-stat {
      display: inline-flex;
      align-items: center;
      gap: 0.3rem;
    }
    .ga-summary-countries {
      display: inline-flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.25rem;
    }
    .ga-country-pill {
      display: inline-block;
      padding: 0.05rem 0.4rem;
      border-radius: 3px;
      border: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      color: inherit;
      font-size: 0.78rem;
      font-family: var(--pf-v5-global--FontFamily--monospace, monospace);
      cursor: pointer;
    }
    .ga-country-pill:hover {
      border-color: var(--pf-v5-global--primary-color--100, #06c);
      color: var(--pf-v5-global--primary-color--100, #06c);
    }
    .ga-quick-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.4rem;
      padding: 0.5rem 1rem;
      border-bottom: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
      font-size: 0.82rem;
    }
    .ga-quick-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.25rem;
      padding: 0.2rem 0.6rem;
      border-radius: 999px;
      border: 1px solid var(--pf-v5-global--BorderColor--100, #b8bbbe);
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      color: inherit;
      cursor: pointer;
      font-size: 0.8rem;
      line-height: 1.3;
    }
    .ga-quick-pill:hover {
      border-color: var(--pf-v5-global--primary-color--100, #06c);
    }
    .ga-quick-pill.ga-active {
      background: var(--pf-v5-global--primary-color--100, #06c);
      border-color: var(--pf-v5-global--primary-color--100, #06c);
      color: #fff;
      font-weight: 600;
    }
    .ga-quick-pill.ga-active-danger {
      background: var(--pf-v5-global--danger-color--100, #c9190b);
      border-color: var(--pf-v5-global--danger-color--100, #c9190b);
      color: #fff;
      font-weight: 600;
    }
    .ga-quick-pill.ga-active-warning {
      background: var(--pf-v5-global--warning-color--100, #f0ab00);
      border-color: var(--pf-v5-global--warning-color--100, #f0ab00);
      color: #151515;
      font-weight: 600;
    }
    .ga-dropdown-wrap { position: relative; display: inline-block; }
    .ga-dropdown-panel {
      position: absolute;
      top: calc(100% + 4px);
      left: 0;
      z-index: 300;
      width: min(540px, 92vw);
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
      grid-template-columns: 135px 1fr;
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
    .ga-pivot-btn {
      background: none;
      border: none;
      padding: 0;
      margin: 0;
      font: inherit;
      color: inherit;
      cursor: pointer;
      text-align: left;
      text-decoration: underline dotted transparent;
      text-underline-offset: 2px;
    }
    .ga-pivot-btn:hover {
      color: var(--pf-v5-global--primary-color--100, #06c);
      text-decoration-color: currentColor;
    }
    .ga-user-cell {
      display: inline-flex;
      align-items: center;
      gap: 0.35rem;
    }
    .ga-user-link {
      color: var(--pf-v5-global--primary-color--100, #06c);
      text-decoration: none;
      font-weight: 500;
    }
    .ga-user-link:hover {
      text-decoration: underline;
    }
    .ga-mini-filter-btn {
      background: none;
      border: 1px solid transparent;
      border-radius: 3px;
      cursor: pointer;
      color: var(--pf-v5-global--Color--200, #6a6e73);
      padding: 0 0.25rem;
      font-size: 0.8rem;
      line-height: 1.2;
    }
    .ga-mini-filter-btn:hover {
      border-color: var(--pf-v5-global--BorderColor--100, #d2d2d2);
      color: var(--pf-v5-global--primary-color--100, #06c);
    }
    .ga-ext-link {
      margin-left: 0.5rem;
      font-size: 0.82rem;
      color: var(--pf-v5-global--primary-color--100, #06c);
      text-decoration: none;
    }
    .ga-ext-link:hover {
      text-decoration: underline;
    }
    .ga-details-box {
      padding: 0.75rem 1.5rem;
      background: var(--pf-v5-global--BackgroundColor--200, #f5f5f5);
    }
    .ga-details-grid {
      display: grid;
      grid-template-columns: 160px minmax(0, 1fr);
      gap: 0.35rem 1.25rem;
      margin: 0;
      font-size: 0.875rem;
      align-items: baseline;
    }
    .ga-details-grid dt {
      font-weight: 600;
      color: var(--pf-v5-global--Color--200, #8a8d90);
    }
    .ga-details-grid dd {
      margin: 0;
      min-width: 0;
      word-break: break-word;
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
    .ga-badges {
      display: inline-flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.3rem;
      margin-left: 0.35rem;
    }
    .ga-badge {
      display: inline-block;
      padding: 0.05rem 0.45rem;
      border-radius: 999px;
      font-size: 0.73rem;
      font-weight: 600;
      line-height: 1.4;
      background: #faeae8;
      color: #a30000;
    }
    .pf-v5-theme-dark .ga-badge {
      background: #470000;
      color: #ff9999;
    }
    .ga-badge-danger {
      background: #faeae8;
      color: #a30000;
      border: 1px solid var(--pf-v5-global--danger-color--100, #c9190b);
    }
    .pf-v5-theme-dark .ga-badge-danger {
      background: #470000;
      color: #ff9999;
      border-color: var(--pf-v5-global--danger-color--100, #c9190b);
    }
    .ga-badge-warning {
      background: #fdf7e7;
      color: #795600;
      border: 1px solid var(--pf-v5-global--warning-color--100, #f0ab00);
    }
    .pf-v5-theme-dark .ga-badge-warning {
      background: #463200;
      color: #f4c145;
      border-color: var(--pf-v5-global--warning-color--100, #f0ab00);
    }
    .ga-badge-vpn {
      background: #f2edf8;
      color: #40199a;
      border: 1px solid #8476d1;
    }
    .pf-v5-theme-dark .ga-badge-vpn {
      background: #2b1854;
      color: #cbc1ff;
      border-color: #8476d1;
    }
    .ga-badge-hosting {
      background: #eceeef;
      color: #3c3f42;
      border: 1px solid #8a8d90;
    }
    .pf-v5-theme-dark .ga-badge-hosting {
      background: #36393d;
      color: #d2d2d2;
      border-color: #8a8d90;
    }
    .ga-badge-relay {
      background: #e7f1fa;
      color: #004080;
      border: 1px solid #2b9af3;
    }
    .pf-v5-theme-dark .ga-badge-relay {
      background: #002952;
      color: #73bcf7;
      border-color: #2b9af3;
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
    .ga-row-impossible-travel,
    .ga-row-impossible-travel > td {
      background-color: #faeae8 !important;
    }
    .pf-v5-theme-dark .ga-row-impossible-travel,
    .pf-v5-theme-dark .ga-row-impossible-travel > td {
      background-color: rgba(201, 25, 11, 0.2) !important;
    }
    .ga-row-impossible-travel > td:first-child {
      box-shadow: inset 4px 0 0 var(--pf-v5-global--danger-color--100, #c9190b);
    }
    .ga-details-email-sent {
      border-left: 4px solid var(--pf-v5-global--warning-color--100, #f0ab00);
    }
    .ga-details-impossible-travel {
      border-left: 4px solid var(--pf-v5-global--danger-color--100, #c9190b);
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
      flex-wrap: wrap;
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
  username: "User",
  federationId: "Federation",
  ipAddress: "IP address",
  countryCode: "Country",
  excludeCountryCode: "Exclude country",
  asn: "ASN",
  dateFrom: "Date (from)",
  dateTo: "Date (to)",
  search: "Search",
  emailSent: "Notification",
  riskFlag: "Risk flag",
  deviceId: "Device ID",
};

const RISK_FLAG_LABELS = {
  ANY: "Any risk flag",
  IMPOSSIBLE_TRAVEL: "Impossible travel",
  VPN: "VPN",
  HOSTING: "Hosting / VPS",
  RELAY: "Privacy relay",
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

function isPrivateIpAddress(ip) {
  if (!ip || typeof ip !== "string") return false;
  let s = ip.trim().toLowerCase();
  if (s.startsWith("::ffff:")) s = s.slice(7);
  if (s.startsWith("10.") || s.startsWith("192.168.") || s.startsWith("127.") || s.startsWith("169.254.")) return true;
  if (s.startsWith("172.")) {
    const second = Number(s.split(".")[1]);
    if (second >= 16 && second <= 31) return true;
  }
  if (s.startsWith("100.")) {
    const second = Number(s.split(".")[1]);
    if (second >= 64 && second <= 127) return true;
  }
  return s === "::1" || s === "::" || s.startsWith("fc") || s.startsWith("fd") || s.startsWith("fe80:");
}

function formatRiskBadge(flagName) {
  switch (flagName) {
    case "IMPOSSIBLE_TRAVEL":
      return h("span", {
        className: "ga-badge ga-badge-danger",
        title: "Rapid non-neighboring country jump detected",
      }, "Impossible travel");
    case "VPN":
      return h("span", {
        className: "ga-badge ga-badge-vpn",
        title: "Detected commercial VPN endpoint",
      }, "VPN");
    case "HOSTING":
      return h("span", {
        className: "ga-badge ga-badge-hosting",
        title: "Detected hosting / VPS / datacenter ASN",
      }, "Hosting");
    case "RELAY":
      return h("span", {
        className: "ga-badge ga-badge-relay",
        title: "Privacy relay (Apple iCloud Private Relay / Cloudflare WARP)",
      }, "Relay");
    default:
      return null;
  }
}

const DATE_FORMATTER = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});

// --- Shared base Custom Element for User Tab & Realm Page ---

class GeoAwareLoginsBaseElement extends HTMLElement {
  constructor(mode) {
    super();
    this._mode = mode; // "user" | "realm"
    this._realm = "";
    this._userId = "";
    this._adminBaseUrl = ADMIN_BASE_URL;
    this._getAccessToken = defaultGetAccessToken;

    this._items = [];
    this._total = 0;
    this._hasMore = false;
    this._first = 0;
    this._max = readStoredPageSize();
    this._loading = false;
    this._exporting = false;
    this._error = null;
    this._dropdownOpen = false;
    this._expandedIds = new Set();
    this._eventsCache = new Map();
    this._summary = null;
    this._federations = [];
    this._filters = this._emptyFilters();
    this._draftFilters = { ...this._filters };
    this._requestSeq = 0;
    this._summarySeq = 0;
    this._federationsSeq = 0;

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
          if (this.isConnected && this._isReady()) {
            this._fetchLogins();
          }
        }
      }
    };
  }

  _emptyFilters() {
    return {
      username: "",
      federationId: "",
      ipAddress: "",
      countryCode: "",
      excludeCountryCode: "",
      asn: "",
      dateFrom: "",
      dateTo: "",
      search: "",
      emailSent: "",
      riskFlag: "",
      deviceId: "",
    };
  }

  _isReady() {
    return this._mode === "realm" ? Boolean(this._realm) : Boolean(this._realm && this._userId);
  }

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
    const nextRealm = realm || "";
    const nextUserId = this._mode === "user" ? (userId || "") : "";
    const changed = nextRealm !== this._realm || nextUserId !== this._userId;
    this._realm = nextRealm;
    this._userId = nextUserId;
    if (adminBaseUrl) this._adminBaseUrl = adminBaseUrl.replace(/\/+$/, "");
    if (getAccessToken) this._getAccessToken = getAccessToken;
    if (changed && this.isConnected && this._isReady()) {
      this._first = 0;
      this._expandedIds.clear();
      this._eventsCache.clear();
      this._summary = null;
      this._federations = [];
      this._fetchLogins();
      if (this._mode === "user") {
        this._fetchSummary();
      } else if (this._mode === "realm") {
        this._fetchFederations();
      }
    }
  }

  connectedCallback() {
    ensureStyles();
    this._max = readStoredPageSize();
    document.addEventListener("click", this._onDocumentClick);
    window.addEventListener("storage", this._onStorage);
    if (!this._realm) this._realm = this.getAttribute("realm") || "";
    if (this._mode === "user" && !this._userId) this._userId = this.getAttribute("user-id") || "";
    this._render();
    if (this._isReady()) {
      this._fetchLogins();
      if (this._mode === "user") {
        this._fetchSummary();
      } else if (this._mode === "realm") {
        this._fetchFederations();
      }
    }
  }

  disconnectedCallback() {
    document.removeEventListener("click", this._onDocumentClick);
    window.removeEventListener("storage", this._onStorage);
  }

  _buildBaseEndpoint() {
    const realmEnc = encodeURIComponent(this._realm);
    if (this._mode === "realm") {
      return `${this._adminBaseUrl}/admin/realms/${realmEnc}/geoaware/logins`;
    }
    return `${this._adminBaseUrl}/admin/realms/${realmEnc}/geoaware/users/${encodeURIComponent(this._userId)}/logins`;
  }

  _appendFilterParams(params) {
    for (const [key, value] of Object.entries(this._filters)) {
      if (this._mode === "user" && (key === "username" || key === "federationId")) continue;
      if (value && value.trim()) {
        params.set(key, value.trim());
      }
    }
  }

  async _authFetch(url, accept = "application/json") {
    let token = await this._getAccessToken(false);
    if (!token) {
      throw new Error("Admin access token is not yet available. Click Refresh to retry.");
    }
    let response = await fetch(url, {
      headers: { Authorization: `Bearer ${token}`, Accept: accept },
    });
    if (response.status === 401) {
      const refreshed = await this._getAccessToken(true);
      if (refreshed && refreshed !== token) {
        response = await fetch(url, {
          headers: { Authorization: `Bearer ${refreshed}`, Accept: accept },
        });
      }
    }
    return response;
  }

  async _fetchFederations() {
    if (this._mode !== "realm" || !this._realm) return;
    const seq = ++this._federationsSeq;
    try {
      const url = `${this._adminBaseUrl}/admin/realms/${encodeURIComponent(this._realm)}/geoaware/federations`;
      const response = await this._authFetch(url, "application/json");
      if (seq !== this._federationsSeq || !response.ok) return;
      const list = await response.json();
      this._federations = Array.isArray(list) ? list : [];
      if (!this._dropdownOpen) {
        this._render();
      }
    } catch {
      // Federation list is best-effort
    }
  }

  _resolveFederationLabel(federationId) {
    if (!federationId) return "";
    const match = this._federations.find((f) => f && f.id === federationId);
    if (match && match.name) return match.name;
    return federationId === "__LOCAL__" ? "Local (non-federated)" : federationId;
  }

  async _fetchSummary() {
    if (this._mode !== "user" || !this._realm || !this._userId) return;
    const seq = ++this._summarySeq;
    try {
      const url = `${this._adminBaseUrl}/admin/realms/${encodeURIComponent(this._realm)}/geoaware/users/${encodeURIComponent(this._userId)}/summary`;
      const response = await this._authFetch(url, "application/json");
      if (seq !== this._summarySeq || !response.ok) return;
      this._summary = await response.json();
      if (!this._dropdownOpen) {
        this._render();
      }
    } catch {
      // Summary bar is best-effort
    }
  }

  async _fetchLogins() {
    const seq = ++this._requestSeq;
    this._loading = true;
    this._error = null;
    this._render();

    try {
      const params = new URLSearchParams();
      params.set("first", String(this._first));
      params.set("max", String(this._max));
      this._appendFilterParams(params);

      const url = `${this._buildBaseEndpoint()}?${params.toString()}`;
      const response = await this._authFetch(url, "application/json");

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
      this._total = typeof data.total === "number" ? data.total : null;
      this._hasMore = typeof data.hasMore === "boolean"
        ? data.hasMore
        : (typeof this._total === "number" ? this._first + this._items.length < this._total : false);
    } catch (err) {
      if (seq !== this._requestSeq) return;
      this._error = err?.message || "Failed to load GeoAware login records.";
      this._items = [];
      this._total = 0;
      this._hasMore = false;
    } finally {
      if (seq === this._requestSeq) {
        this._loading = false;
        this._render();
      }
    }
  }

  async _exportCsv() {
    if (this._exporting || !this._isReady()) return;
    this._exporting = true;
    this._error = null;
    this._render();

    try {
      const params = new URLSearchParams();
      this._appendFilterParams(params);

      const query = params.toString();
      const url = `${this._buildBaseEndpoint()}/export${query ? `?${query}` : ""}`;
      const response = await this._authFetch(url, "text/csv");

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
      const fallback = this._mode === "realm"
        ? `geoaware-realm-${this._realm}.csv`
        : `geoaware-logins-${this._userId}.csv`;
      const filename = extractDownloadFilename(response, fallback);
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
    const empty = this._emptyFilters();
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
    this._expandedIds.clear();
    this._fetchLogins();
  }

  _setQuickFilter(key, value) {
    const next = this._filters[key] === value ? "" : value;
    this._filters[key] = next;
    this._draftFilters[key] = next;
    if (key === "countryCode" && next) {
      this._filters.excludeCountryCode = "";
      this._draftFilters.excludeCountryCode = "";
    }
    if (key === "excludeCountryCode" && next) {
      this._filters.countryCode = "";
      this._draftFilters.countryCode = "";
    }
    this._first = 0;
    this._expandedIds.clear();
    this._fetchLogins();
  }

  _pivotFilter(key, value) {
    if (!value) return;
    this._filters[key] = String(value);
    this._draftFilters[key] = String(value);
    if (key === "countryCode") {
      this._filters.excludeCountryCode = "";
      this._draftFilters.excludeCountryCode = "";
    }
    this._first = 0;
    this._expandedIds.clear();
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
    const targetUserId = this._mode === "user" ? this._userId : item.userId;
    if (!targetUserId) return;

    const cacheKey = item.id;
    this._eventsCache.set(cacheKey, { status: "loading", events: [], error: null });

    try {
      const params = new URLSearchParams();
      params.set("type", "LOGIN");
      params.set("user", targetUserId);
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
      const response = await this._authFetch(url, "application/json");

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

  _buildHashHref(path) {
    return (window.location.hash || "").startsWith("#/") ? `#${path}` : path;
  }

  _buildUserEventsHref(userId) {
    return this._buildHashHref(`/${encodeURIComponent(this._realm)}/users/${encodeURIComponent(userId)}/events`);
  }

  _buildUserGeoAwareHref(userId) {
    return this._buildHashHref(`/${encodeURIComponent(this._realm)}/users/${encodeURIComponent(userId)}/geoaware`);
  }

  _renderKeycloakEventsSection(item) {
    const targetUserId = this._mode === "user" ? this._userId : item.userId;
    const entry = this._eventsCache.get(item.id);
    const links = h("span", { style: "display: inline-flex; gap: 0.75rem; align-items: center;" },
      this._mode === "realm" && targetUserId
        ? h("a", {
            href: this._buildUserGeoAwareHref(targetUserId),
            className: "pf-v5-c-button pf-m-link pf-m-inline",
          }, "Open user GeoAware ↗")
        : null,
      targetUserId
        ? h("a", {
            href: this._buildUserEventsHref(targetUserId),
            className: "pf-v5-c-button pf-m-link pf-m-inline",
          }, "Open user Events ↗")
        : null
    );

    const header = h("div", { className: "ga-kc-events-header" },
      h("span", {}, "Matching Keycloak LOGIN event(s)"),
      links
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
                    ? h("span", { className: "ga-badge ga-badge-warning" }, "true")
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
    return Object.entries(this._filters).filter(([k, v]) => {
      if (this._mode === "user" && (k === "username" || k === "federationId")) return false;
      return Boolean(v && v.trim());
    });
  }

  _renderSummaryBar() {
    if (this._mode !== "user" || !this._summary) return null;
    const s = this._summary;
    const countries = Array.isArray(s.countries) ? s.countries : [];

    return h("div", { className: "ga-summary-bar" },
      h("span", { className: "ga-summary-stat" }, h("strong", {}, String(s.totalLogins)), " logins"),
      countries.length > 0
        ? h("span", { className: "ga-summary-countries" },
            h("span", { className: "ga-muted" }, `Countries (${countries.length}):`),
            ...countries.slice(0, 10).map((cc) =>
              h("button", {
                type: "button",
                className: "ga-country-pill",
                title: `Filter by country ${cc}`,
                onClick: () => this._setQuickFilter("countryCode", cc),
              }, cc)
            ),
            countries.length > 10 ? h("span", { className: "ga-muted" }, `+${countries.length - 10}`) : null
          )
        : null,
      s.emailSentCount > 0
        ? h("button", {
            type: "button",
            className: "ga-badge ga-badge-warning",
            style: "cursor: pointer;",
            title: "Filter logins where notification email was sent",
            onClick: () => this._setQuickFilter("emailSent", "true"),
          }, `${s.emailSentCount} alert email${s.emailSentCount === 1 ? "" : "s"}`)
        : null,
      s.impossibleTravelCount > 0
        ? h("button", {
            type: "button",
            className: "ga-badge ga-badge-danger",
            style: "cursor: pointer;",
            title: "Filter impossible travel logins",
            onClick: () => this._setQuickFilter("riskFlag", "IMPOSSIBLE_TRAVEL"),
          }, `${s.impossibleTravelCount} impossible travel`)
        : null,
      s.vpnCount > 0
        ? h("button", {
            type: "button",
            className: "ga-badge ga-badge-vpn",
            style: "cursor: pointer;",
            title: "Filter VPN logins",
            onClick: () => this._setQuickFilter("riskFlag", "VPN"),
          }, `${s.vpnCount} VPN`)
        : null,
      s.hostingCount > 0
        ? h("button", {
            type: "button",
            className: "ga-badge ga-badge-hosting",
            style: "cursor: pointer;",
            title: "Filter hosting/VPS logins",
            onClick: () => this._setQuickFilter("riskFlag", "HOSTING"),
          }, `${s.hostingCount} Hosting`)
        : null,
      s.relayCount > 0
        ? h("button", {
            type: "button",
            className: "ga-badge ga-badge-relay",
            style: "cursor: pointer;",
            title: "Filter privacy relay logins",
            onClick: () => this._setQuickFilter("riskFlag", "RELAY"),
          }, `${s.relayCount} Relay`)
        : null
    );
  }

  _renderQuickTriageBar() {
    const isImpossible = this._filters.riskFlag === "IMPOSSIBLE_TRAVEL";
    const isEmail = this._filters.emailSent === "true";
    const isNonAt = this._filters.excludeCountryCode.toUpperCase() === "AT";
    const isVpn = this._filters.riskFlag === "VPN";
    const isHosting = this._filters.riskFlag === "HOSTING";
    const isAnyRisk = this._filters.riskFlag === "ANY";

    return h("div", { className: "ga-quick-bar" },
      h("span", { className: "ga-muted" }, "Quick filters:"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isImpossible ? " ga-active-danger" : ""}`,
        onClick: () => this._setQuickFilter("riskFlag", "IMPOSSIBLE_TRAVEL"),
      }, "Impossible travel"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isEmail ? " ga-active-warning" : ""}`,
        onClick: () => this._setQuickFilter("emailSent", "true"),
      }, "Email sent"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isNonAt ? " ga-active" : ""}`,
        onClick: () => this._setQuickFilter("excludeCountryCode", "AT"),
      }, "Non-AT"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isVpn ? " ga-active" : ""}`,
        onClick: () => this._setQuickFilter("riskFlag", "VPN"),
      }, "VPN"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isHosting ? " ga-active" : ""}`,
        onClick: () => this._setQuickFilter("riskFlag", "HOSTING"),
      }, "Hosting / VPS"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isAnyRisk ? " ga-active" : ""}`,
        onClick: () => this._setQuickFilter("riskFlag", "ANY"),
      }, "Any risk flag")
    );
  }

  _renderPagination() {
    const hasExactTotal = typeof this._total === "number";
    const count = this._items.length;
    const start = count === 0 ? 0 : this._first + 1;
    const end = count === 0 ? 0 : this._first + count;
    const hasPrev = this._first > 0;
    const hasNext = hasExactTotal ? (this._first + this._max < this._total) : this._hasMore;
    const lastPageFirst = hasExactTotal && this._total > 0
      ? Math.floor((this._total - 1) / this._max) * this._max
      : 0;
    const rangeLabel = hasExactTotal
      ? `${start} - ${Math.min(this._first + this._max, this._total)} of ${this._total}`
      : (count === 0 ? "0 items" : `${start} - ${end}${hasNext ? "+" : ""}`);

    return h("div", { className: "ga-pagination" },
      h("span", {}, rangeLabel),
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
      hasExactTotal
        ? h("button", {
            type: "button",
            className: "pf-v5-c-button pf-m-plain",
            title: "Last page",
            "aria-label": "Last page",
            disabled: !hasNext || this._loading,
            onClick: () => this._setPage(lastPageFirst),
          }, "»")
        : null
    );
  }

  _renderFilterDropdown() {
    const idPrefix = this._mode === "realm" ? "ga-r" : "ga-u";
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
      const formFields = [];
      if (this._mode === "realm") {
        formFields.push(
          h("label", { for: `${idPrefix}-user` }, "Username / ID"),
          h("input", {
            id: `${idPrefix}-user`,
            type: "text",
            className: "ga-input",
            placeholder: "Exact username or user UUID",
            value: this._draftFilters.username,
            onInput: (e) => { this._draftFilters.username = e.target.value; },
          })
        );
        if (this._federations.length > 0) {
          formFields.push(
            h("label", { for: `${idPrefix}-fed` }, "Federation"),
            h("select", {
              id: `${idPrefix}-fed`,
              className: "ga-input",
              onChange: (e) => { this._draftFilters.federationId = e.target.value; },
            }, ...[
              ["", "All federations"],
              ...this._federations.map((f) => [f.id, f.name]),
            ].map(([val, label]) => {
              const opt = h("option", { value: val }, label);
              if (this._draftFilters.federationId === val) opt.selected = true;
              return opt;
            }))
          );
        }
      }

      formFields.push(
        h("label", { for: `${idPrefix}-ip` }, "IP address"),
        h("input", {
          id: `${idPrefix}-ip`,
          type: "text",
          className: "ga-input",
          placeholder: "e.g. 143.50. or 193.170.x.x",
          value: this._draftFilters.ipAddress,
          onInput: (e) => { this._draftFilters.ipAddress = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-country` }, "Country code"),
        h("input", {
          id: `${idPrefix}-country`,
          type: "text",
          className: "ga-input",
          maxlength: "2",
          placeholder: "e.g. AT, DE, US",
          value: this._draftFilters.countryCode,
          onInput: (e) => { this._draftFilters.countryCode = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-ex-country` }, "Exclude country"),
        h("input", {
          id: `${idPrefix}-ex-country`,
          type: "text",
          className: "ga-input",
          maxlength: "2",
          placeholder: "e.g. AT",
          value: this._draftFilters.excludeCountryCode,
          onInput: (e) => { this._draftFilters.excludeCountryCode = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-asn` }, "ASN"),
        h("input", {
          id: `${idPrefix}-asn`,
          type: "text",
          className: "ga-input",
          placeholder: "e.g. AS1205 or 1205",
          value: this._draftFilters.asn,
          onInput: (e) => { this._draftFilters.asn = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-device` }, "Device ID"),
        h("input", {
          id: `${idPrefix}-device`,
          type: "text",
          className: "ga-input",
          maxlength: "32",
          placeholder: "32-char hex browser ID",
          value: this._draftFilters.deviceId,
          onInput: (e) => { this._draftFilters.deviceId = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-from` }, "Date (from)"),
        h("input", {
          id: `${idPrefix}-from`,
          type: "date",
          className: "ga-input",
          value: this._draftFilters.dateFrom,
          onInput: (e) => { this._draftFilters.dateFrom = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-to` }, "Date (to)"),
        h("input", {
          id: `${idPrefix}-to`,
          type: "date",
          className: "ga-input",
          value: this._draftFilters.dateTo,
          onInput: (e) => { this._draftFilters.dateTo = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-search` }, "Search"),
        h("input", {
          id: `${idPrefix}-search`,
          type: "text",
          className: "ga-input",
          placeholder: "Provider, domain, browser, OS, User-Agent",
          value: this._draftFilters.search,
          onInput: (e) => { this._draftFilters.search = e.target.value; },
        }),

        h("label", { for: `${idPrefix}-email` }, "Notification"),
        h("select", {
          id: `${idPrefix}-email`,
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
        })),

        h("label", { for: `${idPrefix}-risk` }, "Risk flag"),
        h("select", {
          id: `${idPrefix}-risk`,
          className: "ga-input",
          onChange: (e) => { this._draftFilters.riskFlag = e.target.value; },
        }, ...[
          ["", "All logins"],
          ["ANY", "Any risk flag"],
          ["IMPOSSIBLE_TRAVEL", "Impossible travel"],
          ["VPN", "VPN"],
          ["HOSTING", "Hosting / VPS"],
          ["RELAY", "Privacy relay"],
        ].map(([val, label]) => {
          const opt = h("option", { value: val }, label);
          if (this._draftFilters.riskFlag === val) opt.selected = true;
          return opt;
        }))
      );

      const form = h("form", {
        className: "ga-dropdown-panel",
        onSubmit: (e) => this._applyFilters(e),
        onClick: (e) => e.stopPropagation(),
      },
        h("div", { className: "ga-form-grid" }, ...formFields),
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

  _formatChipValue(key, value) {
    if (key === "federationId") {
      return this._resolveFederationLabel(value);
    }
    if (key === "emailSent") {
      return value === "true" ? "Email sent" : "No email sent";
    }
    if (key === "riskFlag") {
      return RISK_FLAG_LABELS[value] || value;
    }
    return value;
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
                  h("span", { className: "pf-v5-c-chip__text" }, this._formatChipValue(key, value)),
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
    if (item.country || item.countryCode) return item.country || item.countryCode;
    if (isPrivateIpAddress(item.ipAddress)) return "Private";
    return "—";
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

  _renderDetailGroup(term, valueNode, extraClass = "") {
    return [
      h("dt", {}, term),
      h("dd", { className: extraClass || null }, valueNode ?? "—"),
    ];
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
              : (this._mode === "realm"
                  ? "GeoAware login records for this realm will appear here as users sign in."
                  : "GeoAware login records for this user will appear here after they sign in.")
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

    const colSpan = this._mode === "realm" ? "7" : "6";
    const thead = h("thead", { className: "pf-v5-c-table__thead" },
      h("tr", { className: "pf-v5-c-table__tr" },
        h("th", { className: "pf-v5-c-table__th", scope: "col", style: "width: 40px;" }),
        this._mode === "realm" ? h("th", { className: "pf-v5-c-table__th", scope: "col" }, "User") : null,
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Time"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "IP address"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Country & Flags"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Provider"),
        h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Device")
      )
    );

    const tbodies = this._items.map((item) => {
      const expanded = this._expandedIds.has(item.id);
      const isStudo = typeof item.userAgent === "string" && item.userAgent.includes("StudoBrowser");
      const emailSent = Boolean(item.emailSent);
      const riskNames = Array.isArray(item.riskFlagNames) ? item.riskFlagNames : [];
      const isImpossible = riskNames.includes("IMPOSSIBLE_TRAVEL");
      const timeText = item.timestamp ? DATE_FORMATTER.format(new Date(item.timestamp)) : "—";

      let rowClass = "pf-v5-c-table__tr";
      if (isImpossible) {
        rowClass += " ga-row-impossible-travel";
      } else if (emailSent) {
        rowClass += " ga-row-email-sent";
      }

      const badges = [];
      for (const flagName of riskNames) {
        const badge = formatRiskBadge(flagName);
        if (badge) badges.push(badge);
      }
      if (emailSent) {
        badges.push(h("span", {
          className: "ga-badge ga-badge-warning",
          title: "Unknown-location warning email was sent for this login",
        }, "Email sent"));
      }

      const userCell = this._mode === "realm"
        ? h("td", { className: "pf-v5-c-table__td", "data-label": "User" },
            item.userId
              ? h("span", { className: "ga-user-cell" },
                  h("a", {
                    href: this._buildUserGeoAwareHref(item.userId),
                    className: "ga-user-link",
                    title: `Open ${item.username || item.userId}'s GeoAware tab`,
                  }, item.username || item.userId),
                  h("button", {
                    type: "button",
                    className: "ga-mini-filter-btn",
                    title: `Filter realm logins to ${item.username || item.userId}`,
                    "aria-label": `Filter realm logins to ${item.username || item.userId}`,
                    onClick: () => this._pivotFilter("username", item.username || item.userId),
                  }, "⌕")
                )
              : "—"
          )
        : null;

      const ipNode = item.ipAddress
        ? h("button", {
            type: "button",
            className: "ga-pivot-btn ga-mono",
            title: `Filter by IP ${item.ipAddress}`,
            onClick: () => this._pivotFilter("ipAddress", item.ipAddress),
          }, item.ipAddress)
        : "—";

      const countryNode = item.countryCode
        ? h("button", {
            type: "button",
            className: "ga-pivot-btn",
            title: `Filter by country ${item.countryCode}`,
            onClick: () => this._pivotFilter("countryCode", item.countryCode),
          }, this._formatCountry(item))
        : this._formatCountry(item);

      const providerNode = item.asn
        ? h("button", {
            type: "button",
            className: "ga-pivot-btn",
            title: `Filter by ${item.asn}`,
            onClick: () => this._pivotFilter("asn", item.asn),
          }, this._formatProvider(item))
        : this._formatProvider(item);

      const summaryRow = h("tr", { className: rowClass },
        h("td", { className: "pf-v5-c-table__td pf-v5-c-table__toggle" },
          h("button", {
            type: "button",
            className: "ga-expand-btn",
            "aria-expanded": String(expanded),
            "aria-label": expanded ? "Collapse row" : "Expand row",
            onClick: () => this._toggleExpand(item),
          }, expanded ? "▾" : "▸")
        ),
        userCell,
        h("td", { className: "pf-v5-c-table__td", "data-label": "Time" }, timeText),
        h("td", { className: "pf-v5-c-table__td", "data-label": "IP address" }, ipNode),
        h("td", { className: "pf-v5-c-table__td", "data-label": "Country & Flags" },
          countryNode,
          badges.length > 0 ? h("span", { className: "ga-badges" }, ...badges) : null
        ),
        h("td", { className: "pf-v5-c-table__td", "data-label": "Provider" }, providerNode),
        h("td", { className: "pf-v5-c-table__td", "data-label": "Device" },
          this._formatDevice(item),
          isStudo ? h("span", { className: "ga-badge", style: "margin-left: 0.4rem;" }, "Studo App") : null
        )
      );

      const rows = [summaryRow];
      if (expanded) {
        const uaText = item.userAgent || "Not recorded (migrated v1 record)";
        const uaClass = item.userAgent ? "ga-mono ga-ua-text" : "ga-muted";
        let detailsBoxClass = "ga-details-box";
        if (isImpossible) detailsBoxClass += " ga-details-impossible-travel";
        else if (emailSent) detailsBoxClass += " ga-details-email-sent";

        const ipDetailNode = item.ipAddress
          ? h("span", {},
              h("span", { className: "ga-mono" }, item.ipAddress),
              !isPrivateIpAddress(item.ipAddress)
                ? h("a", {
                    href: `https://ipinfo.io/${encodeURIComponent(item.ipAddress)}`,
                    target: "_blank",
                    rel: "noopener noreferrer",
                    className: "ga-ext-link",
                  }, "ipinfo.io ↗")
                : null
            )
          : "—";

        const asnDetailNode = item.asn
          ? h("span", {},
              h("span", { className: "ga-mono" }, item.asn),
              h("a", {
                href: `https://bgp.he.net/${encodeURIComponent(item.asn)}`,
                target: "_blank",
                rel: "noopener noreferrer",
                className: "ga-ext-link",
              }, "bgp.he.net ↗")
            )
          : "—";

        const riskDetailNode = riskNames.length > 0
          ? h("span", { className: "ga-badges", style: "margin-left: 0;" },
              ...riskNames.map(formatRiskBadge).filter(Boolean))
          : "None";

        const federationDetailNode = this._mode === "realm" && item.federationName
          ? (item.federationId
              ? h("button", {
                  type: "button",
                  className: "ga-pivot-btn",
                  title: `Filter by federation ${item.federationName}`,
                  onClick: () => this._pivotFilter("federationId", item.federationId),
                }, item.federationName)
              : item.federationName)
          : null;

        const deviceDetailNode = item.deviceId
          ? h("button", {
              type: "button",
              className: "ga-pivot-btn ga-mono",
              title: `Filter all logins from browser ${item.deviceId}`,
              onClick: () => this._pivotFilter("deviceId", item.deviceId),
            }, item.deviceId)
          : "—";

        const detailRow = h("tr", { className: "pf-v5-c-table__tr pf-v5-c-table__expandable-row pf-m-expanded" },
          h("td", { className: "pf-v5-c-table__td", colspan: colSpan },
            h("div", { className: detailsBoxClass },
              h("dl", { className: "ga-details-grid" },
                ...(federationDetailNode ? this._renderDetailGroup("User federation", federationDetailNode) : []),
                ...this._renderDetailGroup("Risk flags", riskDetailNode),
                ...this._renderDetailGroup("Notification email", emailSent ? "Sent" : "Not sent"),
                ...this._renderDetailGroup("IP address", ipDetailNode),
                ...this._renderDetailGroup("ASN", asnDetailNode),
                ...this._renderDetailGroup("AS Domain", item.asDomain || "—"),
                ...this._renderDetailGroup("AS Name", item.asName || "—"),
                ...this._renderDetailGroup("Device ID", deviceDetailNode),
                ...this._renderDetailGroup("User-Agent", uaText, uaClass),
                ...this._renderDetailGroup("OS", [item.deviceOs, item.deviceOsVersion].filter(Boolean).join(" ") || "—"),
                ...this._renderDetailGroup("Browser", item.deviceBrowser || "—"),
                ...this._renderDetailGroup("Device Type", item.deviceType || "—"),
                ...this._renderDetailGroup("Mobile", item.deviceIsMobile === null || item.deviceIsMobile === undefined ? "—" : (item.deviceIsMobile ? "Yes" : "No")),
                ...this._renderDetailGroup("Record ID", item.id != null ? String(item.id) : "—", "ga-mono")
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
      "aria-label": this._mode === "realm" ? "GeoAware realm login history" : "GeoAware user login history",
    }, thead, ...tbodies);
  }

  _renderFederationQuickSelect() {
    if (this._mode !== "realm" || this._federations.length === 0) return null;
    return h("select", {
      className: "ga-select",
      style: "max-width: 260px;",
      "aria-label": "Filter by user federation",
      title: "Filter by user federation / LDAP source",
      disabled: this._loading,
      onChange: (e) => {
        const val = e.target.value;
        this._filters.federationId = val;
        this._draftFilters.federationId = val;
        this._first = 0;
        this._expandedIds.clear();
        this._fetchLogins();
      },
    }, ...[
      ["", "All federations"],
      ...this._federations.map((f) => [f.id, f.name]),
    ].map(([val, label]) => {
      const opt = h("option", { value: val }, label);
      if (this._filters.federationId === val) opt.selected = true;
      return opt;
    }));
  }

  _render() {
    this.textContent = "";
    const hasFilters = this._activeFilterEntries().length > 0;
    const root = h("div", { className: "ga-root" },
      this._renderSummaryBar(),
      this._renderQuickTriageBar(),
      h("div", { className: "ga-toolbar-row" },
        h("div", { className: "ga-toolbar-left" },
          this._renderFilterDropdown(),
          this._renderFederationQuickSelect(),
          h("button", {
            type: "button",
            className: "pf-v5-c-button pf-m-secondary",
            disabled: this._loading,
            onClick: () => {
              this._eventsCache.clear();
              this._fetchLogins();
              if (this._mode === "user") {
                this._fetchSummary();
              }
            },
          }, "Refresh"),
          h("button", {
            type: "button",
            className: "pf-v5-c-button pf-m-secondary",
            disabled: this._loading || this._exporting || this._items.length === 0,
            title: hasFilters
              ? "Export all matching login records as CSV"
              : "Export all login records as CSV",
            onClick: () => this._exportCsv(),
          }, this._exporting
            ? "Exporting…"
            : (hasFilters ? "Export CSV (filtered)" : "Export CSV"))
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

class GeoAwareUserLoginsElement extends GeoAwareLoginsBaseElement {
  constructor() {
    super("user");
  }
}

class GeoAwareRealmLoginsElement extends GeoAwareLoginsBaseElement {
  constructor() {
    super("realm");
  }
}

if (!customElements.get("geoaware-user-logins")) {
  customElements.define("geoaware-user-logins", GeoAwareUserLoginsElement);
}
if (!customElements.get("geoaware-realm-logins")) {
  customElements.define("geoaware-realm-logins", GeoAwareRealmLoginsElement);
}

// --- Keycloak 26.8.x Declarative UI mount shim (User Tab + Realm Page) ---

function parseActiveGeoAwareRoute() {
  const hash = window.location.hash || "";
  const path = window.location.pathname || "";

  const userMatch = hash.match(USER_TAB_ROUTE_REGEX) || path.match(USER_TAB_ROUTE_REGEX);
  if (userMatch) {
    return {
      mode: "user",
      realm: decodeURIComponent(userMatch[1]),
      userId: decodeURIComponent(userMatch[2]),
    };
  }

  const realmMatch = hash.match(REALM_PAGE_ROUTE_REGEX) || path.match(REALM_PAGE_ROUTE_REGEX);
  if (realmMatch) {
    return {
      mode: "realm",
      realm: decodeURIComponent(realmMatch[1]),
      userId: "",
    };
  }

  return null;
}

function findActiveUserTabSection() {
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

function findActiveRealmPageSection() {
  const main = document.querySelector("main") || document.getElementById("main-page");
  if (!main) return null;
  const sections = main.querySelectorAll("section.pf-v5-c-page__main-section");
  for (const section of sections) {
    if (section.offsetParent === null) continue;
    // PageList renders a light, p-0 main section containing ViewHeader + KeycloakDataTable
    if (section.classList.contains("pf-v5-u-p-0") && section.querySelector('[data-testid="view-header"]')) {
      return section;
    }
  }
  return null;
}

let mountedElement = null;
let mountedMode = null;
let realmHostSection = null;
let hiddenNodes = [];

function unmountAll() {
  if (mountedElement && mountedElement.parentNode) {
    mountedElement.parentNode.removeChild(mountedElement);
  }
  if (realmHostSection) {
    realmHostSection.classList.remove("ga-realm-host");
    realmHostSection = null;
  }
  for (const node of hiddenNodes) {
    node.style.display = "";
  }
  hiddenNodes = [];
  mountedElement = null;
  mountedMode = null;
}

function hideNodeWithoutRemoving(node) {
  if (!node || node.style.display === "none") return;
  node.style.display = "none";
  if (!hiddenNodes.includes(node)) {
    hiddenNodes.push(node);
  }
}

function syncMount() {
  const route = parseActiveGeoAwareRoute();
  if (!route) {
    if (mountedElement || hiddenNodes.length > 0) {
      unmountAll();
    }
    return;
  }

  if (mountedMode && mountedMode !== route.mode) {
    unmountAll();
  }

  if (route.mode === "user") {
    const container = findActiveUserTabSection();
    if (!container) return;

    const form = container.querySelector("form.keycloak__form");
    if (form) {
      hideNodeWithoutRemoving(form);
    }

    if (!mountedElement || mountedElement.parentNode !== container) {
      if (mountedElement && mountedElement.parentNode) {
        mountedElement.parentNode.removeChild(mountedElement);
      }
      mountedElement = document.createElement("geoaware-user-logins");
      mountedMode = "user";
      container.appendChild(mountedElement);
    }

    mountedElement.configure({
      realm: route.realm,
      userId: route.userId,
      adminBaseUrl: ADMIN_BASE_URL,
      getAccessToken: defaultGetAccessToken,
    });
    return;
  }

  if (route.mode === "realm") {
    const container = findActiveRealmPageSection();
    if (!container) return;

    container.classList.add("ga-realm-host");
    realmHostSection = container;

    // Hide the empty Declarative UI PageList table/empty-state siblings while preserving ViewHeader
    for (const child of Array.from(container.children)) {
      if (child === mountedElement) continue;
      if (child.querySelector && child.querySelector('[data-testid="view-header"]')) continue;
      hideNodeWithoutRemoving(child);
    }

    if (!mountedElement || mountedElement.parentNode !== container) {
      if (mountedElement && mountedElement.parentNode) {
        mountedElement.parentNode.removeChild(mountedElement);
      }
      mountedElement = document.createElement("geoaware-realm-logins");
      mountedMode = "realm";
      container.appendChild(mountedElement);
    }

    mountedElement.configure({
      realm: route.realm,
      adminBaseUrl: ADMIN_BASE_URL,
      getAccessToken: defaultGetAccessToken,
    });
  }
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
  if (parseActiveGeoAwareRoute()) {
    scheduleSync();
  } else if (mountedElement || hiddenNodes.length > 0) {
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
