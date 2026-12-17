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
    .ga-tabs-wrap {
      padding: 0 1rem;
      border-bottom: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
    }
    .ga-tabs-list {
      display: flex;
      flex-direction: row;
      flex-wrap: nowrap;
      align-items: stretch;
      list-style: none;
      margin: 0;
      padding: 0;
      gap: 0;
    }
    .ga-tabs-item {
      display: flex;
      list-style: none;
      margin: 0;
      padding: 0;
    }
    .ga-tabs-link {
      position: relative;
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.6rem 1rem;
      margin: 0 0 -1px 0;
      background: transparent;
      border: 0;
      border-bottom: 3px solid transparent;
      color: var(--pf-v5-global--Color--200, #6a6e73);
      font-family: inherit;
      font-size: var(--pf-v5-global--FontSize--md, 1rem);
      font-weight: 400;
      line-height: 1.5;
      white-space: nowrap;
      cursor: pointer;
    }
    .ga-tabs-link:hover {
      color: var(--pf-v5-global--Color--100, #151515);
      border-bottom-color: var(--pf-v5-global--BorderColor--200, #8a8d90);
    }
    .ga-tabs-link:focus-visible {
      outline: 2px solid var(--pf-v5-global--primary-color--100, #06c);
      outline-offset: -2px;
    }
    .ga-tabs-item.ga-tab-current .ga-tabs-link {
      color: var(--pf-v5-global--primary-color--100, #06c);
      border-bottom-color: var(--pf-v5-global--primary-color--100, #06c);
      font-weight: 500;
    }
    .ga-badge-shared {
      background: #e5f5f4;
      color: #005f60;
      border: 1px solid #009596;
      cursor: pointer;
    }
    .ga-badge-shared:hover {
      background: #ccebe9;
    }
    .pf-v5-theme-dark .ga-badge-shared {
      background: #003737;
      color: #73c5c5;
      border-color: #009596;
    }
    .pf-v5-theme-dark .ga-badge-shared:hover {
      background: #004d4e;
    }
    .ga-badge-campus {
      background: #eef7ed;
      color: #1e4f18;
      border: 1px solid #3e8635;
    }
    .pf-v5-theme-dark .ga-badge-campus {
      background: #173814;
      color: #95d58e;
      border-color: #3e8635;
    }
    .ga-badge-external {
      background: #fdf2e9;
      color: #8a3d00;
      border: 1px solid #ec7a08;
    }
    .pf-v5-theme-dark .ga-badge-external {
      background: #472100;
      color: #f4b678;
      border-color: #ec7a08;
    }
    .ga-badge-ignored {
      background: #eceeef;
      color: #55595c;
      border: 1px solid #b8bbbe;
      font-weight: 500;
    }
    .pf-v5-theme-dark .ga-badge-ignored {
      background: #2c2f33;
      color: #a3a7ab;
      border-color: #6a6e73;
    }
    .ga-quick-pill.ga-active-shared {
      background: #009596;
      border-color: #009596;
      color: #fff;
      font-weight: 600;
    }
    .ga-preview-users {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.25rem 0.45rem;
      font-size: 0.85rem;
    }
    .ga-preview-more-btn {
      background: none;
      border: none;
      padding: 0;
      color: var(--pf-v5-global--primary-color--100, #06c);
      cursor: pointer;
      font-size: 0.82rem;
    }
    .ga-preview-more-btn:hover {
      text-decoration: underline;
    }
    .ga-shared-users-box {
      padding: 0.75rem 1.25rem 1rem;
      background: var(--pf-v5-global--BackgroundColor--200, #f5f5f5);
      border-left: 4px solid #009596;
    }
    .ga-shared-users-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.5rem 1rem;
      margin-bottom: 0.65rem;
    }
    .ga-shared-table-wrap {
      overflow-x: auto;
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      border: 1px solid var(--pf-v5-global--BorderColor--100, #d2d2d2);
    }
    .ga-shared-search-form {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
    }
    .ga-shared-search-input {
      width: 240px;
      padding: 0.3rem 0.55rem;
      border: 1px solid var(--pf-v5-global--BorderColor--100, #8a8d90);
      background: var(--pf-v5-global--BackgroundColor--100, #fff);
      color: inherit;
      border-radius: 3px;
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
  SHARED_DEVICE: "Shared device",
  PRE_MFA_ATTEMPT: "Pre-MFA attempt",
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

function formatRiskBadge(flagName, includeShared = false) {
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
    case "SHARED_DEVICE":
      if (!includeShared) return null;
      return h("span", {
        className: "ga-badge ga-badge-shared",
        style: "cursor: default;",
        title: "Browser used by multiple distinct people",
      }, "Shared device");
    case "PRE_MFA_ATTEMPT":
      return h("span", {
        className: "ga-badge ga-badge-warning",
        title: "Pre-MFA attempt — password verified, but MFA/login did not complete",
      }, "Pre-MFA attempt");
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
    this._activeTab = "logins"; // "logins" | "shared-devices" (realm mode only)
    this._sharedDevices = [];
    this._sharedTotal = null;
    this._sharedHasMore = false;
    this._sharedFirst = 0;
    this._sharedLoaded = false;
    this._sharedLoading = false;
    this._sharedError = null;
    this._sharedMinUsers = 2;
    this._sharedMinUsersTouched = false;
    this._sharedPersonAttribute = null;
    this._sharedScope = "all"; // "all" | "campus" | "external"
    this._sharedSort = "users"; // "users" | "lastSeen" | "logins"
    this._sharedDeviceId = "";
    this._sharedSearch = "";
    this._sharedDraftSearch = "";
    this._sharedExpandedIds = new Set();
    this._sharedUsersCache = new Map();
    this._appliedRouteKey = "";
    this._filters = this._emptyFilters();
    this._draftFilters = { ...this._filters };
    this._requestSeq = 0;
    this._summarySeq = 0;
    this._federationsSeq = 0;
    this._sharedSeq = 0;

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
          this._sharedFirst = 0;
          this._expandedIds.clear();
          this._sharedExpandedIds.clear();
          if (this.isConnected && this._isReady()) {
            if (this._mode === "realm" && this._activeTab === "shared-devices") {
              this._fetchSharedDevices();
            } else {
              this._fetchLogins();
            }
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

  configure({ realm, userId, adminBaseUrl, getAccessToken, tab, deviceId }) {
    const nextRealm = realm || "";
    const nextUserId = this._mode === "user" ? (userId || "") : "";
    const changed = nextRealm !== this._realm || nextUserId !== this._userId;
    const routeTab = this._mode === "realm" && tab === "shared-devices" ? "shared-devices" : (this._mode === "realm" && tab === "logins" ? "logins" : "");
    const routeDeviceId = this._mode === "realm" && deviceId ? String(deviceId).trim() : "";
    const routeKey = `${nextRealm}|${routeTab}|${routeDeviceId}`;
    const routeIntentChanged = this._mode === "realm" && Boolean(routeTab || routeDeviceId) && routeKey !== this._appliedRouteKey;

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
      this._activeTab = routeTab || "logins";
      this._sharedDevices = [];
      this._sharedTotal = null;
      this._sharedHasMore = false;
      this._sharedFirst = 0;
      this._sharedLoaded = false;
      this._sharedError = null;
      this._sharedDeviceId = routeTab === "shared-devices" ? routeDeviceId : "";
      this._sharedSearch = "";
      this._sharedDraftSearch = "";
      this._sharedScope = "all";
      this._sharedExpandedIds.clear();
      this._sharedUsersCache.clear();
      this._appliedRouteKey = routeKey;

      if (this._mode === "user") {
        this._fetchLogins();
        this._fetchSummary();
      } else if (this._mode === "realm") {
        this._fetchFederations();
        if (this._activeTab === "shared-devices") {
          this._fetchSharedDevices(Boolean(this._sharedDeviceId));
        } else {
          this._fetchLogins();
        }
      }
      return;
    }

    if (routeIntentChanged && this.isConnected && this._isReady()) {
      this._appliedRouteKey = routeKey;
      if (routeTab === "shared-devices" || routeDeviceId) {
        this._openSharedDevicesTab(routeDeviceId);
      } else if (routeTab === "logins") {
        this._switchTab("logins");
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

  _switchTab(tab) {
    if (this._mode !== "realm" || this._activeTab === tab) return;
    this._activeTab = tab;
    this._dropdownOpen = false;
    if (tab === "shared-devices") {
      if (!this._sharedLoaded) {
        this._fetchSharedDevices(Boolean(this._sharedDeviceId));
      } else {
        this._render();
      }
    } else {
      if (this._items.length === 0 && !this._loading && !this._error) {
        this._fetchLogins();
      } else {
        this._render();
      }
    }
  }

  _openSharedDevicesTab(deviceId = "") {
    if (this._mode !== "realm") return;
    const normalizedId = deviceId ? String(deviceId).trim() : "";
    this._activeTab = "shared-devices";
    this._dropdownOpen = false;
    this._sharedDeviceId = normalizedId;
    this._sharedFirst = 0;
    this._sharedExpandedIds.clear();
    if (normalizedId) {
      this._sharedScope = "all";
      this._sharedSearch = "";
      this._sharedDraftSearch = "";
    }
    this._fetchSharedDevices(Boolean(normalizedId));
  }

  _jumpToSharedDevice(deviceId) {
    if (!deviceId) return;
    const normalizedId = String(deviceId).trim();
    if (this._mode === "realm") {
      this._openSharedDevicesTab(normalizedId);
      return;
    }
    const targetHref = this._buildRealmSharedDeviceHref(normalizedId);
    if (targetHref.startsWith("#")) {
      window.location.hash = targetHref;
    } else {
      window.location.assign(targetHref);
    }
  }

  async _fetchSharedDevices(autoExpandSingle = false) {
    if (this._mode !== "realm" || !this._realm) return;
    const seq = ++this._sharedSeq;
    this._sharedLoading = true;
    this._sharedError = null;
    this._render();

    try {
      const params = new URLSearchParams();
      if (this._sharedMinUsersTouched) {
        params.set("minUsers", String(this._sharedMinUsers));
      }
      if (this._sharedScope && this._sharedScope !== "all") {
        params.set("scope", this._sharedScope);
      }
      if (this._sharedSort) {
        params.set("sort", this._sharedSort);
      }
      if (this._sharedDeviceId) {
        params.set("deviceId", this._sharedDeviceId);
      }
      if (this._sharedSearch) {
        params.set("search", this._sharedSearch);
      }
      params.set("first", String(this._sharedFirst));
      params.set("max", String(this._max));

      const url = `${this._adminBaseUrl}/admin/realms/${encodeURIComponent(this._realm)}/geoaware/shared-devices?${params.toString()}`;
      const response = await this._authFetch(url, "application/json");
      if (seq !== this._sharedSeq) return;
      if (!response.ok) {
        throw new Error(`Failed to load shared devices (${response.status})`);
      }
      const data = await response.json();
      if (Array.isArray(data)) {
        this._sharedDevices = data;
        this._sharedTotal = data.length;
        this._sharedHasMore = false;
      } else {
        this._sharedDevices = Array.isArray(data.items) ? data.items : [];
        this._sharedTotal = typeof data.total === "number" ? data.total : null;
        this._sharedHasMore = Boolean(data.hasMore);
        if (!this._sharedMinUsersTouched && typeof data.defaultMinUsers === "number" && data.defaultMinUsers >= 2) {
          this._sharedMinUsers = data.defaultMinUsers;
        }
        this._sharedPersonAttribute = data.personAttribute || null;
      }
      this._sharedLoaded = true;

      if (autoExpandSingle && this._sharedDevices.length === 1 && this._sharedDevices[0].deviceId) {
        const targetId = this._sharedDevices[0].deviceId;
        this._sharedExpandedIds.add(targetId);
        this._fetchSharedDeviceUsers(targetId, true);
      } else {
        for (const dev of this._sharedDevices) {
          if (dev.deviceId && this._sharedExpandedIds.has(dev.deviceId) && !this._sharedUsersCache.has(dev.deviceId)) {
            this._fetchSharedDeviceUsers(dev.deviceId, true);
          }
        }
      }
    } catch (err) {
      if (seq !== this._sharedSeq) return;
      this._sharedError = err?.message || "Failed to load shared devices.";
      this._sharedDevices = [];
      this._sharedTotal = 0;
      this._sharedHasMore = false;
    } finally {
      if (seq === this._sharedSeq) {
        this._sharedLoading = false;
        this._render();
      }
    }
  }

  async _fetchSharedDeviceUsers(deviceId, forceReload = false) {
    if (this._mode !== "realm" || !this._realm || !deviceId) return;
    if (!forceReload && this._sharedUsersCache.has(deviceId)) return;

    this._sharedUsersCache.set(deviceId, { status: "loading", users: [], error: null });
    this._render();

    try {
      const url = `${this._adminBaseUrl}/admin/realms/${encodeURIComponent(this._realm)}/geoaware/shared-devices/${encodeURIComponent(deviceId)}/users`;
      const response = await this._authFetch(url, "application/json");
      if (!response.ok) {
        throw new Error(`Failed to load device users (${response.status})`);
      }
      const users = await response.json();
      this._sharedUsersCache.set(deviceId, {
        status: "loaded",
        users: Array.isArray(users) ? users : [],
        error: null,
      });
    } catch (err) {
      this._sharedUsersCache.set(deviceId, {
        status: "error",
        users: [],
        error: err?.message || "Failed to load users for this device.",
      });
    }

    if (this._sharedExpandedIds.has(deviceId)) {
      this._render();
    }
  }

  _toggleSharedExpand(deviceId) {
    if (!deviceId) return;
    if (this._sharedExpandedIds.has(deviceId)) {
      this._sharedExpandedIds.delete(deviceId);
      this._render();
      return;
    }
    this._sharedExpandedIds.add(deviceId);
    if (!this._sharedUsersCache.has(deviceId)) {
      this._fetchSharedDeviceUsers(deviceId);
    } else {
      this._render();
    }
  }

  _viewLoginsForDevice(deviceId) {
    if (!deviceId) return;
    if (this._mode === "realm") {
      this._activeTab = "logins";
    }
    const nextFilters = this._emptyFilters();
    nextFilters.deviceId = String(deviceId);
    this._filters = nextFilters;
    this._draftFilters = { ...nextFilters };
    this._first = 0;
    this._dropdownOpen = false;
    this._expandedIds.clear();
    this._fetchLogins();
  }

  _setSharedScope(scope) {
    if (this._sharedScope === scope) return;
    this._sharedScope = scope;
    this._sharedFirst = 0;
    this._sharedExpandedIds.clear();
    this._fetchSharedDevices();
  }

  _applySharedSearch(e) {
    if (e) e.preventDefault();
    this._sharedSearch = (this._sharedDraftSearch || "").trim();
    this._sharedFirst = 0;
    this._sharedExpandedIds.clear();
    this._fetchSharedDevices();
  }

  _clearSharedFilters() {
    this._sharedDeviceId = "";
    this._sharedSearch = "";
    this._sharedDraftSearch = "";
    this._sharedScope = "all";
    this._sharedFirst = 0;
    this._sharedExpandedIds.clear();
    this._fetchSharedDevices();
  }

  _setSharedPage(newFirst) {
    this._sharedFirst = Math.max(0, newFirst);
    this._sharedExpandedIds.clear();
    this._fetchSharedDevices();
  }

  _setSharedPageSize(newMax) {
    this._max = newMax;
    writeStoredPageSize(newMax);
    this._first = 0;
    this._sharedFirst = 0;
    this._expandedIds.clear();
    this._sharedExpandedIds.clear();
    this._fetchSharedDevices();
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

      for (const item of this._items) {
        if (item && item.id != null && this._expandedIds.has(item.id) && !this._eventsCache.has(item.id)) {
          this._fetchMatchingKeycloakEvents(item);
        }
      }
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
      const isPreMfa = Array.isArray(item.riskFlagNames) && item.riskFlagNames.includes("PRE_MFA_ATTEMPT");
      const params = new URLSearchParams();
      params.set("type", isPreMfa ? "LOGIN_ERROR" : "LOGIN");
      params.set("user", targetUserId);
      params.set("max", "10");
      params.set("direction", "desc");
      if (item.ipAddress) {
        params.set("ipAddress", item.ipAddress);
      }
      if (typeof item.timestamp === "number" && item.timestamp > 0) {
        if (isPreMfa) {
          params.set("dateFrom", String(Math.max(0, item.timestamp - 5000)));
          params.set("dateTo", String(item.timestamp + 300000));
        } else {
          params.set("dateFrom", String(Math.max(0, item.timestamp - KC_EVENT_MATCH_WINDOW_MS)));
          params.set("dateTo", String(item.timestamp + KC_EVENT_MATCH_WINDOW_MS));
        }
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

  _buildRealmSharedDeviceHref(deviceId) {
    const params = new URLSearchParams();
    params.set("tab", "shared-devices");
    if (deviceId) {
      params.set("deviceId", deviceId);
    }
    return this._buildHashHref(`/${encodeURIComponent(this._realm)}/page-section/geoaware?${params.toString()}`);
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

    const isPreMfa = Array.isArray(item.riskFlagNames) && item.riskFlagNames.includes("PRE_MFA_ATTEMPT");
    const header = h("div", { className: "ga-kc-events-header" },
      h("span", {}, isPreMfa ? "Matching Keycloak LOGIN_ERROR event(s)" : "Matching Keycloak LOGIN event(s)"),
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
        h("div", { className: "ga-muted" },
          isPreMfa
            ? "No matching Keycloak LOGIN_ERROR event found (-5s / +5m window — user likely abandoned the MFA prompt or events expired)."
            : "No matching Keycloak LOGIN event found (±3s window — events may have expired or been cleared)."
        )
      );
    }

    const cards = entry.events.map((ev) => {
      const evTime = ev.time ? DATE_FORMATTER.format(new Date(ev.time)) : "—";
      const detailsEntries = ev.details && typeof ev.details === "object" ? Object.entries(ev.details) : [];
      return h("div", { className: "ga-kc-event-card" },
        h("div", { className: "ga-kc-event-meta" },
          ev.error ? h("span", {}, h("strong", {}, "Error: "), h("span", { className: "ga-badge ga-badge-danger" }, ev.error)) : null,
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
        : null,
      s.sharedDeviceCount > 0
        ? h("button", {
            type: "button",
            className: "ga-badge ga-badge-shared",
            style: "cursor: pointer;",
            title: "Filter logins from shared browsers",
            onClick: () => this._setQuickFilter("riskFlag", "SHARED_DEVICE"),
          }, `${s.sharedDeviceCount} Shared device`)
        : null,
      s.preMfaAttemptCount > 0
        ? h("button", {
            type: "button",
            className: "ga-badge ga-badge-warning",
            style: "cursor: pointer;",
            title: "Filter pre-MFA attempts (password verified, MFA/login not completed)",
            onClick: () => this._setQuickFilter("riskFlag", "PRE_MFA_ATTEMPT"),
          }, `${s.preMfaAttemptCount} Pre-MFA attempt${s.preMfaAttemptCount === 1 ? "" : "s"}`)
        : null
    );
  }

  _renderRealmTabs() {
    if (this._mode !== "realm") return null;
    const isLogins = this._activeTab !== "shared-devices";
    const isShared = this._activeTab === "shared-devices";

    return h("div", { className: "ga-tabs-wrap" },
      h("div", { className: "ga-tabs", role: "region", "aria-label": "GeoAware views" },
        h("ul", { className: "ga-tabs-list", role: "tablist" },
          h("li", { className: `ga-tabs-item${isLogins ? " ga-tab-current" : ""}`, role: "presentation" },
            h("button", {
              type: "button",
              role: "tab",
              className: "ga-tabs-link",
              "aria-selected": String(isLogins),
              onClick: () => this._switchTab("logins"),
            }, "Logins")
          ),
          h("li", { className: `ga-tabs-item${isShared ? " ga-tab-current" : ""}`, role: "presentation" },
            h("button", {
              type: "button",
              role: "tab",
              className: "ga-tabs-link",
              "aria-selected": String(isShared),
              onClick: () => this._switchTab("shared-devices"),
            }, "Shared devices")
          )
        )
      )
    );
  }

  _renderQuickTriageBar() {
    const isImpossible = this._filters.riskFlag === "IMPOSSIBLE_TRAVEL";
    const isEmail = this._filters.emailSent === "true";
    const isNonAt = this._filters.excludeCountryCode.toUpperCase() === "AT";
    const isVpn = this._filters.riskFlag === "VPN";
    const isHosting = this._filters.riskFlag === "HOSTING";
    const isShared = this._filters.riskFlag === "SHARED_DEVICE";
    const isPreMfa = this._filters.riskFlag === "PRE_MFA_ATTEMPT";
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
        className: `ga-quick-pill${isShared ? " ga-active-shared" : ""}`,
        title: "Filter logins from browsers shared by multiple distinct people",
        onClick: () => this._setQuickFilter("riskFlag", "SHARED_DEVICE"),
      }, "Shared device"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isPreMfa ? " ga-active-warning" : ""}`,
        title: "Filter pre-MFA attempts (password verified, login blocked or abandoned before MFA completed)",
        onClick: () => this._setQuickFilter("riskFlag", "PRE_MFA_ATTEMPT"),
      }, "Pre-MFA attempt"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${isAnyRisk ? " ga-active" : ""}`,
        title: "Impossible travel, VPN, Hosting / VPS, or Relay",
        onClick: () => this._setQuickFilter("riskFlag", "ANY"),
      }, "Any risk flag")
    );
  }

  _renderSharedPagination() {
    const hasExactTotal = typeof this._sharedTotal === "number";
    const count = this._sharedDevices.length;
    const start = count === 0 ? 0 : this._sharedFirst + 1;
    const end = count === 0 ? 0 : this._sharedFirst + count;
    const hasPrev = this._sharedFirst > 0;
    const hasNext = hasExactTotal ? (this._sharedFirst + this._max < this._sharedTotal) : this._sharedHasMore;
    const lastPageFirst = hasExactTotal && this._sharedTotal > 0
      ? Math.floor((this._sharedTotal - 1) / this._max) * this._max
      : 0;
    const rangeLabel = hasExactTotal
      ? `${start} - ${Math.min(this._sharedFirst + this._max, this._sharedTotal)} of ${this._sharedTotal}`
      : (count === 0 ? "0 devices" : `${start} - ${end}${hasNext ? "+" : ""}`);

    return h("div", { className: "ga-pagination" },
      h("span", {}, rangeLabel),
      h("select", {
        className: "ga-select",
        "aria-label": "Shared devices per page",
        onChange: (e) => this._setSharedPageSize(Number(e.target.value)),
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
        disabled: !hasPrev || this._sharedLoading,
        onClick: () => this._setSharedPage(0),
      }, "«"),
      h("button", {
        type: "button",
        className: "pf-v5-c-button pf-m-plain",
        title: "Previous page",
        "aria-label": "Previous page",
        disabled: !hasPrev || this._sharedLoading,
        onClick: () => this._setSharedPage(this._sharedFirst - this._max),
      }, "‹"),
      h("button", {
        type: "button",
        className: "pf-v5-c-button pf-m-plain",
        title: "Next page",
        "aria-label": "Next page",
        disabled: !hasNext || this._sharedLoading,
        onClick: () => this._setSharedPage(this._sharedFirst + this._max),
      }, "›"),
      hasExactTotal
        ? h("button", {
            type: "button",
            className: "pf-v5-c-button pf-m-plain",
            title: "Last page",
            "aria-label": "Last page",
            disabled: !hasNext || this._sharedLoading,
            onClick: () => this._setSharedPage(lastPageFirst),
          }, "»")
        : null
    );
  }

  _renderSharedDeviceUsersDetail(dev) {
    const entry = this._sharedUsersCache.get(dev.deviceId);
    const header = h("div", { className: "ga-shared-users-header" },
      h("div", {},
        h("strong", {}, "Accounts on browser "),
        h("span", { className: "ga-mono" }, dev.deviceId),
        this._sharedPersonAttribute
          ? h("span", { className: "ga-muted", style: "margin-left: 0.5rem;" },
              `(deduplicated by ${this._sharedPersonAttribute})`)
          : null
      ),
      h("div", { style: "display: inline-flex; gap: 0.5rem; align-items: center;" },
        h("button", {
          type: "button",
          className: "pf-v5-c-button pf-m-secondary pf-m-small",
          onClick: () => this._fetchSharedDeviceUsers(dev.deviceId, true),
        }, "Refresh users"),
        h("button", {
          type: "button",
          className: "pf-v5-c-button pf-m-primary pf-m-small",
          onClick: () => this._viewLoginsForDevice(dev.deviceId),
        }, "View all logins →")
      )
    );

    if (!entry || entry.status === "loading") {
      return h("div", { className: "ga-shared-users-box" },
        header,
        h("div", { className: "ga-muted" }, "Loading accounts for this browser…")
      );
    }
    if (entry.status === "error") {
      return h("div", { className: "ga-shared-users-box" },
        header,
        h("div", { className: "pf-v5-c-alert pf-m-danger pf-m-inline", role: "alert" },
          h("div", { className: "pf-v5-c-alert__title" }, entry.error)
        )
      );
    }
    if (entry.users.length === 0) {
      return h("div", { className: "ga-shared-users-box" },
        header,
        h("div", { className: "ga-muted" }, "No accounts found for this browser in this realm.")
      );
    }

    const showPersonCol = entry.users.some((u) => Boolean(u.personId));
    const personCounts = new Map();
    for (const u of entry.users) {
      if (u.personId && !u.ignored) {
        personCounts.set(u.personId, (personCounts.get(u.personId) || 0) + 1);
      }
    }

    const userRows = entry.users.map((u) => {
      const firstSeenText = u.firstSeen ? DATE_FORMATTER.format(new Date(u.firstSeen)) : "—";
      const lastSeenText = u.lastSeen ? DATE_FORMATTER.format(new Date(u.lastSeen)) : "—";
      const countryText = u.lastCountry && u.lastCountryCode
        ? `${u.lastCountry} (${u.lastCountryCode})`
        : (u.lastCountry || u.lastCountryCode || (isPrivateIpAddress(u.lastIpAddress) ? "Private" : "—"));
      const flagBadges = (Array.isArray(u.riskFlagNames) ? u.riskFlagNames : [])
        .map((fn) => formatRiskBadge(fn, false))
        .filter(Boolean);
      if (u.emailSentCount > 0) {
        flagBadges.push(h("span", {
          className: "ga-badge ga-badge-warning",
          title: `${u.emailSentCount} alert email(s) sent on this device`,
        }, `${u.emailSentCount} email${u.emailSentCount === 1 ? "" : "s"}`));
      }

      return h("tr", { className: "pf-v5-c-table__tr", style: u.ignored ? "opacity: 0.72;" : null },
        h("td", { className: "pf-v5-c-table__td" },
          h("a", {
            href: this._buildUserGeoAwareHref(u.userId),
            className: "ga-user-link",
            title: `Open ${u.username || u.userId}'s GeoAware tab`,
          }, u.username || u.userId),
          u.ignored
            ? h("span", {
                className: "ga-badge ga-badge-ignored",
                style: "margin-left: 0.4rem;",
                title: "Excluded from shared-device counting by ignored federation or attribute policy",
              }, "Ignored")
            : null
        ),
        h("td", { className: "pf-v5-c-table__td" }, u.federationName || "—"),
        showPersonCol
          ? h("td", { className: "pf-v5-c-table__td ga-mono" },
              u.personId
                ? h("span", {},
                    u.personId,
                    (personCounts.get(u.personId) || 0) > 1
                      ? h("span", {
                          className: "ga-muted",
                          style: "margin-left: 0.35rem; font-family: inherit;",
                          title: "Multiple accounts on this browser belong to the same person",
                        }, "(same person)")
                      : null
                  )
                : h("span", { className: "ga-muted" }, "—")
            )
          : null,
        h("td", { className: "pf-v5-c-table__td" }, String(u.loginCount)),
        h("td", { className: "pf-v5-c-table__td" }, firstSeenText),
        h("td", { className: "pf-v5-c-table__td" }, lastSeenText),
        h("td", { className: "pf-v5-c-table__td" },
          h("span", { className: "ga-mono" }, u.lastIpAddress || "—"),
          countryText !== "—" ? h("span", { className: "ga-muted" }, ` · ${countryText}`) : null
        ),
        h("td", { className: "pf-v5-c-table__td" },
          flagBadges.length > 0
            ? h("span", { className: "ga-badges", style: "margin-left: 0;" }, ...flagBadges)
            : h("span", { className: "ga-muted" }, "None")
        )
      );
    });

    return h("div", { className: "ga-shared-users-box" },
      header,
      h("div", { className: "ga-shared-table-wrap" },
        h("table", { className: "pf-v5-c-table pf-m-grid-md pf-m-compact", role: "grid", "aria-label": "Users on shared browser" },
          h("thead", { className: "pf-v5-c-table__thead" },
            h("tr", { className: "pf-v5-c-table__tr" },
              h("th", { className: "pf-v5-c-table__th", scope: "col" }, "User"),
              h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Federation"),
              showPersonCol ? h("th", { className: "pf-v5-c-table__th", scope: "col" }, this._sharedPersonAttribute || "Person ID") : null,
              h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Logins"),
              h("th", { className: "pf-v5-c-table__th", scope: "col" }, "First seen"),
              h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Last seen"),
              h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Last IP / Country"),
              h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Flags & Alerts")
            )
          ),
          h("tbody", { className: "pf-v5-c-table__tbody" }, ...userRows)
        )
      )
    );
  }

  _renderSharedDevicesTab() {
    const personUnit = this._sharedPersonAttribute ? "people" : "users";
    const personUnitSingular = this._sharedPersonAttribute ? "person" : "user";

    const scopeBar = h("div", { className: "ga-quick-bar" },
      h("span", { className: "ga-muted" }, "Network scope:"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${this._sharedScope === "all" ? " ga-active" : ""}`,
        onClick: () => this._setSharedScope("all"),
      }, "All"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${this._sharedScope === "campus" ? " ga-active" : ""}`,
        title: "Last seen on trusted campus, private, or institutional VPN networks",
        onClick: () => this._setSharedScope("campus"),
      }, "On-campus / VPN"),
      h("button", {
        type: "button",
        className: `ga-quick-pill${this._sharedScope === "external" ? " ga-active-warning" : ""}`,
        title: "Last seen on external (non-campus, non-VPN) networks",
        onClick: () => this._setSharedScope("external"),
      }, "External")
    );

    const minUserSelect = h("select", {
      className: "ga-select",
      "aria-label": `Minimum distinct ${personUnit}`,
      disabled: this._sharedLoading || Boolean(this._sharedDeviceId),
      onChange: (e) => {
        this._sharedMinUsers = Number(e.target.value) || 2;
        this._sharedMinUsersTouched = true;
        this._sharedFirst = 0;
        this._sharedExpandedIds.clear();
        this._fetchSharedDevices();
      },
    }, ...[2, 3, 5, 10].map((n) => {
      const opt = h("option", { value: String(n) }, `≥ ${n} ${personUnit}`);
      if (this._sharedMinUsers === n) opt.selected = true;
      return opt;
    }));

    const sortSelect = h("select", {
      className: "ga-select",
      "aria-label": "Sort shared devices",
      disabled: this._sharedLoading,
      onChange: (e) => {
        this._sharedSort = e.target.value || "users";
        this._sharedFirst = 0;
        this._sharedExpandedIds.clear();
        this._fetchSharedDevices();
      },
    }, ...[
      ["users", `Sort: Most ${personUnit}`],
      ["lastSeen", "Sort: Last seen"],
      ["logins", "Sort: Most logins"],
    ].map(([val, label]) => {
      const opt = h("option", { value: val }, label);
      if (this._sharedSort === val) opt.selected = true;
      return opt;
    }));

    const searchForm = h("form", {
      className: "ga-shared-search-form",
      onSubmit: (e) => this._applySharedSearch(e),
    },
      h("input", {
        type: "text",
        className: "ga-shared-search-input",
        placeholder: "Search user, IP, ASN, or device ID",
        value: this._sharedDraftSearch,
        onInput: (e) => { this._sharedDraftSearch = e.target.value; },
      }),
      h("button", {
        type: "submit",
        className: "pf-v5-c-button pf-m-secondary",
        disabled: this._sharedLoading,
      }, "Search")
    );

    const toolbar = h("div", { className: "ga-toolbar-row" },
      h("div", { className: "ga-toolbar-left" },
        searchForm,
        minUserSelect,
        sortSelect,
        h("button", {
          type: "button",
          className: "pf-v5-c-button pf-m-secondary",
          disabled: this._sharedLoading,
          onClick: () => {
            this._sharedUsersCache.clear();
            this._fetchSharedDevices();
          },
        }, "Refresh")
      ),
      h("div", { className: "ga-toolbar-right" }, this._renderSharedPagination())
    );

    const activeSharedChips = [];
    if (this._sharedDeviceId) {
      activeSharedChips.push(["Device ID", this._sharedDeviceId, () => {
        this._sharedDeviceId = "";
        this._sharedFirst = 0;
        this._sharedExpandedIds.clear();
        this._fetchSharedDevices();
      }]);
    }
    if (this._sharedScope !== "all") {
      activeSharedChips.push(["Scope", this._sharedScope === "campus" ? "On-campus / VPN" : "External", () => {
        this._setSharedScope("all");
      }]);
    }
    if (this._sharedSearch) {
      activeSharedChips.push(["Search", this._sharedSearch, () => {
        this._sharedSearch = "";
        this._sharedDraftSearch = "";
        this._sharedFirst = 0;
        this._fetchSharedDevices();
      }]);
    }

    const chipsRow = activeSharedChips.length > 0
      ? h("div", { className: "ga-chips-row" },
          ...activeSharedChips.map(([label, val, onRemove]) =>
            h("div", { className: "pf-v5-c-chip-group pf-m-category" },
              h("div", { className: "pf-v5-c-chip-group__main" },
                h("span", { className: "pf-v5-c-chip-group__label" }, label),
                h("ul", { className: "pf-v5-c-chip-group__list", role: "list" },
                  h("li", { className: "pf-v5-c-chip-group__list-item" },
                    h("div", { className: "pf-v5-c-chip" },
                      h("span", { className: "pf-v5-c-chip__text" }, val),
                      h("span", { className: "pf-v5-c-chip__actions" },
                        h("button", {
                          type: "button",
                          className: "pf-v5-c-button pf-m-plain",
                          "aria-label": `Remove ${label}`,
                          onClick: onRemove,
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
            onClick: () => this._clearSharedFilters(),
          }, "Clear all filters")
        )
      : null;

    let content;
    if (this._sharedLoading) {
      content = h("div", { className: "ga-center" },
        h("span", { className: "pf-v5-c-spinner pf-m-lg", role: "progressbar", "aria-label": "Loading shared devices" },
          h("span", { className: "pf-v5-c-spinner__clipper" }),
          h("span", { className: "pf-v5-c-spinner__lead-ball" }),
          h("span", { className: "pf-v5-c-spinner__tail-ball" })
        )
      );
    } else if (this._sharedError) {
      content = h("div", { className: "pf-v5-u-p-md" },
        h("div", { className: "pf-v5-c-alert pf-m-danger pf-m-inline", role: "alert" },
          h("h4", { className: "pf-v5-c-alert__title" }, "Could not load shared devices"),
          h("div", { className: "pf-v5-c-alert__description" }, this._sharedError)
        )
      );
    } else if (this._sharedDevices.length === 0) {
      const hasSharedFilters = activeSharedChips.length > 0;
      content = h("div", { className: "pf-v5-c-empty-state pf-m-sm" },
        h("div", { className: "pf-v5-c-empty-state__content" },
          h("h2", { className: "pf-v5-c-title pf-m-lg" }, "No matching shared devices"),
          h("div", { className: "pf-v5-c-empty-state__body" },
            hasSharedFilters
              ? "Try adjusting or clearing your shared-device filters."
              : `No browsers found with at least ${this._sharedMinUsers} distinct ${personUnit}.`
          ),
          h("div", { className: "pf-v5-c-empty-state__footer" },
            h("button", {
              type: "button",
              className: "pf-v5-c-button pf-m-primary",
              onClick: () => (hasSharedFilters ? this._clearSharedFilters() : this._fetchSharedDevices()),
            }, hasSharedFilters ? "Clear all filters" : "Refresh")
          )
        )
      );
    } else {
      const thead = h("thead", { className: "pf-v5-c-table__thead" },
        h("tr", { className: "pf-v5-c-table__tr" },
          h("th", { className: "pf-v5-c-table__th", scope: "col", style: "width: 40px;" }),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Device ID"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, this._sharedPersonAttribute ? "People" : "Users"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Accounts preview"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Logins"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Last seen"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Last IP & Scope"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Location / Network"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "Last Device"),
          h("th", { className: "pf-v5-c-table__th", scope: "col" }, "")
        )
      );

      const tbodies = this._sharedDevices.map((dev) => {
        const expanded = this._sharedExpandedIds.has(dev.deviceId);
        const lastSeenText = dev.lastSeen ? DATE_FORMATTER.format(new Date(dev.lastSeen)) : "—";
        const countryText = dev.lastCountry && dev.lastCountryCode
          ? `${dev.lastCountry} (${dev.lastCountryCode})`
          : (dev.lastCountry || dev.lastCountryCode || (isPrivateIpAddress(dev.lastIpAddress) ? "Private" : "—"));
        const netText = dev.lastAsName && dev.lastAsn
          ? `${dev.lastAsName} (${dev.lastAsn})`
          : (dev.lastAsName || dev.lastAsn || "—");
        const deviceText = dev.lastDeviceBrowser && dev.lastDeviceOs
          ? `${dev.lastDeviceBrowser} @ ${dev.lastDeviceOs}`
          : (dev.lastDeviceBrowser || dev.lastDeviceOs || "—");
        const preview = Array.isArray(dev.previewUsers) ? dev.previewUsers : [];
        const remaining = Math.max(0, (dev.distinctUserCount || 0) - preview.length);
        const scopeBadge = dev.onCampus
          ? h("span", {
              className: "ga-badge ga-badge-campus",
              style: "margin-left: 0.4rem;",
              title: dev.trustedVpn ? "Institutional VPN network" : "Trusted campus or private network",
            }, dev.trustedVpn ? "UniVPN" : "Campus")
          : h("span", {
              className: "ga-badge ga-badge-external",
              style: "margin-left: 0.4rem;",
              title: "External (non-campus, non-VPN) IP address",
            }, "External");

        const summaryRow = h("tr", { className: "pf-v5-c-table__tr" },
          h("td", { className: "pf-v5-c-table__td pf-v5-c-table__toggle" },
            h("button", {
              type: "button",
              className: "ga-expand-btn",
              "aria-expanded": String(expanded),
              "aria-label": expanded ? "Collapse users" : "Expand users",
              onClick: () => this._toggleSharedExpand(dev.deviceId),
            }, expanded ? "▾" : "▸")
          ),
          h("td", { className: "pf-v5-c-table__td ga-mono" },
            h("button", {
              type: "button",
              className: "ga-pivot-btn ga-mono",
              title: `Expand accounts on browser ${dev.deviceId}`,
              onClick: () => this._toggleSharedExpand(dev.deviceId),
            }, dev.deviceId || "—")
          ),
          h("td", { className: "pf-v5-c-table__td" },
            h("span", {
              className: "ga-badge ga-badge-shared",
              style: "cursor: pointer;",
              title: "Click to expand all accounts on this browser",
              onClick: () => this._toggleSharedExpand(dev.deviceId),
            }, `${dev.distinctUserCount} ${dev.distinctUserCount === 1 ? personUnitSingular : personUnit}`),
            dev.distinctAccountCount && dev.distinctAccountCount > dev.distinctUserCount
              ? h("div", { className: "ga-muted", style: "font-size: 0.78rem; margin-top: 0.15rem;" },
                  `${dev.distinctAccountCount} accounts`)
              : null
          ),
          h("td", { className: "pf-v5-c-table__td" },
            preview.length > 0
              ? h("div", { className: "ga-preview-users" },
                  ...preview.map((u, idx) =>
                    h("span", {},
                      h("a", {
                        href: this._buildUserGeoAwareHref(u.userId),
                        className: "ga-user-link",
                        title: `Open ${u.username || u.userId}'s GeoAware tab`,
                      }, u.username || u.userId),
                      u.accountCount > 1
                        ? h("span", { className: "ga-muted", title: `${u.accountCount} accounts for this person` }, ` (×${u.accountCount})`)
                        : null,
                      idx < preview.length - 1 ? ", " : ""
                    )
                  ),
                  remaining > 0
                    ? h("button", {
                        type: "button",
                        className: "ga-preview-more-btn",
                        onClick: () => this._toggleSharedExpand(dev.deviceId),
                      }, `+${remaining} more`)
                    : null
                )
              : h("span", { className: "ga-muted" }, "—")
          ),
          h("td", { className: "pf-v5-c-table__td" }, String(dev.loginCount)),
          h("td", { className: "pf-v5-c-table__td" }, lastSeenText),
          h("td", { className: "pf-v5-c-table__td" },
            h("span", { className: "ga-mono" }, dev.lastIpAddress || "—"),
            dev.lastIpAddress ? scopeBadge : null
          ),
          h("td", { className: "pf-v5-c-table__td" }, `${countryText} · ${netText}`),
          h("td", { className: "pf-v5-c-table__td" }, deviceText),
          h("td", { className: "pf-v5-c-table__td" },
            h("button", {
              type: "button",
              className: "pf-v5-c-button pf-m-secondary pf-m-small",
              onClick: () => this._viewLoginsForDevice(dev.deviceId),
            }, "View logins")
          )
        );

        const rows = [summaryRow];
        if (expanded) {
          rows.push(
            h("tr", { className: "pf-v5-c-table__tr pf-v5-c-table__expandable-row pf-m-expanded" },
              h("td", { className: "pf-v5-c-table__td", colspan: "10" },
                this._renderSharedDeviceUsersDetail(dev)
              )
            )
          );
        }
        return h("tbody", { className: `pf-v5-c-table__tbody${expanded ? " pf-m-expanded" : ""}` }, ...rows);
      });

      content = h("table", {
        className: "pf-v5-c-table pf-m-grid-md pf-m-compact",
        role: "grid",
        "aria-label": "Shared browsers",
      }, thead, ...tbodies);
    }

    return h("div", {},
      scopeBar,
      toolbar,
      chipsRow,
      content,
      this._sharedDevices.length > 0
        ? h("div", { className: "ga-pagination-bottom" }, this._renderSharedPagination())
        : null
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
          ["SHARED_DEVICE", "Shared device"],
          ["PRE_MFA_ATTEMPT", "Pre-MFA attempt"],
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
        const badge = formatRiskBadge(flagName, false);
        if (badge) badges.push(badge);
      }
      if (emailSent) {
        badges.push(h("span", {
          className: "ga-badge ga-badge-warning",
          title: "Unknown-location warning email was sent for this login",
        }, "Email sent"));
      }
      const isSharedRow = Boolean(item.sharedDevice || riskNames.includes("SHARED_DEVICE"));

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
          isStudo ? h("span", { className: "ga-badge", style: "margin-left: 0.4rem;" }, "Studo App") : null,
          isSharedRow && item.deviceId
            ? h("button", {
                type: "button",
                className: "ga-badge ga-badge-shared",
                style: "margin-left: 0.4rem;",
                title: item.deviceUserCount != null
                  ? `Shared browser (${item.deviceUserCount} distinct people/users in this realm) — open in Shared devices tab`
                  : "Shared browser — open in Shared devices tab",
                onClick: () => this._jumpToSharedDevice(item.deviceId),
              }, item.deviceUserCount != null ? `Shared (${item.deviceUserCount})` : "Shared")
            : null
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
              ...riskNames.map((fn) => formatRiskBadge(fn, true)).filter(Boolean))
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
          ? h("span", {},
              h("button", {
                type: "button",
                className: "ga-pivot-btn ga-mono",
                title: `Filter logins from browser ${item.deviceId}`,
                onClick: () => this._viewLoginsForDevice(item.deviceId),
              }, item.deviceId),
              isSharedRow
                ? h("button", {
                    type: "button",
                    className: "ga-badge ga-badge-shared",
                    style: "margin-left: 0.5rem;",
                    title: "Open in Shared devices tab to inspect all users on this browser",
                    onClick: () => this._jumpToSharedDevice(item.deviceId),
                  }, item.deviceUserCount != null ? `Shared (${item.deviceUserCount}) →` : "Shared →")
                : (item.deviceUserCount != null
                    ? h("span", { className: "ga-muted", style: "margin-left: 0.5rem;" },
                        `(${item.deviceUserCount} ${item.deviceUserCount === 1 ? "person" : "people"})`)
                    : null)
            )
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
    if (this._mode === "realm" && this._activeTab === "shared-devices") {
      const root = h("div", { className: "ga-root" },
        this._renderRealmTabs(),
        this._renderSharedDevicesTab()
      );
      this.appendChild(root);
      return;
    }

    const hasFilters = this._activeFilterEntries().length > 0;
    const root = h("div", { className: "ga-root" },
      this._renderRealmTabs(),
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
    const queryIdx = hash.indexOf("?");
    const rawQuery = queryIdx >= 0 ? hash.slice(queryIdx + 1) : (window.location.search || "").replace(/^\?/, "");
    const qs = new URLSearchParams(rawQuery);
    return {
      mode: "realm",
      realm: decodeURIComponent(realmMatch[1]),
      userId: "",
      tab: qs.get("tab") || "",
      deviceId: qs.get("deviceId") || "",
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
      tab: route.tab,
      deviceId: route.deviceId,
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
