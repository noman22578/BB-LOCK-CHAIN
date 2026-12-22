"use strict";

/*
 * BB LOCK CHAIN
 * Unified Security Gate v3.2.0-final
 *
 * Layer 1: Secure Environment
 * Layer 2: Cryptographic Integrity
 * Layer 3: Browser Privacy Audit & Runtime Network/Window Guards
 * Layer 4: Permission Audit & Best-Effort Media/Location Guards
 * Layer 5: Security Monitoring, Hardening Summary & Privacy Curtain
 *
 * TOR IS OPTIONAL.
 * VPN AND OTHER NETWORKS ARE NOT BLOCKED.
 *
 * IMPORTANT:
 * This browser script does not claim to detect Tor,
 * prevent screenshots, stop OS malware, or provide device-wide security.
 * Server security headers (CSP, HSTS, Permissions-Policy) and backend
 * protection must be configured separately.
 */

(() => {
  const APP_NAME = "BB LOCK CHAIN";
  const VERSION = "3.2.0-final";
  const GUARD_KEY = "__BB_LOCK_CHAIN_SECURITY_V3__";

  if (
    typeof window === "undefined" ||
    typeof document === "undefined"
  ) return;

  if (Object.prototype.hasOwnProperty.call(window, GUARD_KEY)) return;

  const root = document.documentElement;
  if (!root) return;

  const originalVisibility = root.style.visibility;

  const state = {
    initialized: false,
    locked: true,
    reasons: [],
    checks: [],
    guardsApplied: {
      location: false,
      media: false,
      fetch: false,
      xhr: false,
      beacon: false,
      websocket: false,
      eventsource: false,
      windowOpen: false,
      windowName: false
    },
    nonce: null,
    startedAt: Date.now()
  };

  let curtainEnabled = true;
  let lifecycleBound = false;

  function addCheck(layer, name, status, detail) {
    state.checks.push({
      layer,
      name,
      status,
      detail,
      timestamp: new Date().toISOString()
    });
  }

  function lock(reason) {
    state.locked = true;

    if (!state.reasons.includes(reason)) {
      state.reasons.push(reason);
    }
  }

  function unlock() {
    state.locked = false;
  }

  function createNonce() {
    if (
      !window.crypto ||
      typeof window.crypto.getRandomValues !== "function"
    ) {
      throw new Error("Secure random generator unavailable.");
    }

    const bytes = new Uint8Array(32);
    window.crypto.getRandomValues(bytes);

    return Array.from(bytes, byte =>
      byte.toString(16).padStart(2, "0")
    ).join("");
  }

  function verifyOrigin() {
    try {
      const protocol = location.protocol;
      const hostname = location.hostname;
      const origin = location.origin;

      if (!origin || origin === "null") return false;

      if (protocol === "https:") return true;

      const localDevelopment =
        hostname === "localhost" ||
        hostname === "127.0.0.1" ||
        hostname === "::1" ||
        hostname === "[::1]";

      return (
        protocol === "http:" &&
        localDevelopment
      );
    } catch {
      return false;
    }
  }

  function isSameOrigin(url, websocket = false) {
    try {
      const target = new URL(url, location.href);

      if (websocket) {
        const expectedProtocol =
          location.protocol === "https:" ? "wss:" : "ws:";

        return (
          target.protocol === expectedProtocol &&
          target.host === location.host
        );
      }

      return (
        target.protocol === location.protocol &&
        target.origin === location.origin
      );
    } catch {
      return false;
    }
  }

  function lockProperty(target, key, value) {
    const desc = Object.getOwnPropertyDescriptor(target, key);
    if (desc && desc.configurable === false) {
      return false;
    }
    Object.defineProperty(target, key, {
      configurable: false,
      writable: false,
      enumerable: desc ? desc.enumerable : true,
      value
    });
    return true;
  }

  // LAYER 1: SECURE ENVIRONMENT

  function verifyEnvironment() {
    const secureContext = window.isSecureContext === true;
    const originOK = verifyOrigin();
    const runtimeOK =
      typeof window === "object" &&
      typeof document === "object" &&
      typeof navigator === "object";
    const cryptoOK = Boolean(
      window.crypto &&
      window.crypto.subtle &&
      typeof window.crypto.subtle.digest === "function" &&
      typeof window.crypto.subtle.generateKey === "function"
    );

    addCheck("L1", "Secure Context", secureContext ? "OK" : "FAILED", "HTTPS secure browser context.");
    addCheck("L1", "Document Origin", originOK ? "OK" : "FAILED", "HTTPS or localhost development origin.");
    addCheck("L1", "Browser Runtime", runtimeOK ? "OK" : "FAILED", "Required browser interfaces.");
    addCheck("L1", "Web Crypto", cryptoOK ? "OK" : "FAILED", "Cryptographic API availability.");

    if (!secureContext) lock("Secure browser context unavailable.");
    if (!originOK) lock("Untrusted document origin.");
    if (!runtimeOK) lock("Required browser runtime unavailable.");
    if (!cryptoOK) lock("Web Crypto unavailable.");

    try {
      state.nonce = createNonce();
      addCheck("L1", "Secure Session Nonce", "OK", "Cryptographically secure temporary nonce created.");
    } catch {
      state.nonce = null;
      addCheck("L1", "Secure Session Nonce", "FAILED", "Secure random generation failed.");
      lock("Secure session nonce generation failed.");
    }
  }

  // LAYER 2: CRYPTOGRAPHIC SELF-TEST

  async function verifyCryptography() {
    if (!state.nonce || !window.crypto?.subtle) {
      lock("Cryptographic prerequisites failed.");
      addCheck("L2", "AES-GCM / SHA-256", "FAILED", "Cryptographic prerequisites unavailable.");
      return;
    }

    try {
      const key = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );

      const iv = crypto.getRandomValues(new Uint8Array(12));
      const originalText = "BB LOCK CHAIN SECURITY TEST";
      const data = new TextEncoder().encode(originalText);

      const encrypted = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        data
      );

      const decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        key,
        encrypted
      );

      const hash = await crypto.subtle.digest("SHA-256", data);

      const success =
        new TextDecoder().decode(decrypted) === originalText &&
        hash.byteLength === 32;

      if (!success) {
        throw new Error("Cryptographic verification failed.");
      }

      addCheck("L2", "AES-GCM / SHA-256", "OK", "Encryption, decryption and hash verification passed.");
    } catch {
      lock("Cryptographic self-test failed.");
      addCheck("L2", "AES-GCM / SHA-256", "FAILED", "Cryptographic self-test failed.");
    }
  }

  // LAYER 3: BROWSER PRIVACY AUDIT & RUNTIME GUARDS

  function applyLocationGuard() {
    try {
      const blocked = Object.freeze({
        getCurrentPosition(success, error) {
          if (typeof error === "function") {
            error({ code: 1, message: "Location blocked by BB LOCK CHAIN." });
          }
        },
        watchPosition(success, error) {
          if (typeof error === "function") {
            error({ code: 1, message: "Location blocked by BB LOCK CHAIN." });
          }
          return -1;
        },
        clearWatch() {}
      });

      Object.defineProperty(navigator, "geolocation", {
        configurable: true,
        get: () => blocked
      });

      state.guardsApplied.location = navigator.geolocation === blocked;
      addCheck(
        "L3",
        "Location Guard",
        state.guardsApplied.location ? "BLOCKED" : "LIMITED",
        state.guardsApplied.location
          ? "Geolocation API override applied (best-effort)."
          : "Browser restricted geolocation override."
      );
    } catch {
      addCheck("L3", "Location Guard", "LIMITED", "Browser restricted geolocation override.");
    }
  }

  function applyMediaGuard() {
    const media = navigator.mediaDevices;
    const deny = () =>
      Promise.reject(
        new DOMException(
          "Camera, microphone, and screen capture are blocked by BB LOCK CHAIN.",
          "NotAllowedError"
        )
      );

    try {
      let applied = 0;
      if (media) {
        for (const method of ["getUserMedia", "getDisplayMedia"]) {
          try {
            Object.defineProperty(media, method, {
              configurable: true,
              writable: false,
              value: deny
            });
            applied++;
          } catch {
            // Keep going if read-only.
          }
        }
        if (typeof media.enumerateDevices === "function") {
          try {
            Object.defineProperty(media, "enumerateDevices", {
              configurable: true,
              writable: false,
              value: () => Promise.resolve([])
            });
            applied++;
          } catch {
            // Keep going if read-only.
          }
        }
      }

      state.guardsApplied.media = applied >= 2;
      addCheck(
        "L3",
        "Media & Screen Guard",
        state.guardsApplied.media ? "BLOCKED" : "LIMITED",
        state.guardsApplied.media
          ? "getUserMedia, getDisplayMedia, and enumerateDevices guarded (best-effort)."
          : "Could not apply all media guards."
      );
    } catch {
      addCheck("L3", "Media & Screen Guard", "LIMITED", "Could not apply all media guards.");
    }
  }

  function applyNetworkAndWindowGuards() {
    try {
      if (window.name) {
        window.name = "";
      }
      state.guardsApplied.windowName = true;
      addCheck("L3", "Window Name Hygiene", "OK", "Cleared window.name.");
    } catch {
      addCheck("L3", "Window Name Hygiene", "LIMITED", "Could not clear window.name.");
    }

    try {
      if (typeof window.fetch === "function") {
        const originalFetch = window.fetch.bind(window);
        const guardedFetch = function (input, init) {
          const url = input instanceof Request ? input.url : String(input);
          if (!isSameOrigin(url)) {
            return Promise.reject(
              new DOMException("External fetch blocked.", "SecurityError")
            );
          }
          if (input instanceof Request) {
            const req = new Request(input, { referrerPolicy: "no-referrer" });
            return originalFetch(req);
          }
          const options = { ...(init || {}), referrerPolicy: "no-referrer" };
          return originalFetch(input, options);
        };
        state.guardsApplied.fetch = lockProperty(window, "fetch", guardedFetch);
      }
    } catch {
      state.guardsApplied.fetch = false;
    }

    try {
      if (window.XMLHttpRequest?.prototype) {
        const originalOpen = XMLHttpRequest.prototype.open;
        const guardedOpen = function (method, url, ...args) {
          if (!isSameOrigin(url)) {
            throw new DOMException("External XHR blocked.", "SecurityError");
          }
          return originalOpen.call(this, method, url, ...args);
        };
        state.guardsApplied.xhr = lockProperty(XMLHttpRequest.prototype, "open", guardedOpen);
      }
    } catch {
      state.guardsApplied.xhr = false;
    }

    try {
      if (typeof navigator.sendBeacon === "function") {
        const originalBeacon = navigator.sendBeacon.bind(navigator);
        const guardedBeacon = function (url, data) {
          if (!isSameOrigin(url)) return false;
          return originalBeacon(url, data);
        };
        state.guardsApplied.beacon = lockProperty(navigator, "sendBeacon", guardedBeacon);
      }
    } catch {
      state.guardsApplied.beacon = false;
    }

    const netOk =
      state.guardsApplied.fetch ||
      state.guardsApplied.xhr ||
      state.guardsApplied.beacon;

    addCheck(
      "L3",
      "Same-Origin Network Guard",
      netOk ? "RESTRICTED" : "LIMITED",
      netOk
        ? "External fetch/XHR/beacon blocked and locked."
        : "Could not lock network guards."
    );

    for (const name of ["WebSocket", "EventSource"]) {
      try {
        const Original = window[name];
        if (typeof Original === "function") {
          const Guarded = new Proxy(Original, {
            construct(target, args) {
              if (!isSameOrigin(args[0], name === "WebSocket")) {
                throw new DOMException("External " + name + " blocked.", "SecurityError");
              }
              return Reflect.construct(target, args);
            }
          });
          const ok = lockProperty(window, name, Guarded);
          if (name === "WebSocket") state.guardsApplied.websocket = ok;
          if (name === "EventSource") state.guardsApplied.eventsource = ok;
        }
      } catch {
        // Ignore if non-configurable.
      }
    }

    try {
      if (typeof window.open === "function") {
        const originalOpen = window.open.bind(window);
        const guardedOpen = function (url, ...args) {
          if (url && !isSameOrigin(url)) {
            return null;
          }
          return originalOpen(url, ...args);
        };
        state.guardsApplied.windowOpen = lockProperty(window, "open", guardedOpen);
        addCheck(
          "L3",
          "Window Open Guard",
          state.guardsApplied.windowOpen ? "RESTRICTED" : "LIMITED",
          state.guardsApplied.windowOpen
            ? "External pop-ups/windows blocked and locked."
            : "Could not lock window.open."
        );
      }
    } catch {
      addCheck("L3", "Window Open Guard", "LIMITED", "Could not guard window.open.");
    }
  }

  function inspectBrowserPrivacy() {
    const checks = [
      { name: "Secure Cookies Support", available: Boolean(navigator.cookieEnabled), detail: "Browser cookie capability." },
      { name: "Web Crypto Support", available: Boolean(window.crypto?.subtle), detail: "Browser cryptographic support." },
      { name: "Secure Context", available: window.isSecureContext === true, detail: "Browser secure context." },
      { name: "Storage API", available: Boolean(window.localStorage && window.sessionStorage), detail: "Browser storage interfaces." }
    ];

    for (const item of checks) {
      addCheck("L3", item.name, item.available ? "OK" : "LIMITED", item.detail);
    }

    try {
      const key = "__bb_security_probe__";
      localStorage.setItem(key, "1");
      localStorage.removeItem(key);
      addCheck("L3", "Local Storage Test", "OK", "Storage read/write test passed.");
    } catch {
      addCheck("L3", "Local Storage Test", "LIMITED", "Storage unavailable or restricted.");
    }

    applyLocationGuard();
    applyMediaGuard();
    applyNetworkAndWindowGuards();

    addCheck("L3", "Tor Network", "INFO", "Tor is optional. This browser script does not detect or block Tor.");
    addCheck("L3", "VPN / Proxy", "INFO", "VPN and proxy connections are not blocked by this script.");
    addCheck("L3", "WebRTC", typeof window.RTCPeerConnection === "function" ? "INFO" : "LIMITED", "WebRTC availability alone does not prove IP leakage.");
    addCheck("L3", "Browser Fingerprinting", "INFO", "JavaScript cannot guarantee protection against fingerprinting.");
    addCheck("L3", "Network Protection", "INFO", "Network security must also be enforced by the server.");
  }

  // LAYER 4: PERMISSION AUDIT

  async function inspectPermissions() {
    if (!navigator.permissions || typeof navigator.permissions.query !== "function") {
      addCheck("L4", "Permission Inspection", "LIMITED", "Permission inspection unsupported.");
      return;
    }

    for (const name of ["geolocation", "camera", "microphone", "notifications"]) {
      try {
        const result = await navigator.permissions.query({ name });
        addCheck(
          "L4",
          name.toUpperCase(),
          result.state === "granted" ? "WARNING" : "OK",
          "Browser permission state: " + result.state
        );
      } catch {
        addCheck("L4", name.toUpperCase(), "UNKNOWN", "Permission state unavailable.");
      }
    }
  }

  // LAYER 5: SECURITY REPORT

  function publishReport() {
    const activeGuardCount = Object.values(state.guardsApplied).filter(Boolean).length;
    const totalGuardCount = Object.keys(state.guardsApplied).length;

    const report = Object.freeze({
      application: APP_NAME,
      version: VERSION,
      timestamp: new Date().toISOString(),
      initialized: state.initialized,
      locked: state.locked,
      reasons: Object.freeze([...state.reasons]),
      guards: Object.freeze({
        ...state.guardsApplied,
        activeCount: activeGuardCount,
        totalCount: totalGuardCount
      }),
      checks: Object.freeze(state.checks.map(item => Object.freeze({ ...item }))),
      capabilities: Object.freeze({
        torDetection: false,
        vpnDetection: false,
        screenshotPrevention: false,
        osMalwareDetection: false,
        deviceWideNetworkControl: false,
        serverSecurityVerification: false
      })
    });

    try {
      const existing = Object.getOwnPropertyDescriptor(window, "BB_SECURITY_REPORT");
      if (!existing) {
        Object.defineProperty(window, "BB_SECURITY_REPORT", {
          configurable: false,
          enumerable: false,
          writable: false,
          value: report
        });
      }
    } catch {
      // Report publication is non-critical.
    }
  }

  // PRIVACY CURTAIN

  function applyPrivacyCurtain(active) {
    if (!curtainEnabled || state.locked) return;

    let curtain = document.getElementById("bb-privacy-curtain");

    if (active && !curtain && document.body) {
      curtain = document.createElement("div");
      curtain.id = "bb-privacy-curtain";
      curtain.style.cssText = `
        position:fixed;
        inset:0;
        z-index:2147483646;
        background:#050505;
        color:#fff;
        display:flex;
        align-items:center;
        justify-content:center;
        font-family:Arial,sans-serif;
        text-align:center;
        padding:20px;
        box-sizing:border-box;
      `;
      curtain.textContent = APP_NAME + " — PRIVACY CURTAIN ACTIVE";
      document.body.appendChild(curtain);
    }

    if (!active && curtain) {
      curtain.remove();
    }
  }

  // TOR INFORMATION

  function createTorGateBlock() {
    const wrap = document.createElement("div");
    wrap.style.cssText = "margin:0 auto 14px;";

    const label = document.createElement("div");
    label.textContent = "TOR";
    label.style.cssText =
      "font-size:13px;font-weight:bold;letter-spacing:3px;color:#d6b8e8;margin-bottom:6px;";

    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 64 64");
    svg.setAttribute("width", "54");
    svg.setAttribute("height", "54");
    svg.setAttribute("aria-label", "TOR");
    svg.style.cssText = "display:block;margin:0 auto 8px;";

    [
      { r: 28, stroke: "#7D4698", width: 3.5 },
      { r: 20, stroke: "#9B6BB3", width: 3.5 },
      { r: 12, stroke: "#C49AD9", width: 3.5 }
    ].forEach(ring => {
      const circle = document.createElementNS(svgNS, "circle");
      circle.setAttribute("cx", "32");
      circle.setAttribute("cy", "32");
      circle.setAttribute("r", String(ring.r));
      circle.setAttribute("fill", "none");
      circle.setAttribute("stroke", ring.stroke);
      circle.setAttribute("stroke-width", String(ring.width));
      svg.appendChild(circle);
    });

    const core = document.createElementNS(svgNS, "circle");
    core.setAttribute("cx", "32");
    core.setAttribute("cy", "32");
    core.setAttribute("r", "6");
    core.setAttribute("fill", "#FFFFFF");
    svg.appendChild(core);

    const notice = document.createElement("p");
    notice.style.cssText =
      "margin:0;font-size:12px;font-weight:bold;line-height:1.5;letter-spacing:0.4px;color:#e3cef0;";
    notice.textContent =
      "TOR PRIVACY WARNING: USE TOR BROWSER FOR NETWORK ANONYMITY. BROWSER JS CANNOT DETECT TOR OR BLOCK VPN/PROXY BYPASS.";

    wrap.append(label, svg, notice);
    return wrap;
  }

  // SECURITY GATE UI

  function renderGate() {
    if (!document.body) return;

    const existing = document.getElementById("bb-security-gate");
    if (existing) existing.remove();

    if (!state.locked) {
      root.style.visibility = originalVisibility || "";
      publishReport();
      window.dispatchEvent(new Event("bb-security-ready"));
      return;
    }

    const overlay = document.createElement("div");
    overlay.id = "bb-security-gate";
    overlay.setAttribute("role", "alert");
    overlay.setAttribute("aria-live", "assertive");
    overlay.style.cssText = `
      position:fixed;
      inset:0;
      z-index:2147483647;
      display:flex;
      align-items:center;
      justify-content:center;
      padding:24px;
      box-sizing:border-box;
      background:#050505;
      color:#fff;
      font-family:Arial,sans-serif;
      text-align:center;
      overflow:auto;
    `;

    const panel = document.createElement("div");
    panel.style.cssText = "max-width:460px;width:100%;";

    const title = document.createElement("h2");
    title.textContent = APP_NAME + " — SECURITY GATE";

    const message = document.createElement("p");
    message.style.cssText = "color:#bbb;line-height:1.6;";
    message.textContent = "ACCESS BLOCKED. SECURITY REQUIREMENTS NOT SATISFIED.";

    const details = document.createElement("pre");
    details.style.cssText = `
      white-space:pre-wrap;
      overflow-wrap:anywhere;
      text-align:left;
      font-size:12px;
      color:#ddd;
      background:#111;
      padding:14px;
      border:1px solid #333;
      max-height:38vh;
      overflow:auto;
    `;
    details.textContent = state.reasons.map(reason => "BLOCKED: " + reason).join("\n");

    const retry = document.createElement("button");
    retry.type = "button";
    retry.textContent = "CHECK AGAIN";
    retry.style.cssText = `
      margin-top:16px;
      padding:13px 24px;
      background:#fff;
      color:#000;
      border:0;
      font-weight:bold;
      cursor:pointer;
    `;
    retry.addEventListener("click", () => location.reload());

    panel.append(createTorGateBlock(), title, message, details, retry);
    overlay.appendChild(panel);
    document.body.appendChild(overlay);

    root.style.visibility = "visible";
    publishReport();
  }

  // LIFECYCLE

  function bindLifecycle() {
    if (lifecycleBound) return;
    lifecycleBound = true;

    document.addEventListener("visibilitychange", () => {
      applyPrivacyCurtain(document.hidden);
    });

    window.addEventListener("blur", () => {
      applyPrivacyCurtain(true);
    });

    window.addEventListener("focus", () => {
      if (!document.hidden) {
        applyPrivacyCurtain(false);
      }
    });

    window.addEventListener("pagehide", () => {
      state.nonce = null;
    });

    window.addEventListener("pageshow", event => {
      if (event.persisted || !state.nonce) {
        try {
          state.nonce = createNonce();
        } catch {
          state.nonce = null;
        }
      }
    });
  }

  // STARTUP

  async function start() {
    bindLifecycle();
    state.initialized = true;
    state.locked = true;

    verifyEnvironment();
    await verifyCryptography();
    inspectBrowserPrivacy();
    await inspectPermissions();

    if (state.reasons.length === 0) {
      unlock();
    }

    addCheck(
      "L5",
      "Security Initialization",
      state.locked ? "FAILED" : "OK",
      state.locked
        ? "One or more mandatory security checks failed."
        : "Mandatory browser security checks passed."
    );

    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", renderGate, { once: true });
    } else {
      renderGate();
    }
  }

  try {
    Object.defineProperty(window, GUARD_KEY, {
      value: true,
      writable: false,
      configurable: false
    });

    root.style.visibility = "hidden";

    start().catch(() => {
      lock("Unexpected Security Gate failure.");
      if (document.body) {
        renderGate();
      } else {
        document.addEventListener("DOMContentLoaded", renderGate, { once: true });
      }
    });
  } catch {
    root.style.visibility = "visible";
  }
})();
