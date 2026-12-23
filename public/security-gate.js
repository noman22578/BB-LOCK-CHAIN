"use strict";

/*
 * BB LOCK CHAIN — SECURITY GATE
 * Version 4.2.0
 *
 * Secure-origin validation
 * AES-256-GCM / SHA-256 cryptographic self-test
 * Cryptographically secure random generation
 * Best-effort Geolocation API restriction
 * Best-effort Camera / Microphone restriction
 * Best-effort Screen Capture restriction
 * Referrer policy hygiene
 * Privacy capability audit
 * P2P-compatible networking
 * Immutable security report snapshots
 * Safe startup and failure handling
 *
 * No analytics.
 * No tracking identifiers.
 * No external network requests.
 *
 * IMPORTANT:
 * Browser-side protection only.
 * This is not an antivirus, firewall or device-level security system.
 * Browser JavaScript cannot force or reliably verify Tor usage.
 * Tor enforcement must be implemented at the hosting/network layer.
 * P2P peers and messages require separate cryptographic validation.
 */

(() => {
  const APP = "BB LOCK CHAIN";
  const VERSION = "4.2.0";

  const INSTANCE_KEY =
    "__BB_LOCK_CHAIN_SECURITY_GATE_V420__";

  const REPORT_KEY = "BB_SECURITY_REPORT";
  const LATEST_REPORT_KEY = "BB_SECURITY_REPORT_LATEST";
  const BLOCKED_SCREEN_ID = "bb-security-gate-blocked";

  if (
    typeof window === "undefined" ||
    typeof document === "undefined"
  ) {
    return;
  }

  if (window[INSTANCE_KEY]) return;

  const root = document.documentElement;

  if (!root) return;

  const originalVisibility = root.style.visibility;

  const state = {
    initialized: false,
    ready: false,
    locked: false,
    failures: [],
    checks: [],
    restrictions: {
      geolocation: false,
      camera: false,
      microphone: false,
      screenCapture: false,
      referrerPolicy: false
    },
    startedAt: new Date().toISOString()
  };

  let currentReport = null;
  let reportGetterInstalled = false;

  // REPORTING

  function addCheck(name, status, detail) {
    state.checks.push({
      name,
      status,
      detail,
      timestamp: new Date().toISOString()
    });
  }

  function fail(reason) {
    state.locked = true;

  function fail(reason) {
    const wasLocked = state.locked === true;

    const safeReason =
      typeof reason === "string" && reason.trim()
        ? reason.trim().slice(0, 500)
        : "Security check failed.";

    state.locked = true;
    state.ready = false;

    if (!state.failures.includes(safeReason)) {
      state.failures.push(safeReason);
    }

    // Update the security report immediately.
    try {
      publishReport();
    } catch {
      // Keep the security gate locked if reporting fails.
    }

    // Notify Layer 2 when the lock state changes.
    if (!wasLocked) {
      try {
        window.dispatchEvent(
          new CustomEvent("bb-security-locked", {
            detail: {
              reason: safeReason
            }
          })
        );
      } catch {
        // Event delivery failure must not unlock security.
      }
    }
  }

  function buildReportSnapshot() {
    return Object.freeze({
      application: APP,
      version: VERSION,
      initialized: state.initialized,
      ready: state.ready,
      locked: state.locked,

      failures: Object.freeze([
        ...state.failures
      ]),

      restrictions: Object.freeze({
        ...state.restrictions
      }),

      checks: Object.freeze(
        state.checks.map(item =>
          Object.freeze({ ...item })
        )
      ),

      startedAt: state.startedAt,
      reportedAt: new Date().toISOString()
    });
  }

  function publishReport() {
    const snapshot = buildReportSnapshot();

    currentReport = snapshot;

    try {
      if (!reportGetterInstalled) {
        const existing = Object.getOwnPropertyDescriptor(
          window,
          REPORT_KEY
        );

        if (existing && existing.configurable === false) {
          throw new Error("Security report property is locked.");
        }

        Object.defineProperty(window, REPORT_KEY, {
          configurable: false,
          enumerable: false,
          get() {
            return currentReport;
          }
        });

        reportGetterInstalled = true;
      }

      return currentReport;
    } catch {
      try {
        const latestDescriptor =
          Object.getOwnPropertyDescriptor(
            window,
            LATEST_REPORT_KEY
          );

        if (
          !latestDescriptor ||
          latestDescriptor.configurable !== false
        ) {
          Object.defineProperty(
            window,
            LATEST_REPORT_KEY,
            {
              configurable: true,
              enumerable: false,
              writable: false,
              value: snapshot
            }
          );
        }
      } catch {
        // Reporting failure must not crash the application.
      }

      return snapshot;
    }
  }

  // SECURE ORIGIN VALIDATION

  function isSecureOrigin() {
    try {
      const protocol = window.location.protocol;
      const hostname = window.location.hostname;

      if (
        protocol === "https:" &&
        window.isSecureContext === true
      ) {
        return true;
      }

      return (
        protocol === "http:" &&
        (
          hostname === "localhost" ||
          hostname === "127.0.0.1" ||
          hostname === "::1" ||
          hostname === "[::1]"
        ) &&
        window.isSecureContext === true
      );
    } catch {
      return false;
    }
  }

  // CRYPTOGRAPHIC SELF-TEST

  async function runCryptoSelfTest() {
    if (
      !window.crypto ||
      !window.crypto.subtle ||
      typeof window.crypto.getRandomValues !== "function"
    ) {
      throw new Error("Web Crypto is unavailable.");
    }

    if (typeof TextEncoder !== "function") {
      throw new Error("TextEncoder is unavailable.");
    }

    const randomBytes = new Uint8Array(32);
    const iv = new Uint8Array(12);

    window.crypto.getRandomValues(randomBytes);
    window.crypto.getRandomValues(iv);

    const key = await window.crypto.subtle.generateKey(
      {
        name: "AES-GCM",
        length: 256
      },
      false,
      ["encrypt", "decrypt"]
    );

    const message = new TextEncoder().encode(
      "BB LOCK CHAIN SECURITY SELF TEST"
    );

    const encrypted = await window.crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        tagLength: 128
      },
      key,
      message
    );

    const decrypted = await window.crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        tagLength: 128
      },
      key,
      encrypted
    );

    const result = new Uint8Array(decrypted);

    if (result.length !== message.length) {
      throw new Error("AES-GCM output length mismatch.");
    }

    for (let i = 0; i < message.length; i++) {
      if (result[i] !== message[i]) {
        throw new Error("AES-GCM integrity test failed.");
      }
    }

    const digest = await window.crypto.subtle.digest(
      "SHA-256",
      message
    );

    if (!(digest instanceof ArrayBuffer) || digest.byteLength !== 32) {
      throw new Error("SHA-256 verification failed.");
    }

    // Confirm the authentication tag rejects modified ciphertext.
    const tampered = new Uint8Array(encrypted);
    tampered[0] ^= 1;

    let tamperingRejected = false;

    try {
      await window.crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv,
          tagLength: 128
        },
        key,
        tampered
      );
    } catch {
      tamperingRejected = true;
    }

    if (!tamperingRejected) {
      throw new Error("AES-GCM tamper detection failed.");
    }

    // Clear temporary random data.
    randomBytes.fill(0);
    iv.fill(0);

    return true;
  }

  // GEOLOCATION RESTRICTION
  // Best-effort page-level restriction only.

  function installGeolocationBlock() {
    try {
      const descriptor =
        Object.getOwnPropertyDescriptor(
          navigator,
          "geolocation"
        );

      if (
        descriptor &&
        descriptor.configurable === false
      ) {
        throw new Error("Geolocation property is not configurable.");
      }

      let watchCounter = 0;
      const activeWatches = new Set();

      function createPermissionError() {
        return Object.freeze({
          code: 1,
          message:
            "Location access disabled by BB LOCK CHAIN.",
          PERMISSION_DENIED: 1,
          POSITION_UNAVAILABLE: 2,
          TIMEOUT: 3
        });
      }

      function callErrorCallback(callback) {
        if (typeof callback !== "function") return;

        const error = createPermissionError();

        Promise.resolve().then(() => {
          try {
            callback(error);
          } catch {
            // A visitor callback must not crash the security gate.
          }
        });
      }

      const blockedGeo = Object.freeze({
        getCurrentPosition(
          _success,
          error
        ) {
          callErrorCallback(error);
        },

        watchPosition(
          _success,
          error
        ) {
          watchCounter += 1;

          const watchId = watchCounter;

          activeWatches.add(watchId);

          callErrorCallback(error);

          return watchId;
        },

        clearWatch(watchId) {
          activeWatches.delete(watchId);
        }
      });

      Object.defineProperty(navigator, "geolocation", {
        configurable: true,
        enumerable: descriptor
          ? descriptor.enumerable
          : true,
        get: () => blockedGeo
      });

      state.restrictions.geolocation =
        navigator.geolocation === blockedGeo;

      addCheck(
        "Geolocation restriction",
        state.restrictions.geolocation
          ? "APPLIED"
          : "LIMITED",
        "Best-effort page-level Geolocation API restriction. Browser and operating-system access cannot be revoked here."
      );
    } catch {
      addCheck(
        "Geolocation restriction",
        "LIMITED",
        "Browser did not allow the Geolocation API override."
      );
    }
  }

  // SAFE METHOD REPLACEMENT

  function replaceMethod(target, name, replacement) {
    try {
      if (
        !target ||
        typeof target[name] !== "function"
      ) {
        return false;
      }

      const descriptor =
        Object.getOwnPropertyDescriptor(target, name);

      if (
        descriptor &&
        descriptor.configurable === false
      ) {
        return false;
      }

      if (
        !descriptor &&
        !Object.isExtensible(target)
      ) {
        return false;
      }

      Object.defineProperty(target, name, {
        configurable: true,
        enumerable: descriptor
          ? descriptor.enumerable
          : false,
        writable: true,
        value: replacement
      });

      return target[name] === replacement;
    } catch {
      return false;
    }
  }

  // CAMERA / MICROPHONE / SCREEN RESTRICTIONS
  // Existing active media streams cannot be stopped by this function.

  function installMediaBlocks() {
    try {
      const mediaDevices = navigator.mediaDevices;

      if (!mediaDevices) {
        addCheck(
          "Media restrictions",
          "LIMITED",
          "MediaDevices API is unavailable."
        );
        return;
      }

      const deny = () => Promise.reject(
        new DOMException(
          "Media capture is disabled by BB LOCK CHAIN.",
          "NotAllowedError"
        )
      );

      const mediaBlocked = replaceMethod(
        mediaDevices,
        "getUserMedia",
        deny
      );

      const screenBlocked = replaceMethod(
        mediaDevices,
        "getDisplayMedia",
        deny
      );

      state.restrictions.camera = mediaBlocked;
      state.restrictions.microphone = mediaBlocked;
      state.restrictions.screenCapture = screenBlocked;

      let status = "LIMITED";

      if (mediaBlocked && screenBlocked) {
        status = "APPLIED";
      } else if (mediaBlocked || screenBlocked) {
        status = "PARTIAL";
      }

      addCheck(
        "Camera / microphone / screen restrictions",
        status,
        "Best-effort page-level restrictions. Existing streams and operating-system permissions are not revoked. Use server Permissions-Policy for stronger enforcement."
      );
    } catch {
      addCheck(
        "Media restrictions",
        "LIMITED",
        "Media restriction installation failed."
      );
    }
  }

  // REFERRER POLICY HYGIENE
  // An HTTP response header is stronger than a meta element.

  function applyReferrerHygiene() {
    try {
      const head = document.head;

      if (!head) {
        addCheck(
          "Referrer policy",
          "LIMITED",
          "Document head is unavailable."
        );
        return;
      }

      const metas = head.querySelectorAll(
        'meta[name="referrer"]'
      );

      let meta = metas.length ? metas[0] : null;

      if (!meta) {
        meta = document.createElement("meta");
        meta.name = "referrer";
        head.insertBefore(meta, head.firstChild);
      }

      meta.content = "no-referrer";

      // Remove duplicate referrer meta elements.
      for (let i = 1; i < metas.length; i++) {
        metas[i].remove();
      }

      state.restrictions.referrerPolicy =
        meta.content.toLowerCase() === "no-referrer";

      addCheck(
        "Referrer policy",
        state.restrictions.referrerPolicy
          ? "APPLIED"
          : "LIMITED",
        "Best-effort no-referrer meta policy. Configure the HTTP Referrer-Policy response header for reliable enforcement."
      );
    } catch {
      addCheck(
        "Referrer policy",
        "LIMITED",
        "Could not apply the referrer policy."
      );
    }
  }

  // PRIVACY AND NETWORK CAPABILITY AUDIT
  // No global network APIs are overridden or blocked.

  function auditCapabilities() {
    const checks = [
      {
        name: "Secure context",
        available: window.isSecureContext === true,
        detail: "Browser secure context."
      },
      {
        name: "Web Crypto",
        available: !!(
          window.crypto &&
          window.crypto.subtle
        ),
        detail: "Cryptographic browser API."
      },
      {
        name: "Secure random",
        available: !!(
          window.crypto &&
          typeof window.crypto.getRandomValues === "function"
        ),
        detail: "Cryptographically secure random generation."
      },
      {
        name: "Service Worker",
        available: "serviceWorker" in navigator,
        detail: "PWA service worker support."
      },
      {
        name: "Permissions API",
        available: !!(
          navigator.permissions &&
          typeof navigator.permissions.query === "function"
        ),
        detail: "Permission inspection only; does not revoke permissions."
      },
      {
        name: "WebSocket",
        available: typeof window.WebSocket === "function",
        detail: "WebSocket network API availability."
      },
      {
        name: "WebRTC",
        available: typeof window.RTCPeerConnection === "function",
        detail: "Browser peer-to-peer API availability. ICE configuration must be designed to prevent unwanted IP exposure."
      },
      {
        name: "Fetch",
        available: typeof window.fetch === "function",
        detail: "Fetch network API availability."
      },
      {
        name: "EventSource",
        available: typeof window.EventSource === "function",
        detail: "Server-sent events API availability."
      },
      {
        name: "IndexedDB",
        available: "indexedDB" in window,
        detail: "Browser local database API availability."
      }
    ];

    for (const item of checks) {
      addCheck(
        item.name,
        item.available ? "AVAILABLE" : "UNAVAILABLE",
        item.detail
      );
    }

    addCheck(
      "Network API protection",
      "P2P-COMPATIBLE",
      "Fetch, WebSocket, WebRTC and EventSource are not globally overridden or blocked."
    );

    addCheck(
      "Tor verification",
      "NOT-VERIFIED",
      "Browser JavaScript cannot reliably verify or force Tor routing. Enforce Tor access at the network or hosting layer."
    );

    addCheck(
      "IP anonymity",
      "NOT-GUARANTEED",
      "P2P WebRTC, DNS, relays and hosting can expose network information unless separately configured and tested."
    );

    addCheck(
      "Peer authentication",
      "NOT-IMPLEMENTED",
      "P2P peers must be authenticated with cryptographic identities and signed messages in the blockchain protocol."
    );

    addCheck(
      "Local tracking",
      "NOT-IMPLEMENTED",
      "This security gate does not create analytics or tracking identifiers."
    );

    addCheck(
      "Malware protection",
      "NOT-PROVIDED",
      "A browser page cannot scan or remove malware from a visitor device."
    );

    addCheck(
      "Permission revocation",
      "NOT-PROVIDED",
      "Page-level restrictions do not revoke browser or operating-system permissions."
    );
  }

  // BLOCKED SCREEN

  function renderBlockedScreen() {
    try {
      if (!document.body) return false;

      const existing = document.getElementById(
        BLOCKED_SCREEN_ID
      );

      if (existing) {
        existing.remove();
      }

      const overlay = document.createElement("main");

      overlay.id = BLOCKED_SCREEN_ID;

      overlay.setAttribute("role", "alert");
      overlay.setAttribute("aria-live", "assertive");

      overlay.style.cssText = [
        "position:fixed",
        "inset:0",
        "z-index:2147483647",
        "display:grid",
        "place-items:center",
        "padding:24px",
        "box-sizing:border-box",
        "background:#050505",
        "color:#fff",
        "font:16px/1.6 Arial,sans-serif",
        "text-align:center",
        "overflow:auto"
      ].join(";");

      const panel = document.createElement("section");

      panel.style.cssText =
        "max-width:520px;width:100%;";

      const heading = document.createElement("h1");

      heading.textContent =
        APP + " — ACCESS BLOCKED";

      const message = document.createElement("p");

      message.textContent =
        "A required security condition was not satisfied.";

      const list = document.createElement("ul");

      list.style.cssText =
        "text-align:left;overflow-wrap:anywhere;color:#ddd;";

      for (const reason of state.failures) {
        const item = document.createElement("li");

        item.textContent = reason;

        list.appendChild(item);
      }

      const retry = document.createElement("button");

      retry.type = "button";
      retry.textContent = "RECHECK";

      retry.style.cssText = [
        "margin-top:20px",
        "padding:12px 22px",
        "border:0",
        "background:#fff",
        "color:#000",
        "font-weight:700",
        "cursor:pointer"
      ].join(";");

      retry.addEventListener("click", () => {
        window.location.reload();
      });

      panel.append(
        heading,
        message,
        list,
        retry
      );

      overlay.appendChild(panel);
      document.body.appendChild(overlay);

      root.style.visibility = "visible";

      return true;
    } catch {
      return false;
    }
  }

  function showBlockedScreenWhenReady() {
    if (renderBlockedScreen()) return;

    const onReady = () => {
      if (!renderBlockedScreen()) {
        // Keep the page hidden rather than exposing an unchecked page.
        root.style.visibility = "hidden";
      }
    };

    if (document.readyState === "loading") {
      document.addEventListener(
        "DOMContentLoaded",
        onReady,
        { once: true }
      );
    } else {
      onReady();
    }
  }

  // STARTUP

  async function start() {
    state.initialized = true;

    const secure = isSecureOrigin();

    addCheck(
      "HTTPS / secure origin",
      secure ? "PASSED" : "FAILED",
      "Production requires HTTPS. HTTP is accepted only on a secure localhost context."
    );

    if (!secure) {
      fail("Open BB LOCK CHAIN using a secure HTTPS connection.");
    }

    try {
      await runCryptoSelfTest();

      addCheck(
        "AES-256-GCM / SHA-256 self-test",
        "PASSED",
        "Encryption, decryption, integrity verification, tamper detection and SHA-256 checks passed."
      );
    } catch {
      addCheck(
        "AES-256-GCM / SHA-256 self-test",
        "FAILED",
        "Cryptographic self-test failed."
      );

      fail("Required Web Crypto self-test failed.");
    }

    installGeolocationBlock();
    installMediaBlocks();
    applyReferrerHygiene();
    auditCapabilities();

    state.ready = !state.locked;

    publishReport();

    if (state.locked) {
      showBlockedScreenWhenReady();
      return;
    }

    root.style.visibility =
      originalVisibility || "";

    try {
      window.dispatchEvent(
        new Event("bb-security-ready")
      );
    } catch {
      addCheck(
        "Ready event",
        "LIMITED",
        "Could not dispatch the security-ready event."
      );

      publishReport();
    }
  }

  // INITIALIZATION

  try {
    Object.defineProperty(window, INSTANCE_KEY, {
      configurable: false,
      enumerable: false,
      writable: false,
      value: true
    });

    // Hide page content until startup checks finish.
    root.style.visibility = "hidden";

    start().catch(() => {
      fail("Security Gate startup failed.");

      state.ready = false;

      addCheck(
        "Security Gate startup",
        "FAILED",
        "An unexpected startup error occurred."
      );

      publishReport();
      showBlockedScreenWhenReady();
    });
  } catch {
    // Restore visibility if initialization itself fails.
    root.style.visibility =
      originalVisibility || "";

    try {
      state.initialized = true;
      state.ready = false;

      fail("Security Gate initialization failed.");

      addCheck(
        "Security Gate initialization",
        "FAILED",
        "Security Gate could not initialize."
      );

      publishReport();
    } catch {
      // Final fallback: do not crash the browser page.
    }
  }
})();
