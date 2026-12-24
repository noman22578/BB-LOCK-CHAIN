
(() => {
  "use strict";

  const APP_ID = "bb-app";
  const GATE_ID = "bb-login-gate";

  let busy = false;
  let authenticated = false;
  let observer = null;

  const $ = (id) => document.getElementById(id);

  function isTorVerified() {
    try {
      const bridge = window.__BB_NATIVE_TOR_BRIDGE__;

      return Boolean(
        bridge &&
        typeof bridge.isTorVerified === "function" &&
        bridge.isTorVerified() === true
      );
    } catch {
      return false;
    }
  }

  function isAscii8Plus(value) {
    return (
      typeof value === "string" &&
      value.length >= 8 &&
      value.length <= 128 &&
      /^[\x21-\x7E]+$/.test(value)
    );
  }

  function isAuthSuccess(result) {
    return (
      result !== null &&
      typeof result === "object" &&
      result.authenticated === true
    );
  }

  function createGate() {
    if ($(GATE_ID)) return;

    const gate = document.createElement("section");
    gate.id = GATE_ID;
    gate.setAttribute("role", "dialog");
    gate.setAttribute("aria-modal", "true");

    gate.style.cssText = `
      position:fixed;
      inset:0;
      z-index:2147483647;
      display:flex;
      align-items:center;
      justify-content:center;
      background:#080b10;
      color:#fff;
      padding:24px;
      box-sizing:border-box;
      font-family:Arial,sans-serif;
    `;

    gate.innerHTML = `
      <div style="width:100%;max-width:380px;text-align:center">
        <h2 style="letter-spacing:3px">BB LOCK CHAIN</h2>

        <p style="color:#9ca3af">SECURITY GATE</p>

        <p>
          Tor Status:
          <strong id="bb-tor-state">NOT VERIFIED</strong>
        </p>

        <input
          id="bb-password"
          type="password"
          autocomplete="current-password"
          maxlength="128"
          placeholder="Enter password"
          disabled
          style="width:100%;padding:14px;box-sizing:border-box;background:#151b24;color:white;border:1px solid #394454;border-radius:8px"
        />

        <button
          id="bb-password-login"
          type="button"
          disabled
          style="width:100%;padding:14px;margin-top:12px"
        >Password Login</button>

        <button
          id="bb-passkey-login"
          type="button"
          disabled
          style="width:100%;padding:14px;margin-top:10px"
        >Passkey Login</button>

        <p
          id="bb-login-error"
          role="alert"
          aria-live="polite"
          style="color:#ff7777;min-height:24px"
        ></p>
      </div>
    `;

    document.body.appendChild(gate);

    $("bb-password-login").addEventListener("click", submitPassword);
    $("bb-passkey-login").addEventListener("click", submitPasskey);
  }

  function showError(message = "") {
    const element = $("bb-login-error");
    if (element) element.textContent = message;
  }

  function setLocked(locked) {
    const app = $(APP_ID);
    const gate = $(GATE_ID);

    if (app) {
      app.style.setProperty(
        "display",
        locked ? "none" : "block",
        "important"
      );

      app.toggleAttribute("inert", locked);
      app.setAttribute("aria-hidden", String(locked));
    }

    if (gate) {
      gate.style.setProperty(
        "display",
        locked ? "flex" : "none",
        "important"
      );
    }
  }

  function syncControls() {
    const torOk = isTorVerified();
    const authBridge = window.__BB_AUTH_BRIDGE__;

    const state = $("bb-tor-state");
    const input = $("bb-password");
    const passwordButton = $("bb-password-login");
    const passkeyButton = $("bb-passkey-login");

    if (state) {
      state.textContent = torOk ? "VERIFIED (NATIVE)" : "NOT VERIFIED";
    }

    if (input) {
      input.disabled = busy || !torOk ||
        typeof authBridge?.verifyAsciiPassphrase !== "function";

      if (input.disabled) input.value = "";
    }

    if (passwordButton) {
      passwordButton.disabled =
        busy || !torOk ||
        typeof authBridge?.verifyAsciiPassphrase !== "function";
    }

    if (passkeyButton) {
      passkeyButton.disabled =
        busy || !torOk ||
        typeof authBridge?.verifyPasskey !== "function";
    }
  }

  async function submitPassword() {
    if (busy || authenticated) return;

    const input = $("bb-password");
    const password = input?.value ?? "";

    if (input) input.value = "";

    if (!isTorVerified()) {
      showError("Orbot/SOCKS5 সংযোগ যাচাই হয়নি।");
      syncControls();
      return;
    }

    if (!isAscii8Plus(password)) {
      showError("৮–১২৮ অক্ষরের ASCII পাসওয়ার্ড দিন। স্পেস বা বাংলা অক্ষর নয়।");
      return;
    }

    const bridge = window.__BB_AUTH_BRIDGE__;

    if (typeof bridge?.verifyAsciiPassphrase !== "function") {
      showError("Native authentication bridge পাওয়া যায়নি।");
      return;
    }

    busy = true;
    syncControls();
    showError("");

    try {
      const result = await bridge.verifyAsciiPassphrase(password);

      if (!isAuthSuccess(result)) {
        showError("পাসওয়ার্ড যাচাই ব্যর্থ হয়েছে।");
        return;
      }

      if (!isTorVerified()) {
        showError("যাচাই চলাকালে Tor সংযোগ বিচ্ছিন্ন হয়েছে।");
        return;
      }

      authenticated = true;
      setLocked(false);
      window.dispatchEvent(
        new CustomEvent("bb:session-unlocked")
      );
    } catch {
      showError("Native authentication ব্যর্থ হয়েছে।");
    } finally {
      busy = false;
      syncControls();
    }
  }

  async function submitPasskey() {
    if (busy || authenticated) return;

    if (!isTorVerified()) {
      showError("Orbot/SOCKS5 সংযোগ যাচাই হয়নি।");
      return;
    }

    const bridge = window.__BB_AUTH_BRIDGE__;

    if (typeof bridge?.verifyPasskey !== "function") {
      showError("Native Passkey bridge পাওয়া যায়নি।");
      return;
    }

    busy = true;
    syncControls();
    showError("");

    try {
      const result = await bridge.verifyPasskey();

      if (!isAuthSuccess(result)) {
        showError("Passkey যাচাই ব্যর্থ হয়েছে।");
        return;
      }

      if (!isTorVerified()) {
        showError("যাচাই চলাকালে Tor সংযোগ বিচ্ছিন্ন হয়েছে।");
        return;
      }

      authenticated = true;
      setLocked(false);
      window.dispatchEvent(
        new CustomEvent("bb:session-unlocked")
      );
    } catch {
      showError("Native Passkey যাচাই ব্যর্থ হয়েছে।");
    } finally {
      busy = false;
      syncControls();
    }
  }

  function init() {
    createGate();

    const app = $(APP_ID);

    if (app && !observer) {
      observer = new MutationObserver(() => {
        if (!authenticated) setLocked(true);
      });

      observer.observe(app, {
        attributes: true,
        attributeFilter: ["style", "hidden"]
      });
    }

    authenticated = false;
    setLocked(true);
    syncControls();

    showError(
      isTorVerified()
        ? "Authentication প্রয়োজন।"
        : "Orbot/SOCKS5 ব্রিজ যাচাই হয়নি।"
    );
  }

  window.addEventListener("bb:bridge-status-changed", () => {
    // Tor status event কখনো নিজে থেকে লগইন করাবে না।
    if (!isTorVerified()) {
      authenticated = false;
      setLocked(true);
      showError("Tor সংযোগ বিচ্ছিন্ন।");
    }

    syncControls();
  });

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();
