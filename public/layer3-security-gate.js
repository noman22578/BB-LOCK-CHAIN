
"use strict";

/*
 * BB LOCK CHAIN
 * LAYER 3 — FINAL SECURITY GATE
 * Version: 3.2.0
 *
 * Layer 1: BB_SECURITY_REPORT
 * Layer 2: BB_LEDGER_REPORT
 * Layer 2 API: BB_LEDGER_DETECTIVE
 *
 * Layer 2 remains authoritative for:
 * - ECDSA-P256-SHA256 signatures
 * - Trusted peer verification
 * - IndexedDB replay protection
 * - File fingerprinting
 *
 * No browser network APIs are overridden.
 * No global anonymous throttle is used.
 *
 * cleanup() is terminal for the current page.
 * Full page reload is required before reinstalling.
 */

(() => {
  const APP = "BB LOCK CHAIN";
  const VERSION = "3.2.0";

  const GLOBAL = "BB_LAYER3_GATE";
  const REPORT_GLOBAL = "BB_LAYER3_REPORT";

  const EVENTS = Object.freeze({
    layer1Ready: "bb-security-ready",
    layer1Locked: "bb-security-locked",
    layer2Ready: "bb-ledger-ready",
    layer2Locked: "bb-ledger-locked",
    layer3Ready: "bb-layer3-ready",
    layer3Locked: "bb-layer3-locked"
  });

  const LIMITS = Object.freeze({
    maxPacketBytes: 1024 * 1024 + 512,

    maxDepth: 32,
    maxNodes: 10000,
    maxProperties: 10000,
    maxStringChars: 1024 * 1024,

    maxTextChars: 100000,
    maxTextBytes: 256 * 1024,

    maxChecks: 200,
    maxFailures: 50,

    maxPeerEntries: 256,
    strikeWindowMs: 60000,
    quarantineMs: 60000,
    strikesBeforeQuarantine: 5,

    retryInitialMs: 750,
    retryMaximumMs: 30000,
    readinessNoticeMs: 30000,

    maxFileBytes: 8 * 1024 * 1024,
    maxFileNameChars: 255
  });

  const PROTOCOL = Object.freeze({
    version: 3,
    algorithm: "ECDSA-P256-SHA256",
    maxMessageAge: 5 * 60 * 1000,
    maxFutureSkew: 30 * 1000
  });

  if (
    typeof window === "undefined" ||
    typeof document === "undefined"
  ) {
    return;
  }

  /*
   * Do not install a second instance.
   * The Layer 2 adapter has no disconnect API.
   */
  if (
    Object.prototype.hasOwnProperty.call(window, GLOBAL)
  ) {
    return;
  }

  if (
    Object.prototype.hasOwnProperty.call(
      window,
      REPORT_GLOBAL
    )
  ) {
    return;
  }

  if (
    typeof TextEncoder !== "function" ||
    typeof Uint8Array !== "function"
  ) {
    return;
  }

  const encoder = new TextEncoder();

  const state = {
    initialized: false,
    localReady: false,
    disposed: false,

    phase: "WAITING",
    ready: false,
    locked: true,
    fatalLocked: false,
    compromised: false,

    layer1Ready: false,
    layer2Ready: false,
    layer2Connected: false,

    connecting: false,
    securityInterface: null,

    failures: [],
    checks: [],

    peerStrikes: new Map(),

    startedAt: Date.now(),
    lastErrorCode: null
  };

  let retryTimer = null;
  let readinessTimer = null;
  let retryDelay = LIMITS.retryInitialMs;

  /* =========================================
     SAFE DIAGNOSTICS
  ========================================= */

  function safeCode(value) {
    return String(value || "SECURITY_ERROR")
      .replace(/[^A-Z0-9_-]/gi, "_")
      .slice(0, 60);
  }

  function record(name, status, detail) {
    if (state.disposed) return;

    state.checks.push(Object.freeze({
      name: String(name).slice(0, 80),
      status: String(status).slice(0, 32),
      detail: String(detail || "").slice(0, 160),
      timestamp: Date.now()
    }));

    if (state.checks.length > LIMITS.maxChecks) {
      state.checks.splice(
        0,
        state.checks.length - LIMITS.maxChecks
      );
    }
  }

  function recordFailure(code, detail) {
    const normalized = safeCode(code);

    /*
     * Prevent repeated retry cycles from filling
     * the diagnostics list with identical failures.
     */
    if (state.lastErrorCode === normalized) {
      return;
    }

    state.lastErrorCode = normalized;

    state.failures.push(Object.freeze({
      code: normalized,
      detail: String(detail || "Operation rejected.")
        .slice(0, 160),
      timestamp: Date.now()
    }));

    if (state.failures.length > LIMITS.maxFailures) {
      state.failures.shift();
    }
  }

  /* =========================================
     LIVE REPORT VIEW
  ========================================= */

  /*
   * A stable getter-based report prevents stale
   * report references after publish() or cleanup().
   *
   * A previously saved report reference continues
   * reading the current state.
   */

  function createReportView() {
    const report = {};

    Object.defineProperties(report, {
      application: {
        enumerable: true,
        get: () => APP
      },

      layer: {
        enumerable: true,
        get: () => 3
      },

      version: {
        enumerable: true,
        get: () => VERSION
      },

      phase: {
        enumerable: true,
        get: () => state.phase
      },

      initialized: {
        enumerable: true,
        get: () => state.initialized
      },

      ready: {
        enumerable: true,
        get: () => state.ready
      },

      locked: {
        enumerable: true,
        get: () => state.locked
      },

      fatalLocked: {
        enumerable: true,
        get: () => state.fatalLocked
      },

      compromised: {
        enumerable: true,
        get: () => state.compromised
      },

      layer1Ready: {
        enumerable: true,
        get: () => state.layer1Ready
      },

      layer2Ready: {
        enumerable: true,
        get: () => state.layer2Ready
      },

      layer2Connected: {
        enumerable: true,
        get: () => state.layer2Connected
      },

      lastErrorCode: {
        enumerable: true,
        get: () => state.lastErrorCode
      },

      failures: {
        enumerable: true,
        get: () => Object.freeze([...state.failures])
      },

      checks: {
        enumerable: true,
        get: () => Object.freeze([...state.checks])
      },

      startedAt: {
        enumerable: true,
        get: () => state.startedAt
      },

      reportedAt: {
        enumerable: true,
        get: () => Date.now()
      }
    });

    return Object.freeze(report);
  }

  const reportView = createReportView();

  function publish() {
    return reportView;
  }

  /* =========================================
     STATE MANAGEMENT
  ========================================= */

  function stopRetryTimers() {
    if (retryTimer !== null) {
      window.clearTimeout(retryTimer);
      retryTimer = null;
    }

    if (readinessTimer !== null) {
      window.clearTimeout(readinessTimer);
      readinessTimer = null;
    }
  }

  function setWaiting(code, detail) {
    if (
      state.disposed ||
      state.fatalLocked
    ) {
      return;
    }

    state.phase = "WAITING";
    state.ready = false;
    state.locked = true;

    if (code) {
      recordFailure(code, detail);
    }

    publish();
  }

  function setFatalLock(code, detail) {
    if (
      state.disposed ||
      state.fatalLocked
    ) {
      return;
    }

    state.phase = "FATAL_LOCKED";
    state.ready = false;
    state.locked = true;
    state.fatalLocked = true;

    recordFailure(code, detail);
    publish();

    try {
      window.dispatchEvent(
        new CustomEvent(EVENTS.layer3Locked, {
          detail: {
            code: safeCode(code)
          }
        })
      );
    } catch {
      // Remains locked.
    }

    stopRetryTimers();
  }

  function setReady() {
    if (
      state.disposed ||
      state.fatalLocked ||
      state.compromised ||
      !state.localReady ||
      !state.layer2Connected ||
      !state.securityInterface
    ) {
      return false;
    }

    const wasReady = state.ready;

    state.phase = "READY";
    state.ready = true;
    state.locked = false;
    state.lastErrorCode = null;

    publish();

    if (!wasReady) {
      record(
        "Layer 3",
        "READY",
        "Layer 1 and Layer 2 verified; adapter connected."
      );

      publish();

      try {
        window.dispatchEvent(
          new CustomEvent(EVENTS.layer3Ready, {
            detail: {
              version: VERSION
            }
          })
        );
      } catch {
        // Internal readiness remains established.
      }
    }

    stopRetryTimers();

    return true;
  }

  /* =========================================
     UPSTREAM REPORTS
  ========================================= */

  function readLayer1Report() {
    try {
      return window.BB_SECURITY_REPORT || null;
    } catch {
      return null;
    }
  }

  function readLayer2Report() {
    try {
      return window.BB_LEDGER_REPORT || null;
    } catch {
      return null;
    }
  }

  function isLayer1Ready(report) {
    try {
      return Boolean(
        report &&
        report.ready === true &&
        report.locked === false
      );
    } catch {
      return false;
    }
  }

  function isLayer2Ready(report) {
    try {
      return Boolean(
        report &&
        report.ready === true &&
        report.locked === false &&
        report.fatalLocked === false &&
        report.layer1Ready === true &&
        report.databaseReady === true
      );
    } catch {
      return false;
    }
  }

  function layer2IsFatal(report) {
    try {
      return Boolean(
        report &&
        report.fatalLocked === true
      );
    } catch {
      return false;
    }
  }

  /* =========================================
     SECURE ORIGIN
  ========================================= */

  function checkSecureOrigin() {
    try {
      if (
        window.location.protocol === "https:" &&
        window.isSecureContext === true
      ) {
        return true;
      }

      const host = window.location.hostname;

      return (
        window.location.protocol === "http:" &&
        window.isSecureContext === true &&
        (
          host === "localhost" ||
          host === "127.0.0.1" ||
          host === "::1" ||
          host === "[::1]"
        )
      );
    } catch {
      return false;
    }
  }

  /* =========================================
     CRYPTO SELF-TEST
  ========================================= */

  async function cryptoSelfTest() {
    if (
      !window.crypto ||
      !window.crypto.subtle ||
      typeof window.crypto.getRandomValues !== "function"
    ) {
      throw new Error("WEB_CRYPTO_UNAVAILABLE");
    }

    const iv = new Uint8Array(12);

    window.crypto.getRandomValues(iv);

    const key = await window.crypto.subtle.generateKey(
      {
        name: "AES-GCM",
        length: 256
      },
      false,
      ["encrypt", "decrypt"]
    );

    const message = encoder.encode(
      "BB LOCK CHAIN LAYER 3 SELF TEST"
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

    const output = new Uint8Array(decrypted);

    if (
      output.length !== message.length ||
      output.some(
        (byte, index) => byte !== message[index]
      )
    ) {
      throw new Error("AES_GCM_SELF_TEST_FAILED");
    }

    const digest = await window.crypto.subtle.digest(
      "SHA-256",
      message
    );

    if (
      !(digest instanceof ArrayBuffer) ||
      digest.byteLength !== 32
    ) {
      throw new Error("SHA256_SELF_TEST_FAILED");
    }

    /*
     * Copy ciphertext before mutation.
     * Never mutate the original ArrayBuffer.
     */
    const tampered = new Uint8Array(
      encrypted.slice(0)
    );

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
      throw new Error("AES_GCM_TAMPER_TEST_FAILED");
    }

    iv.fill(0);
    tampered.fill(0);

    return true;
  }

  /* =========================================
     SAFE JSON SIZE ESTIMATION
  ========================================= */

  /*
   * Calculate JSON-escaped UTF-8 size without allocating
   * a second large string or encoding every string.
   *
   * This bounds JSON.stringify() allocation before it runs.
   */

  function jsonStringByteLength(value) {
    let bytes = 2;

    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);

      if (
        code === 0x22 ||
        code === 0x5c
      ) {
        bytes += 2;
        continue;
      }

      if (code < 0x20) {
        bytes += (
          code === 0x08 ||
          code === 0x09 ||
          code === 0x0a ||
          code === 0x0c ||
          code === 0x0d
        ) ? 2 : 6;

        continue;
      }

      if (
        code >= 0xd800 &&
        code <= 0xdbff
      ) {
        const next = value.charCodeAt(i + 1);

        if (next >= 0xdc00 && next <= 0xdfff) {
          bytes += 4;
          i++;
        } else {
          bytes += 6;
        }

        continue;
      }

      if (
        code >= 0xdc00 &&
        code <= 0xdfff
      ) {
        bytes += 6;
        continue;
      }

      if (code <= 0x7f) {
        bytes += 1;
      } else if (code <= 0x7ff) {
        bytes += 2;
      } else {
        bytes += 3;
      }

      if (bytes > LIMITS.maxPacketBytes) {
        throw new Error("PACKET_BYTE_LIMIT_EXCEEDED");
      }
    }

    return bytes;
  }

  function validatePlainData(value) {
    const seen = new WeakSet();

    const budget = {
      nodes: 0,
      properties: 0,
      stringChars: 0
    };

    function visit(item, depth) {
      budget.nodes++;

      if (budget.nodes > LIMITS.maxNodes) {
        throw new Error("NODE_LIMIT_EXCEEDED");
      }

      if (depth > LIMITS.maxDepth) {
        throw new Error("DEPTH_LIMIT_EXCEEDED");
      }

      if (
        item === null ||
        typeof item === "boolean"
      ) {
        return item === null ? 4 : 5;
      }

      if (typeof item === "string") {
        budget.stringChars += item.length;

        if (
          item.length > LIMITS.maxStringChars ||
          budget.stringChars > LIMITS.maxStringChars
        ) {
          throw new Error("STRING_LIMIT_EXCEEDED");
        }

        return jsonStringByteLength(item);
      }

      if (typeof item === "number") {
        if (!Number.isFinite(item)) {
          throw new Error("NON_FINITE_NUMBER");
        }

        return String(item === 0 ? 0 : item).length;
      }

      if (typeof item !== "object") {
        throw new Error("UNSUPPORTED_DATA_TYPE");
      }

      if (seen.has(item)) {
        throw new Error("CIRCULAR_DATA_REJECTED");
      }

      seen.add(item);

      try {
        let total = 2;

        if (Array.isArray(item)) {
          if (
            Object.getPrototypeOf(item) !== Array.prototype ||
            item.length > LIMITS.maxNodes
          ) {
            throw new Error("ARRAY_STRUCTURE_INVALID");
          }

          const keys = Reflect.ownKeys(item);

          if (keys.length !== item.length + 1) {
            throw new Error("ARRAY_STRUCTURE_INVALID");
          }

          for (let i = 0; i < item.length; i++) {
            const descriptor =
              Object.getOwnPropertyDescriptor(
                item,
                String(i)
              );

            if (
              !descriptor ||
              !descriptor.enumerable ||
              !Object.prototype.hasOwnProperty.call(
                descriptor,
                "value"
              )
            ) {
              throw new Error("ARRAY_ACCESSOR_REJECTED");
            }

            if (i > 0) total++;

            total += visit(descriptor.value, depth + 1);

            if (total > LIMITS.maxPacketBytes) {
              throw new Error("PACKET_BYTE_LIMIT_EXCEEDED");
            }
          }

          return total;
        }

        const prototype = Object.getPrototypeOf(item);

        if (
          prototype !== Object.prototype &&
          prototype !== null
        ) {
          throw new Error("NON_PLAIN_OBJECT_REJECTED");
        }

        const keys = Reflect.ownKeys(item);

        budget.properties += keys.length;

        if (
          budget.properties > LIMITS.maxProperties
        ) {
          throw new Error("PROPERTY_LIMIT_EXCEEDED");
        }

        let first = true;

        for (const key of keys) {
          if (typeof key !== "string") {
            throw new Error("SYMBOL_PROPERTY_REJECTED");
          }

          if (
            key === "__proto__" ||
            key === "prototype" ||
            key === "constructor"
          ) {
            throw new Error("DANGEROUS_PROPERTY_REJECTED");
          }

          const descriptor =
            Object.getOwnPropertyDescriptor(item, key);

          if (
            !descriptor ||
            !descriptor.enumerable ||
            !Object.prototype.hasOwnProperty.call(
              descriptor,
              "value"
            )
          ) {
            throw new Error("OBJECT_ACCESSOR_REJECTED");
          }

          if (!first) total++;

          first = false;

          total += jsonStringByteLength(key);
          total++;
          total += visit(descriptor.value, depth + 1);

          if (total > LIMITS.maxPacketBytes) {
            throw new Error("PACKET_BYTE_LIMIT_EXCEEDED");
          }
        }

        return total;
      } finally {
        seen.delete(item);
      }
    }

    const estimated = visit(value, 0);

    if (estimated > LIMITS.maxPacketBytes) {
      throw new Error("PACKET_BYTE_LIMIT_EXCEEDED");
    }

    return true;
  }

  function validatePacketSize(packet) {
    validatePlainData(packet);

    let serialized;

    try {
      serialized = JSON.stringify(packet);
    } catch {
      throw new Error("PACKET_SERIALIZATION_FAILED");
    }

    if (typeof serialized !== "string") {
      throw new Error("INVALID_PACKET_SERIALIZATION");
    }

    /*
     * One complete UTF-8 encoding pass.
     */
    const byteLength = encoder.encode(serialized).byteLength;

    if (byteLength > LIMITS.maxPacketBytes) {
      throw new Error("PACKET_BYTE_LIMIT_EXCEEDED");
    }

    return byteLength;
  }

  /* =========================================
     EXACT OBJECT SCHEMA
  ========================================= */

  function hasExactKeys(value, expectedKeys) {
    if (
      !value ||
      typeof value !== "object" ||
      Array.isArray(value)
    ) {
      return false;
    }

    const actual = Reflect.ownKeys(value);

    if (
      actual.length !== expectedKeys.length ||
      actual.some(key => typeof key !== "string")
    ) {
      return false;
    }

    const a = actual.slice().sort();
    const b = expectedKeys.slice().sort();

    for (let i = 0; i < b.length; i++) {
      if (a[i] !== b[i]) return false;

      const descriptor =
        Object.getOwnPropertyDescriptor(value, a[i]);

      if (
        !descriptor ||
        !descriptor.enumerable ||
        !Object.prototype.hasOwnProperty.call(
          descriptor,
          "value"
        )
      ) {
        return false;
      }
    }

    return true;
  }

  const PACKET_KEYS = Object.freeze([
    "envelope",
    "signature"
  ]);

  const ENVELOPE_KEYS = Object.freeze([
    "version",
    "algorithm",
    "messageId",
    "nonce",
    "timestamp",
    "expiresAt",
    "senderPublicKey",
    "payload"
  ]);

  const PUBLIC_KEY_KEYS = Object.freeze([
    "kty",
    "crv",
    "x",
    "y"
  ]);

  function validRandomId(value) {
    return (
      typeof value === "string" &&
      /^[A-Za-z0-9_-]{43}$/.test(value)
    );
  }

  function validatePacketSchema(packet) {
    if (!hasExactKeys(packet, PACKET_KEYS)) {
      throw new Error("PACKET_SCHEMA_INVALID");
    }

    if (
      typeof packet.signature !== "string" ||
      packet.signature.length < 80 ||
      packet.signature.length > 120 ||
      !/^[A-Za-z0-9_-]+$/.test(packet.signature)
    ) {
      throw new Error("SIGNATURE_FIELD_INVALID");
    }

    const envelope = packet.envelope;

    if (!hasExactKeys(envelope, ENVELOPE_KEYS)) {
      throw new Error("ENVELOPE_SCHEMA_INVALID");
    }

    if (
      envelope.version !== PROTOCOL.version ||
      envelope.algorithm !== PROTOCOL.algorithm
    ) {
      throw new Error("UNSUPPORTED_PACKET_PROTOCOL");
    }

    if (
      !validRandomId(envelope.messageId) ||
      !validRandomId(envelope.nonce)
    ) {
      throw new Error("MESSAGE_ID_OR_NONCE_INVALID");
    }

    if (
      !Number.isSafeInteger(envelope.timestamp) ||
      !Number.isSafeInteger(envelope.expiresAt)
    ) {
      throw new Error("PACKET_TIMESTAMP_INVALID");
    }

    /*
     * Exact five-minute TTL is required by current Layer 2.
     * Any protocol change must update both layers together.
     */
    if (
      envelope.expiresAt - envelope.timestamp !==
      PROTOCOL.maxMessageAge
    ) {
      throw new Error("PACKET_EXPIRY_INTERVAL_INVALID");
    }

    const key = envelope.senderPublicKey;

    if (
      !hasExactKeys(key, PUBLIC_KEY_KEYS) ||
      key.kty !== "EC" ||
      key.crv !== "P-256" ||
      typeof key.x !== "string" ||
      typeof key.y !== "string" ||
      !/^[A-Za-z0-9_-]{43}$/.test(key.x) ||
      !/^[A-Za-z0-9_-]{43}$/.test(key.y)
    ) {
      throw new Error("SENDER_PUBLIC_KEY_INVALID");
    }

    const now = Date.now();

    if (
      envelope.timestamp > now + PROTOCOL.maxFutureSkew
    ) {
      throw new Error("PACKET_FROM_FUTURE");
    }

    if (
      envelope.expiresAt <= now ||
      now - envelope.timestamp > PROTOCOL.maxMessageAge
    ) {
      throw new Error("PACKET_EXPIRED");
    }

    return true;
  }

  /* =========================================
     PEER STRIKES / QUARANTINE
  ========================================= */

  
  function normalizePeerKey(fingerprint) {
    if (
      typeof fingerprint !== "string" ||
      !/^(?:[A-Za-z0-9+/]{4}){10}[A-Za-z0-9+/]{2}==$/.test(fingerprint)
    ) {
      return null;
    }

    return fingerprint;
  }

  function getPeerEntry(key) {
    const now = Date.now();

    let entry = state.peerStrikes.get(key);

    if (!entry) {
      if (
        state.peerStrikes.size >= LIMITS.maxPeerEntries
      ) {
        const oldest =
          state.peerStrikes.keys().next().value;

        if (oldest !== undefined) {
          state.peerStrikes.delete(oldest);
        }
      }

      entry = {
        strikes: [],
        quarantineUntil: 0
      };
    }

    entry.strikes = entry.strikes.filter(
      time => now - time <= LIMITS.strikeWindowMs
    );

    /*
     * Refresh LRU position.
     */
    state.peerStrikes.delete(key);
    state.peerStrikes.set(key, entry);

    return entry;
  }

  function isPeerQuarantined(fingerprint) {
    const key = normalizePeerKey(fingerprint);

    if (!key) return false;

    const entry = getPeerEntry(key);

    if (entry.quarantineUntil <= Date.now()) {
      entry.quarantineUntil = 0;
      return false;
    }

    return true;
  }

  function recordPeerStrike(fingerprint) {
    const key = normalizePeerKey(fingerprint);

    if (!key) return;

    const entry = getPeerEntry(key);

    entry.strikes.push(Date.now());

    if (
      entry.strikes.length >=
      LIMITS.strikesBeforeQuarantine
    ) {
      entry.quarantineUntil =
        Date.now() + LIMITS.quarantineMs;

      record(
        "Peer quarantine",
        "ACTIVE",
        "Repeated invalid packets; temporary app-layer quarantine."
      );
    }
  }

  function clearPeerStrikes(fingerprint) {
    const key = normalizePeerKey(fingerprint);

    if (key) {
      state.peerStrikes.delete(key);
    }
  }

  /*
   * No shared anonymous throttle.
   * An unidentified sender must not be able to block
   * every other peer through a global counter.
   */

  /* =========================================
     LAYER 2 ADAPTER
  ========================================= */

  function createLayer2Adapter() {
    return Object.freeze({
      registerSecurity(security) {
        if (
          !security ||
          typeof security !== "object"
        ) {
          throw new Error("LAYER2_INTERFACE_MISSING");
        }

        const required = [
          "createEphemeralIdentity",
          "signMessage",
          "verifyAndConsume",
          "fingerprintPublicKey",
          "trustPeer",
          "revokePeer",
          "inspectFile",
          "validateTextInput",
          "getPrivacyStatus"
        ];

        for (const method of required) {
          if (typeof security[method] !== "function") {
            throw new Error(
              "LAYER2_METHOD_MISSING_" + method
            );
          }
        }

        if (state.securityInterface) {
          throw new Error("LAYER2_ALREADY_REGISTERED");
        }

        state.securityInterface = security;

        record(
          "Layer 2 adapter",
          "REGISTERED",
          "Required Layer 2 methods verified."
        );

        publish();
      }
    });
  }

  /* =========================================
     CONNECTION / RECOVERY
  ========================================= */

  function connectLayers() {
    if (
      state.disposed ||
      state.fatalLocked ||
      state.compromised ||
      state.connecting ||
      !state.localReady
    ) {
      return false;
    }

    const layer1 = readLayer1Report();
    const layer2 = readLayer2Report();

    state.layer1Ready = isLayer1Ready(layer1);
    state.layer2Ready = isLayer2Ready(layer2);

    if (layer2IsFatal(layer2)) {
      setWaiting(
        "LAYER2_FATAL_LOCKED",
        "Layer 2 is permanently locked for this page."
      );

      stopRetryTimers();

      return false;
    }

    if (!state.layer1Ready || !state.layer2Ready) {
      setWaiting(
        "UPSTREAM_NOT_READY",
        "Waiting for Layer 1 and Layer 2 readiness."
      );

      return false;
    }

    /*
     * If Layer 2 already reports a connection but this
     * instance has no adapter, a safe re-registration
     * is impossible. Layer 2 has no disconnect API.
     */
    if (
      layer2.layer3Connected === true &&
      !state.securityInterface
    ) {
      setWaiting(
        "LAYER2_ALREADY_CONNECTED",
        "Layer 2 is connected to another Layer 3 instance."
      );

      return false;
    }

    if (
      state.layer2Connected &&
      state.securityInterface
    ) {
      return setReady();
    }

    const ledger = window.BB_LEDGER_DETECTIVE;

    if (
      !ledger ||
      typeof ledger.connectLayer3 !== "function"
    ) {
      setWaiting(
        "LAYER2_API_WAITING",
        "Layer 2 connection API is not available."
      );

      return false;
    }

    state.connecting = true;

    try {
      /*
       * Verified current Layer 2 implementation:
       * connectLayer3(adapter) is synchronous and
       * returns true after registration.
       */
      const connected = ledger.connectLayer3(
        createLayer2Adapter()
      );

      if (connected !== true) {
        throw new Error("LAYER2_CONNECTION_NOT_CONFIRMED");
      }

      if (!state.securityInterface) {
        throw new Error("LAYER2_INTERFACE_NOT_REGISTERED");
      }

      const updatedReport = readLayer2Report();

      if (
        !updatedReport ||
        updatedReport.layer3Connected !== true
      ) {
        throw new Error("LAYER2_REPORT_NOT_CONNECTED");
      }

      state.layer2Connected = true;

      record(
        "Layer 1",
        "VERIFIED",
        "Layer 1 readiness report accepted."
      );

      record(
        "Layer 2",
        "VERIFIED",
        "Layer 2 database and readiness report accepted."
      );

      record(
        "Layer 3 integration",
        "CONNECTED",
        "Layer 2 confirmed adapter registration."
      );

      record(
        "P2P compatibility",
        "PRESERVED",
        "Browser networking APIs remain untouched."
      );

      retryDelay = LIMITS.retryInitialMs;

      return setReady();

    } catch {
      /*
       * Registration may have completed before an
       * unexpected later error. Re-read Layer 2 state.
       */
      const report = readLayer2Report();

      if (
        state.securityInterface &&
        report &&
        report.layer3Connected === true
      ) {
        state.layer2Connected = true;

        recordFailure(
          "LAYER_CONNECTION_RECOVERED",
          "Adapter registered; final readiness is being rechecked."
        );

        return setReady();
      }

      recordFailure(
        "LAYER_CONNECTION_RETRY",
        "Handshake incomplete; upstream state will be rechecked."
      );

      setWaiting(
        "LAYER_CONNECTION_WAITING",
        "Waiting for a consistent Layer 2 handshake."
      );

      return false;

    } finally {
      state.connecting = false;
    }
  }

  /* =========================================
     EXPONENTIAL BACKOFF
  ========================================= */

  function scheduleRetry(immediate = false) {
    if (
      state.disposed ||
      state.fatalLocked ||
      state.ready ||
      retryTimer !== null
    ) {
      return;
    }

    const delay = immediate ? 0 : retryDelay;

    retryTimer = window.setTimeout(() => {
      retryTimer = null;

      if (
        state.disposed ||
        state.fatalLocked ||
        state.ready
      ) {
        return;
      }

      const connected = connectLayers();

      if (connected || state.ready) {
        retryDelay = LIMITS.retryInitialMs;
        return;
      }

      const report = readLayer2Report();

      if (layer2IsFatal(report)) {
        stopRetryTimers();
        return;
      }

      retryDelay = Math.min(
        retryDelay * 2,
        LIMITS.retryMaximumMs
      );

      scheduleRetry(false);
    }, delay);
  }

  /* =========================================
     OPERATION AUTHORIZATION
  ========================================= */

  function assertReady() {
    if (
      state.disposed ||
      state.fatalLocked ||
      state.compromised
    ) {
      throw new Error("LAYER3_PERMANENTLY_LOCKED");
    }

    const layer1 = readLayer1Report();
    const layer2 = readLayer2Report();

    const l1Ready = isLayer1Ready(layer1);
    const l2Ready = isLayer2Ready(layer2);

    state.layer1Ready = l1Ready;
    state.layer2Ready = l2Ready;

    if (!l1Ready || !l2Ready) {
      setWaiting(
        "UPSTREAM_READINESS_LOST",
        "A required upstream layer is temporarily unavailable."
      );

      if (layer2IsFatal(layer2)) {
        stopRetryTimers();
      } else {
        scheduleRetry(true);
      }

      throw new Error("LAYER3_UPSTREAM_NOT_READY");
    }

    if (
      !state.ready ||
      state.locked ||
      !state.layer2Connected ||
      !state.securityInterface
    ) {
      connectLayers();
      scheduleRetry(true);

      throw new Error("LAYER3_NOT_READY");
    }

    return true;
  }

  /* =========================================
     SIGNED PACKET VERIFICATION
  ========================================= */

  async function verifyIncomingPacket(
    packet,
    expectedFingerprint
  ) {
    assertReady();

    const peer = normalizePeerKey(expectedFingerprint);

    if (!peer) {
      recordFailure(
        "EXPECTED_FINGERPRINT_INVALID",
        "Packet rejected because the expected peer identity is invalid."
      );

      publish();

      throw new Error("EXPECTED_FINGERPRINT_INVALID");
    }

    if (isPeerQuarantined(peer)) {
      throw new Error("PEER_TEMPORARILY_QUARANTINED");
    }

    try {
      validatePacketSize(packet);
      validatePacketSchema(packet);

      assertReady();

      /*
       * Layer 2 remains authoritative for:
       * - ECDSA-P256-SHA256 signature verification
       * - Public-key fingerprint verification
       * - Trusted peer verification
       * - Atomic IndexedDB message ID + nonce consumption
       *
       * No duplicate local replay cache exists.
       */
      const result =
        await state.securityInterface.verifyAndConsume(
          packet,
          peer
        );

      if (
        !result ||
        result.valid !== true ||
        !Object.prototype.hasOwnProperty.call(
          result,
          "payload"
        )
      ) {
        throw new Error("LAYER2_PACKET_REJECTED");
      }

      if (
        result.messageId !== packet.envelope.messageId ||
        result.timestamp !== packet.envelope.timestamp ||
        result.senderFingerprint !== peer
      ) {
        throw new Error("LAYER2_RESULT_MISMATCH");
      }

      clearPeerStrikes(peer);

      record(
        "Incoming packet",
        "ACCEPTED",
        "Layer 2 signature and IndexedDB replay checks passed."
      );

      publish();

      return result;

    } catch (error) {
      /*
       * Do not count a temporary upstream outage
       * as a peer attack.
       */
      if (
        state.ready &&
        !state.disposed &&
        !state.fatalLocked
      ) {
        recordPeerStrike(peer);
      }

      recordFailure(
        "PACKET_REJECTED",
        "Invalid, expired, duplicate, untrusted or unverifiable packet."
      );

      publish();

      throw error;
    }
  }

  /* =========================================
     TEXT VALIDATION
  ========================================= */

  function validateText(value) {
    assertReady();

    if (typeof value !== "string") {
      throw new Error("TEXT_INPUT_REQUIRED");
    }

    if (value.length > LIMITS.maxTextChars) {
      throw new Error("TEXT_CHARACTER_LIMIT_EXCEEDED");
    }

    if (value.includes("\u0000")) {
      throw new Error("TEXT_NULL_BYTE_REJECTED");
    }

    if (
      encoder.encode(value).byteLength >
      LIMITS.maxTextBytes
    ) {
      throw new Error("TEXT_UTF8_BYTE_LIMIT_EXCEEDED");
    }

    assertReady();

    return state.securityInterface.validateTextInput(value);
  }

  /* =========================================
     FILE ALLOWLIST
  ========================================= */

  const FILE_ALLOWLIST = Object.freeze({
    jpg: ["image/jpeg"],
    jpeg: ["image/jpeg"],
    png: ["image/png"],
    webp: ["image/webp"],
    gif: ["image/gif"],

    mp4: ["video/mp4"],
    webm: ["video/webm"],

    mp3: ["audio/mpeg"],
    wav: ["audio/wav", "audio/x-wav"],
    ogg: ["audio/ogg"],
    m4a: ["audio/mp4", "audio/x-m4a"],

    pdf: ["application/pdf"],

    txt: ["text/plain"],
    json: ["application/json"]
  });

  function sanitizeFileName(name) {
    const value = String(name || "");

    if (
      !value ||
      value.length > LIMITS.maxFileNameChars ||
      /[\u0000-\u001f\u007f/\\]/.test(value) ||
      value.includes("..")
    ) {
      throw new Error("FILE_NAME_REJECTED");
    }

    return value;
  }

  function getFileExtension(name) {
    const index = name.lastIndexOf(".");

    if (index <= 0 || index === name.length - 1) {
      return "";
    }

    return name.slice(index + 1).toLowerCase();
  }

  function bytesStartWith(bytes, signature) {
    if (bytes.length < signature.length) {
      return false;
    }

    return signature.every(
      (byte, index) => bytes[index] === byte
    );
  }

  function readAscii(bytes, start, length) {
    let result = "";

    for (let i = start; i < start + length; i++) {
      result += String.fromCharCode(bytes[i] || 0);
    }

    return result;
  }

  function detectKnownFileSignature(extension, bytes) {
    const signatures = {
      jpg: [[0xff, 0xd8, 0xff]],
      jpeg: [[0xff, 0xd8, 0xff]],

      png: [[
        0x89, 0x50, 0x4e, 0x47,
        0x0d, 0x0a, 0x1a, 0x0a
      ]],

      gif: [
        [0x47, 0x49, 0x46, 0x38, 0x37, 0x61],
        [0x47, 0x49, 0x46, 0x38, 0x39, 0x61]
      ],

      pdf: [[0x25, 0x50, 0x44, 0x46, 0x2d]],

      webm: [[0x1a, 0x45, 0xdf, 0xa3]],

      ogg: [[0x4f, 0x67, 0x67, 0x53]]
    };

    /*
     * Plain text and JSON do not have reliable fixed
     * magic bytes. These remain metadata-only checks.
     */
    if (
      extension === "txt" ||
      extension === "json"
    ) {
      return "METADATA_ONLY";
    }

    /*
     * MP4 and M4A use ISO Base Media File Format.
     * "ftyp" must appear at byte offset 4.
     */
    if (
      extension === "mp4" ||
      extension === "m4a"
    ) {
      if (
        bytes.length < 12 ||
        readAscii(bytes, 4, 4) !== "ftyp"
      ) {
        throw new Error("MP4_CONTAINER_SIGNATURE_INVALID");
      }

      return "MATCHED";
    }

    if (extension === "webp") {
      if (
        bytes.length < 12 ||
        readAscii(bytes, 0, 4) !== "RIFF" ||
        readAscii(bytes, 8, 4) !== "WEBP"
      ) {
        throw new Error("WEBP_SIGNATURE_INVALID");
      }

      return "MATCHED";
    }

    if (extension === "wav") {
      if (
        bytes.length < 12 ||
        readAscii(bytes, 0, 4) !== "RIFF" ||
        readAscii(bytes, 8, 4) !== "WAVE"
      ) {
        throw new Error("WAV_SIGNATURE_INVALID");
      }

      return "MATCHED";
    }

    if (extension === "mp3") {
      const hasID3 = bytesStartWith(
        bytes,
        [0x49, 0x44, 0x33]
      );

      const hasFrameSync =
        bytes.length >= 2 &&
        bytes[0] === 0xff &&
        (bytes[1] & 0xe0) === 0xe0 &&
        ((bytes[1] >> 1) & 0x03) !== 0;

      if (!hasID3 && !hasFrameSync) {
        throw new Error("MP3_SIGNATURE_INVALID");
      }

      return "MATCHED";
    }

    const expected = signatures[extension];

    if (!expected) {
      throw new Error("FILE_SIGNATURE_RULE_MISSING");
    }

    const matched = expected.some(
      signature => bytesStartWith(bytes, signature)
    );

    if (!matched) {
      throw new Error("FILE_MAGIC_BYTES_MISMATCH");
    }

    return "MATCHED";
  }

  async function inspectFileMetadata(file) {
    if (
      typeof File === "undefined" ||
      !(file instanceof File)
    ) {
      throw new Error("FILE_OBJECT_INVALID");
    }

    if (
      !Number.isSafeInteger(file.size) ||
      file.size <= 0 ||
      file.size > LIMITS.maxFileBytes
    ) {
      throw new Error("FILE_SIZE_REJECTED");
    }

    const safeName = sanitizeFileName(file.name);
    const extension = getFileExtension(safeName);
    const allowedTypes = FILE_ALLOWLIST[extension];

    if (!allowedTypes) {
      throw new Error("FILE_EXTENSION_NOT_ALLOWED");
    }

    const declaredType = String(file.type || "")
      .toLowerCase()
      .trim();

    if (
      declaredType &&
      !allowedTypes.includes(declaredType)
    ) {
      throw new Error("FILE_MIME_EXTENSION_MISMATCH");
    }

    /*
     * Read only a small header.
     * PDF headers are allowed within the first 1024 bytes.
     */
    const headerLimit = extension === "pdf" ? 1024 : 16;

    const headerBuffer = await file
      .slice(0, headerLimit)
      .arrayBuffer();

    const header = new Uint8Array(headerBuffer);

    if (header.length === 0) {
      throw new Error("FILE_HEADER_EMPTY");
    }

    if (extension === "pdf") {
      let found = false;

      for (let i = 0; i <= header.length - 5; i++) {
        if (
          bytesStartWith(
            header.subarray(i),
            [0x25, 0x50, 0x44, 0x46, 0x2d]
          )
        ) {
          found = true;
          break;
        }
      }

      if (!found) {
        throw new Error("PDF_SIGNATURE_INVALID");
      }
    }

    const signatureStatus =
      extension === "pdf"
        ? "MATCHED"
        : detectKnownFileSignature(extension, header);

    return Object.freeze({
      name: safeName,
      extension,
      declaredType: declaredType || "unknown",
      size: file.size,
      signatureStatus
    });
  }

  async function inspectUntrustedFile(file) {
    assertReady();

    const metadata = await inspectFileMetadata(file);

    assertReady();

    const result =
      await state.securityInterface.inspectFile(file);

    assertReady();

    if (
      !result ||
      result.eligibleForReview !== true ||
      result.status !== "UNSCANNED" ||
      result.trust !== "UNTRUSTED" ||
      result.size !== metadata.size
    ) {
      recordFailure(
        "FILE_INSPECTION_REJECTED",
        "Layer 2 returned an unexpected file-inspection result."
      );

      publish();

      throw new Error("LAYER2_FILE_INSPECTION_REJECTED");
    }

    record(
      "File inspection",
      "FINGERPRINTED",
      "Known signatures checked; Layer 2 fingerprint generated. No antivirus scan."
    );

    publish();

    return result;
  }

  /* =========================================
     SECURITY STATUS
  ========================================= */

  function getSecurityStatus() {
    assertReady();

    return Object.freeze({
      version: VERSION,
      phase: state.phase,

      layer1Ready: state.layer1Ready,
      layer2Ready: state.layer2Ready,
      layer2Connected: state.layer2Connected,

      packetProtocol: "LAYER2_V3",
      packetSignature: "ECDSA_P256_SHA256_LAYER2",
      replayProtection: "ATOMIC_INDEXEDDB_LAYER2",

      boundedPacketTraversal: true,
      boundedJsonSerialization: true,
      utf8PacketSizeValidation: true,

      peerStrikeTracking: true,
      peerQuarantine: true,

      anonymousGlobalThrottle: false,

      fileMetadataAllowlist: true,
      knownMagicByteChecks: true,
      textFileSignatureCheck: "METADATA_ONLY",
      fileFingerprinting: "LAYER2_CHUNKED_SHA256",

      malwareScanning: "NOT_PROVIDED",
      serverDatabaseFirewall: "SERVER_SIDE_RULES_REQUIRED",
      torEnforcement: "NETWORK_LAYER_REQUIRED",

      p2pApisModified: false,
      networkApisBlocked: false,

      cleanupPolicy: "TERMINAL_RELOAD_REQUIRED"
    });
  }

  /* =========================================
     EVENTS
  ========================================= */

  function onLayerReady() {
    if (state.disposed) return;

    retryDelay = LIMITS.retryInitialMs;

    if (connectLayers()) {
      return;
    }

    scheduleRetry(true);
  }

  function onLayer1Locked() {
    if (state.disposed) return;

    state.layer1Ready = false;

    setWaiting(
      "LAYER1_LOCK_EVENT",
      "Layer 1 emitted a lock event; waiting for recovery."
    );

    scheduleRetry(false);
  }

  function onLayer2Locked() {
    if (state.disposed) return;

    state.layer2Ready = false;

    setWaiting(
      "LAYER2_LOCK_EVENT",
      "Layer 2 emitted a lock event; waiting for recovery."
    );

    const report = readLayer2Report();

    if (layer2IsFatal(report)) {
      stopRetryTimers();
    } else {
      scheduleRetry(false);
    }
  }

  const listeners = [
    [EVENTS.layer1Ready, onLayerReady],
    [EVENTS.layer2Ready, onLayerReady],
    [EVENTS.layer1Locked, onLayer1Locked],
    [EVENTS.layer2Locked, onLayer2Locked]
  ];

  /* =========================================
     CLEANUP
  ========================================= */

  function cleanup() {
    if (state.disposed) return true;

    state.disposed = true;
    state.phase = "DISPOSED";
    state.ready = false;
    state.locked = true;

    for (const [eventName, handler] of listeners) {
      window.removeEventListener(eventName, handler);
    }

    stopRetryTimers();

    state.peerStrikes.clear();

    /*
     * Do NOT delete the global API or report.
     *
     * Layer 2 has no disconnect method and still holds
     * this adapter. Removing the global would create a
     * false impression that a fresh installation can
     * safely connect in the same page.
     *
     * The API remains as a disposed tombstone.
     * A full page reload resets Layer 1, Layer 2 and Layer 3.
     */

    publish();

    return true;
  }

  /* =========================================
     PUBLIC API
  ========================================= */

  const API = Object.freeze({
    version: VERSION,

    get ready() {
      return (
        state.ready &&
        !state.locked &&
        !state.fatalLocked &&
        !state.disposed
      );
    },

    get status() {
      return reportView;
    },

    authorizeOperation() {
      return assertReady();
    },

    verifyIncomingPacket,
    validateText,
    inspectUntrustedFile,

    getSecurityStatus,
    cleanup
  });

  /* =========================================
     INITIALIZATION
  ========================================= */

  async function initialize() {
    if (state.initialized || state.disposed) {
      return;
    }

    state.initialized = true;

    try {
      if (!checkSecureOrigin()) {
        setFatalLock(
          "INSECURE_ORIGIN",
          "A secure HTTPS browser context is required."
        );

        return;
      }

      record(
        "Secure origin",
        "PASSED",
        "HTTPS secure context verified."
      );

      await cryptoSelfTest();

      if (state.disposed) return;

      record(
        "Cryptographic self-test",
        "PASSED",
        "AES-GCM, SHA-256 and tamper rejection verified."
      );

      if (!window.indexedDB) {
        setFatalLock(
          "INDEXEDDB_UNAVAILABLE",
          "IndexedDB capability is unavailable."
        );

        return;
      }

      record(
        "IndexedDB",
        "AVAILABLE",
        "Layer 2 remains the replay database authority."
      );

      record(
        "P2P compatibility",
        "PRESERVED",
        "Browser networking APIs remain untouched."
      );

      record(
        "Malware scanning",
        "NOT_PROVIDED",
        "File fingerprinting and signature checks are not antivirus."
      );

      state.localReady = true;

      publish();

      if (!connectLayers()) {
        scheduleRetry(false);
      }

      readinessTimer = window.setTimeout(() => {
        if (
          !state.disposed &&
          !state.ready
        ) {
          record(
            "Readiness notice",
            "WAITING",
            "Startup is taking longer than expected; no fatal lock applied."
          );

          publish();
        }
      }, LIMITS.readinessNoticeMs);

    } catch {
      setFatalLock(
        "LAYER3_INITIALIZATION_FAILED",
        "Required local cryptographic initialization failed."
      );
    }
  }

  /* =========================================
     INSTALLATION
  ========================================= */

  try {
    /*
     * Both globals are intentionally non-configurable.
     * This prevents accidental duplicate installation
     * and cleanup/reinstall conflicts with Layer 2.
     */

    Object.defineProperty(window, REPORT_GLOBAL, {
      configurable: false,
      enumerable: false,
      get() {
        return reportView;
      }
    });

    Object.defineProperty(window, GLOBAL, {
      configurable: false,
      enumerable: false,
      writable: false,
      value: API
    });

    for (const [eventName, handler] of listeners) {
      window.addEventListener(eventName, handler);
    }

    record(
      "Layer 3 installation",
      "INSTALLED",
      "Security gate installed."
    );

    publish();

    initialize();

  } catch {
    /*
     * Do not attempt unsafe partial reinstallation.
     */
    setFatalLock(
      "LAYER3_INSTALLATION_FAILED",
      "Layer 3 could not be installed."
    );
  }

})();
