
"use strict";

/*
 * BB LOCK CHAIN
 * LAYER 2 — LEDGER DETECTIVE
 * Version: 3.4.0
 *
 * REAL IMPLEMENTATION:
 * - Layer 1 readiness integration
 * - Atomic IndexedDB replay protection
 * - Persistent local replay records
 * - Atomic replay counter
 * - ECDSA P-256 / SHA-256 signatures
 * - Non-extractable private signing keys
 * - Strict packet and envelope validation
 * - Canonical JSON serialization
 * - Strict Base64 and DER signature parsing
 * - Explicit peer fingerprint verification
 * - Chunked file fingerprinting
 * - Layer 3 adapter interface
 *
 * PRIVACY:
 * - No IP, location, user ID, device ID or browser fingerprint.
 * - Replay records contain random IDs only.
 * - Replay records are never sent to Layer 3.
 * - No automatic replay-record deletion.
 * - No automatic replay-store reset.
 *
 * SECURITY LIMITATIONS:
 * - Replay protection is local to this browser database.
 * - Fatal lock lasts for the current page lifetime.
 * - Layer 1 events/reports share the same-origin trust boundary.
 * - Peer fingerprints must be verified independently.
 * - Browser JavaScript cannot enforce Tor routing.
 * - File fingerprinting is not antivirus scanning.
 * - Distributed replay protection requires Layer 3 infrastructure.
 */

(() => {
  const GLOBAL = "BB_LEDGER_DETECTIVE";
  const REPORT_GLOBAL = "BB_LEDGER_REPORT";
  const VERSION = "3.4.0";

  if (
    typeof window === "undefined" ||
    typeof document === "undefined"
  ) {
    return;
  }

  if (
    Object.prototype.hasOwnProperty.call(window, GLOBAL)
  ) {
    return;
  }

  const CONFIG = Object.freeze({
    database: "BB_LOCK_CHAIN_LEDGER",
    databaseVersion: 3,

    replayStore: "consumed_ids",
    metadataStore: "metadata",
    replayCounterKey: "replayCount",

    maxMessageAge: 5 * 60 * 1000,
    maxFutureSkew: 30 * 1000,
    maxMessageBytes: 1024 * 1024,

    rawSignatureBytes: 64,
    maxDerSignatureBytes: 80,

    maxFileBytes: 8 * 1024 * 1024,
    fileChunkBytes: 1024 * 1024,

    maxTextLength: 100000,
    maxReplayRecords: 100000,

    maxObjectDepth: 32,
    maxObjectKeys: 10000,

    maxFailures: 50,
    maxChecks: 200
  });

  const state = {
    initialized: false,
    ready: false,

    locked: true,
    fatalLocked: false,

    layer1Ready: false,
    layer3Connected: false,
    databaseReady: false,

    database: null,

    failures: [],
    checks: [],

    trustedPeers: new Map(),
    identities: new WeakMap()
  };

  const encoder = new TextEncoder();

  /* =========================================
     SAFE REPORTING
  ========================================= */

  function record(name, status, detail) {
    state.checks.push(Object.freeze({
      name: String(name).slice(0, 100),
      status: String(status).slice(0, 50),
      detail: String(detail || "").slice(0, 500),
      timestamp: Date.now()
    }));

    if (state.checks.length > CONFIG.maxChecks) {
      state.checks.splice(
        0,
        state.checks.length - CONFIG.maxChecks
      );
    }
  }

  function createReportView() {
    const report = {};

    Object.defineProperties(report, {
      name: {
        enumerable: true,
        get: () => "LEDGER DETECTIVE"
      },

      version: {
        enumerable: true,
        get: () => VERSION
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

      fatalLockScope: {
        enumerable: true,
        get: () => "CURRENT_PAGE_LIFETIME"
      },

      layer1Ready: {
        enumerable: true,
        get: () => state.layer1Ready
      },

      layer3Connected: {
        enumerable: true,
        get: () => state.layer3Connected
      },

      databaseReady: {
        enumerable: true,
        get: () => state.databaseReady
      },

      failures: {
        enumerable: true,
        get: () => Object.freeze([
          ...state.failures
        ])
      },

      checks: {
        enumerable: true,
        get: () => Object.freeze([
          ...state.checks
        ])
      },

      timestamp: {
        enumerable: true,
        get: () => Date.now()
      }
    });

    return Object.freeze(report);
  }

  const reportView = createReportView();

  function publish() {
    try {
      const descriptor =
        Object.getOwnPropertyDescriptor(
          window,
          REPORT_GLOBAL
        );

      if (!descriptor) {
        Object.defineProperty(
          window,
          REPORT_GLOBAL,
          {
            configurable: false,
            enumerable: false,
            writable: false,
            value: reportView
          }
        );
      }
    } catch {
      // Reporting errors must not unlock the system.
    }

    return reportView;
  }

  function fail(reason) {
    if (state.fatalLocked) {
      return;
    }

    state.fatalLocked = true;
    state.locked = true;
    state.ready = false;

    const safeReason = String(
      reason || "Unknown security failure"
    ).slice(0, 500);

    state.failures.push(safeReason);

    if (state.failures.length > CONFIG.maxFailures) {
      state.failures.shift();
    }

    record(
      "Security failure",
      "BLOCKED",
      safeReason
    );

    publish();

    try {
      window.dispatchEvent(
        new CustomEvent("bb-ledger-locked", {
          detail: {
            reason: safeReason
          }
        })
      );
    } catch {
      // System remains locked.
    }
  }

  function assertReady() {
    // Check Layer 2 internal readiness first.
    if (
      !state.ready ||
      state.locked ||
      state.fatalLocked ||
      !state.layer1Ready ||
      !state.databaseReady
    ) {
      throw new Error(
        "LEDGER DETECTIVE is locked."
      );
    }

    // Re-read the current Layer 1 security report.
    const report = readLayer1Report();

    // Fail closed if Layer 1 is no longer ready.
    if (!isLayer1ReportReady(report)) {
      fail(
        "Layer 1 readiness verification failed during operation."
      );

      throw new Error(
        "LEDGER DETECTIVE locked: Layer 1 verification failed."
      );
    }
  }


  function readLayer1Report() {
    try {
      return window.BB_SECURITY_REPORT || null;
    } catch {
      return null;
    }
  }

  function isLayer1ReportReady(report) {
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

  /* =========================================
     SECURE RANDOM IDENTIFIERS
  ========================================= */

  function secureRandom(length = 32) {
    if (
      !window.crypto ||
      typeof window.crypto.getRandomValues !== "function"
    ) {
      throw new Error(
        "Secure random generator unavailable."
      );
    }

    if (
      !Number.isInteger(length) ||
      length < 1 ||
      length > 65536
    ) {
      throw new Error(
        "Invalid random byte length."
      );
    }

    return window.crypto.getRandomValues(
      new Uint8Array(length)
    );
  }

  function randomId() {
    const bytes = secureRandom(32);

    let binary = "";

    for (const byte of bytes) {
      binary += String.fromCharCode(byte);
    }

    return btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=/g, "");
  }

  function isValidRandomId(value) {
    return (
      typeof value === "string" &&
      /^[A-Za-z0-9_-]{43}$/.test(value)
    );
  }

  /* =========================================
     BASE64
  ========================================= */

  function bytesToBase64(bytes) {
    const input = new Uint8Array(bytes);

    let binary = "";

    for (let i = 0; i < input.length; i++) {
      binary += String.fromCharCode(input[i]);
    }

    return btoa(binary);
  }

  function base64ToBytes(value) {
    if (
      typeof value !== "string" ||
      value.length === 0 ||
      value.length > 256 ||
      value.length % 4 !== 0 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)
    ) {
      throw new Error(
        "Invalid Base64 encoding."
      );
    }

    let binary;

    try {
      binary = atob(value);
    } catch {
      throw new Error(
        "Base64 decoding failed."
      );
    }

    const bytes = Uint8Array.from(
      binary,
      character => character.charCodeAt(0)
    );

    if (bytesToBase64(bytes) !== value) {
      throw new Error(
        "Non-canonical Base64 encoding."
      );
    }

    return bytes;
  }

  /* =========================================
     STRICT ECDSA DER CONVERSION
  ========================================= */

  function derIntegerToFixedBytes(bytes) {
    if (
      !(bytes instanceof Uint8Array) ||
      bytes.length < 1 ||
      bytes.length > 33
    ) {
      throw new Error(
        "Invalid DER integer."
      );
    }

    if ((bytes[0] & 0x80) !== 0) {
      throw new Error(
        "Negative DER integer rejected."
      );
    }

    if (
      bytes.length > 1 &&
      bytes[0] === 0
    ) {
      if ((bytes[1] & 0x80) === 0) {
        throw new Error(
          "Non-canonical DER integer."
        );
      }

      bytes = bytes.slice(1);
    }

    if (
      bytes.length === 0 ||
      bytes.length > 32
    ) {
      throw new Error(
        "DER integer exceeds P-256 size."
      );
    }

    let nonZero = false;

    for (const byte of bytes) {
      if (byte !== 0) {
        nonZero = true;
        break;
      }
    }

    if (!nonZero) {
      throw new Error(
        "Zero DER integer rejected."
      );
    }

    const output = new Uint8Array(32);

    output.set(
      bytes,
      32 - bytes.length
    );

    return output;
  }

  function derSignatureToRaw(signature) {
    if (
      !(signature instanceof Uint8Array) ||
      signature.length < 8 ||
      signature.length > CONFIG.maxDerSignatureBytes
    ) {
      throw new Error(
        "Invalid DER signature size."
      );
    }

    let offset = 0;

    if (signature[offset++] !== 0x30) {
      throw new Error(
        "Invalid DER sequence."
      );
    }

    const sequenceLength = signature[offset++];

    if (
      sequenceLength >= 0x80 ||
      sequenceLength !== signature.length - offset
    ) {
      throw new Error(
        "Invalid DER sequence length."
      );
    }

    if (signature[offset++] !== 0x02) {
      throw new Error(
        "Invalid DER R integer."
      );
    }

    const rLength = signature[offset++];

    if (
      rLength < 1 ||
      rLength > 33 ||
      offset + rLength > signature.length
    ) {
      throw new Error(
        "Invalid DER R length."
      );
    }

    const r = signature.slice(
      offset,
      offset + rLength
    );

    offset += rLength;

    if (signature[offset++] !== 0x02) {
      throw new Error(
        "Invalid DER S integer."
      );
    }

    const sLength = signature[offset++];

    if (
      sLength < 1 ||
      sLength > 33 ||
      offset + sLength !== signature.length
    ) {
      throw new Error(
        "Invalid DER S length."
      );
    }

    const s = signature.slice(
      offset,
      offset + sLength
    );

    const rawR = derIntegerToFixedBytes(r);
    const rawS = derIntegerToFixedBytes(s);

    const output = new Uint8Array(64);

    output.set(rawR, 0);
    output.set(rawS, 32);

    return output;
  }

  function normalizeSignature(value) {
    const bytes = base64ToBytes(value);

    if (bytes.length === CONFIG.rawSignatureBytes) {
      return bytes;
    }

    return derSignatureToRaw(bytes);
  }

  /* =========================================
     CANONICAL JSON
  ========================================= */

  function canonicalJSON(
    value,
    depth = 0,
    seen = new WeakSet()
  ) {
    if (depth > CONFIG.maxObjectDepth) {
      throw new Error(
        "Message nesting limit exceeded."
      );
    }

    if (
      value === null ||
      typeof value === "string" ||
      typeof value === "boolean"
    ) {
      return JSON.stringify(value);
    }

    if (typeof value === "number") {
      if (!Number.isFinite(value)) {
        throw new Error(
          "Invalid numeric value."
        );
      }

      return JSON.stringify(value);
    }

    if (typeof value !== "object") {
      throw new Error(
        "Unsupported message data."
      );
    }

    if (seen.has(value)) {
      throw new Error(
        "Circular message data rejected."
      );
    }

    seen.add(value);

    try {
      if (Array.isArray(value)) {
        if (value.length > CONFIG.maxObjectKeys) {
          throw new Error(
            "Array size limit exceeded."
          );
        }

        const ownKeys = Reflect.ownKeys(value);

        if (
          ownKeys.some(
            key =>
              typeof key !== "string" ||
              (key !== "length" &&
                !/^(0|[1-9][0-9]*)$/.test(key))
          )
        ) {
          throw new Error(
            "Array extra properties rejected."
          );
        }

        const enumerableKeys = Object.keys(value);

        if (enumerableKeys.length !== value.length) {
          throw new Error(
            "Sparse arrays or hidden array properties rejected."
          );
        }

        const parts = [];

        for (let i = 0; i < value.length; i++) {
          const descriptor =
            Object.getOwnPropertyDescriptor(
              value,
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
            throw new Error(
              "Array accessor properties rejected."
            );
          }

          parts.push(
            canonicalJSON(
              descriptor.value,
              depth + 1,
              seen
            )
          );
        }

        return "[" + parts.join(",") + "]";
      }

      const prototype = Object.getPrototypeOf(value);

      if (
        prototype !== Object.prototype &&
        prototype !== null
      ) {
        throw new Error(
          "Unsupported message object."
        );
      }

      const ownKeys = Reflect.ownKeys(value);

      if (
        ownKeys.some(
          key => typeof key !== "string"
        )
      ) {
        throw new Error(
          "Symbol properties rejected."
        );
      }

      const keys = ownKeys.sort();

      if (keys.length > CONFIG.maxObjectKeys) {
        throw new Error(
          "Too many object properties."
        );
      }

      const parts = [];

      for (const key of keys) {
        if (
          key === "__proto__" ||
          key === "constructor" ||
          key === "prototype"
        ) {
          throw new Error(
            "Forbidden object property."
          );
        }

        const descriptor =
          Object.getOwnPropertyDescriptor(
            value,
            key
          );

        if (
          !descriptor ||
          !descriptor.enumerable ||
          !Object.prototype.hasOwnProperty.call(
            descriptor,
            "value"
          )
        ) {
          throw new Error(
            "Accessor or hidden properties are not allowed."
          );
        }

        parts.push(
          JSON.stringify(key) + ":" +
          canonicalJSON(
            descriptor.value,
            depth + 1,
            seen
          )
        );
      }

      return "{" + parts.join(",") + "}";

    } finally {
      seen.delete(value);
    }
  }

  function deepFreezeJSON(value) {
    if (
      value === null ||
      typeof value !== "object" ||
      Object.isFrozen(value)
    ) {
      return value;
    }

    for (const key of Object.keys(value)) {
      deepFreezeJSON(value[key]);
    }

    return Object.freeze(value);
  }

  function snapshotJSON(value) {
    return JSON.parse(
      canonicalJSON(value)
    );
  }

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
      actual.some(key => typeof key !== "string")
    ) {
      return false;
    }

    if (actual.length !== expectedKeys.length) {
      return false;
    }

    const sortedActual = actual.slice().sort();
    const sortedExpected = expectedKeys.slice().sort();

    for (let i = 0; i < sortedExpected.length; i++) {
      if (sortedActual[i] !== sortedExpected[i]) {
        return false;
      }

      const descriptor =
        Object.getOwnPropertyDescriptor(
          value,
          sortedActual[i]
        );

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

  /* =========================================
     CRYPTOGRAPHY
  ========================================= */

  async function sha256(data) {
    if (
      !window.crypto ||
      !window.crypto.subtle
    ) {
      throw new Error(
        "Web Crypto unavailable."
      );
    }

    const input = typeof data === "string"
      ? encoder.encode(data)
      : data;

    const digest = await window.crypto.subtle.digest(
      "SHA-256",
      input
    );

    return bytesToBase64(digest);
  }

  function validateMessage(message) {
    if (
      !message ||
      typeof message !== "object" ||
      Array.isArray(message)
    ) {
      throw new Error(
        "Invalid message."
      );
    }

    const serialized = canonicalJSON(message);

    if (
      encoder.encode(serialized).byteLength >
      CONFIG.maxMessageBytes
    ) {
      throw new Error(
        "Message size limit exceeded."
      );
    }

    return serialized;
  }

  /* =========================================
     INDEXEDDB OPEN + MIGRATION
  ========================================= */

  function openDatabase() {
    return new Promise((resolve, reject) => {
      if (!window.indexedDB) {
        reject(
          new Error("IndexedDB unavailable.")
        );
        return;
      }

      let settled = false;

      const request = window.indexedDB.open(
        CONFIG.database,
        CONFIG.databaseVersion
      );

      request.onupgradeneeded = () => {
        const db = request.result;
        const transaction = request.transaction;

        try {
          let replayStore;

          if (
            !db.objectStoreNames.contains(
              CONFIG.replayStore
            )
          ) {
            replayStore = db.createObjectStore(
              CONFIG.replayStore,
              {
                keyPath: "id"
              }
            );
          } else {
            replayStore = transaction.objectStore(
              CONFIG.replayStore
            );
          }

          if (
            !db.objectStoreNames.contains(
              CONFIG.metadataStore
            )
          ) {
            const metadataStore = db.createObjectStore(
              CONFIG.metadataStore,
              {
                keyPath: "key"
              }
            );

            const countRequest = replayStore.count();

            countRequest.onsuccess = () => {
              const putRequest = metadataStore.put({
                key: CONFIG.replayCounterKey,
                value: countRequest.result
              });

              putRequest.onerror = () => {
                try {
                  transaction.abort();
                } catch {
                  // Upgrade fails closed.
                }
              };
            };

            countRequest.onerror = () => {
              try {
                transaction.abort();
              } catch {
                // Upgrade fails closed.
              }
            };
          }

        } catch {
          try {
            transaction.abort();
          } catch {
            // Upgrade fails closed.
          }
        }
      };

      request.onsuccess = () => {
        const db = request.result;

        if (settled) {
          db.close();
          return;
        }

        settled = true;

        db.onversionchange = () => {
          db.close();
          state.databaseReady = false;

          fail(
            "Replay database version changed."
          );
        };

        db.onclose = () => {
          if (state.databaseReady) {
            state.databaseReady = false;

            fail(
              "Replay database connection closed."
            );
          }
        };

        resolve(db);
      };

      request.onerror = () => {
        if (settled) return;

        settled = true;

        reject(
          request.error ||
          new Error("Database open failed.")
        );
      };

      request.onblocked = () => {
        if (settled) return;

        settled = true;

        reject(
          new Error(
            "Database upgrade is blocked by another open connection."
          )
        );
      };
    });
  }

  /* =========================================
     REPLAY COUNTER RECONCILIATION
  ========================================= */

  function reconcileReplayCounter(db) {
    return new Promise((resolve, reject) => {
      let transaction;
      let failure = null;

      try {
        transaction = db.transaction(
          [
            CONFIG.replayStore,
            CONFIG.metadataStore
          ],
          "readwrite"
        );
      } catch {
        reject(
          new Error(
            "Replay reconciliation transaction unavailable."
          )
        );
        return;
      }

      const replayStore = transaction.objectStore(
        CONFIG.replayStore
      );

      const metadataStore = transaction.objectStore(
        CONFIG.metadataStore
      );

      const countRequest = replayStore.count();

      countRequest.onerror = () => {
        failure = new Error(
          "Replay record count reconciliation failed."
        );

        try {
          transaction.abort();
        } catch {
          // Already inactive.
        }
      };

      countRequest.onsuccess = () => {
        if (
          !Number.isSafeInteger(countRequest.result) ||
          countRequest.result < 0 ||
          countRequest.result > CONFIG.maxReplayRecords
        ) {
          failure = new Error(
            "Replay store is beyond its safe capacity."
          );

          try {
            transaction.abort();
          } catch {
            // Already inactive.
          }

          return;
        }

        const putRequest = metadataStore.put({
          key: CONFIG.replayCounterKey,
          value: countRequest.result
        });

        putRequest.onerror = () => {
          failure = new Error(
            "Replay counter reconciliation write failed."
          );

          try {
            transaction.abort();
          } catch {
            // Already inactive.
          }
        };
      };

      transaction.oncomplete = () => {
        resolve(true);
      };

      transaction.onabort = () => {
        reject(
          failure ||
          new Error(
            "Replay counter reconciliation aborted."
          )
        );
      };

      transaction.onerror = () => {
        // onabort handles the final result.
      };
    });
  }

  /* =========================================
     ATOMIC REPLAY PROTECTION
  ========================================= */

  function consumeReplayIds(messageId, nonce) {
    return new Promise((resolve, reject) => {
      const db = state.database;

      if (!db || !state.databaseReady) {
        reject(
          new Error(
            "Replay database unavailable."
          )
        );
        return;
      }

      if (
        !isValidRandomId(messageId) ||
        !isValidRandomId(nonce)
      ) {
        reject(
          new Error(
            "Invalid replay identifiers."
          )
        );
        return;
      }

      let transaction;
      let failure = null;
      let completed = false;

      function abortWith(error) {
        if (!failure) {
          failure = error;
        }

        try {
          transaction.abort();
        } catch {
          if (!completed) {
            completed = true;
            reject(failure);
          }
        }
      }

      try {
        transaction = db.transaction(
          [
            CONFIG.replayStore,
            CONFIG.metadataStore
          ],
          "readwrite"
        );
      } catch {
        reject(
          new Error(
            "Replay transaction unavailable."
          )
        );
        return;
      }

      const replayStore = transaction.objectStore(
        CONFIG.replayStore
      );

      const metadataStore = transaction.objectStore(
        CONFIG.metadataStore
      );

      const counterRequest = metadataStore.get(
        CONFIG.replayCounterKey
      );

      counterRequest.onerror = () => {
        abortWith(
          new Error(
            "Replay counter read failed."
          )
        );
      };

      counterRequest.onsuccess = () => {
        const counterRecord = counterRequest.result;

        if (
          !counterRecord ||
          !Number.isSafeInteger(counterRecord.value) ||
          counterRecord.value < 0 ||
          counterRecord.value > CONFIG.maxReplayRecords
        ) {
          abortWith(
            new Error(
              "Replay counter is invalid. Security locked."
            )
          );

          return;
        }

        if (
          counterRecord.value + 2 >
          CONFIG.maxReplayRecords
        ) {
          abortWith(
            new Error(
              "Replay storage capacity reached. Fail-closed protection active."
            )
          );

          return;
        }

        const nextCount = counterRecord.value + 2;

        const messageRequest = replayStore.add({
          id: "message:" + messageId
        });

        const nonceRequest = replayStore.add({
          id: "nonce:" + nonce
        });

        const updateCounterRequest = metadataStore.put({
          key: CONFIG.replayCounterKey,
          value: nextCount
        });

        messageRequest.onerror = () => {
          const duplicate =
            messageRequest.error &&
            messageRequest.error.name === "ConstraintError";

          abortWith(
            new Error(
              duplicate
                ? "Message ID has already been used."
                : "Message ID storage failed."
            )
          );
        };

        nonceRequest.onerror = () => {
          const duplicate =
            nonceRequest.error &&
            nonceRequest.error.name === "ConstraintError";

          abortWith(
            new Error(
              duplicate
                ? "Nonce has already been used."
                : "Nonce storage failed."
            )
          );
        };

        updateCounterRequest.onerror = () => {
          abortWith(
            new Error(
              "Replay counter update failed."
            )
          );
        };
      };

      transaction.oncomplete = () => {
        if (completed) return;

        completed = true;
        resolve(true);
      };

      transaction.onabort = () => {
        if (completed) return;

        completed = true;

        reject(
          failure ||
          new Error(
            "Replay transaction aborted."
          )
        );
      };

      transaction.onerror = () => {
        // IndexedDB abort event handles failure.
      };
    });
  }

  /* =========================================
     EPHEMERAL IDENTITY
  ========================================= */

  async function createEphemeralIdentity() {
    assertReady();

    const pair = await window.crypto.subtle.generateKey(
      {
        name: "ECDSA",
        namedCurve: "P-256"
      },
      false,
      ["sign", "verify"]
    );

    if (
      !pair.privateKey ||
      pair.privateKey.extractable !== false
    ) {
      throw new Error(
        "Non-extractable private key generation failed."
      );
    }

    const publicKey = await window.crypto.subtle.exportKey(
      "jwk",
      pair.publicKey
    );

    const identity = Object.freeze({
      publicKey: Object.freeze({
        kty: publicKey.kty,
        crv: publicKey.crv,
        x: publicKey.x,
        y: publicKey.y
      })
    });

    state.identities.set(
      identity,
      pair.privateKey
    );

    return identity;
  }

  /* =========================================
     MESSAGE ENVELOPE VALIDATION
  ========================================= */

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

  const PACKET_KEYS = Object.freeze([
    "envelope",
    "signature"
  ]);

  function validateEnvelopeShape(envelope) {
    if (
      !hasExactKeys(envelope, ENVELOPE_KEYS)
    ) {
      throw new Error(
        "Invalid envelope schema."
      );
    }

    if (
      envelope.version !== 3 ||
      envelope.algorithm !== "ECDSA-P256-SHA256"
    ) {
      throw new Error(
        "Unsupported message protocol."
      );
    }

    if (
      !isValidRandomId(envelope.messageId) ||
      !isValidRandomId(envelope.nonce)
    ) {
      throw new Error(
        "Invalid one-time identifiers."
      );
    }

    if (
      !Number.isSafeInteger(envelope.timestamp) ||
      !Number.isSafeInteger(envelope.expiresAt)
    ) {
      throw new Error(
        "Invalid message timestamps."
      );
    }

    if (
      envelope.expiresAt - envelope.timestamp !==
      CONFIG.maxMessageAge
    ) {
      throw new Error(
        "Invalid message expiration interval."
      );
    }

    if (
      !hasExactKeys(
        envelope.senderPublicKey,
        ["kty", "crv", "x", "y"]
      )
    ) {
      throw new Error(
        "Invalid sender public key schema."
      );
    }

    validatePublicJWK(envelope.senderPublicKey);

    validateMessage(envelope.payload);

    return true;
  }

  /* =========================================
     MESSAGE SIGNING
  ========================================= */

  async function signMessage(payload, identity) {
    assertReady();

    if (
      !identity ||
      typeof identity !== "object"
    ) {
      throw new Error(
        "Signing identity required."
      );
    }

    const privateKey = state.identities.get(identity);

    if (
      !privateKey ||
      privateKey.extractable !== false ||
      privateKey.type !== "private"
    ) {
      throw new Error(
        "Unknown or invalid signing identity."
      );
    }

    const serializedPayload = validateMessage(payload);
    const payloadSnapshot = JSON.parse(serializedPayload);

    const now = Date.now();

    if (!Number.isSafeInteger(now)) {
      throw new Error(
        "System timestamp is invalid."
      );
    }

    const envelope = {
      version: 3,
      algorithm: "ECDSA-P256-SHA256",

      messageId: randomId(),
      nonce: randomId(),

      timestamp: now,
      expiresAt: now + CONFIG.maxMessageAge,

      senderPublicKey: identity.publicKey,

      payload: payloadSnapshot
    };

    validateEnvelopeShape(envelope);

    const signedData = canonicalJSON(envelope);
    const signedBytes = encoder.encode(signedData);

    if (
      signedBytes.byteLength > CONFIG.maxMessageBytes
    ) {
      throw new Error(
        "Complete signed envelope exceeds size limit."
      );
    }

    assertReady();

    const signature = await window.crypto.subtle.sign(
      {
        name: "ECDSA",
        hash: "SHA-256"
      },
      privateKey,
      signedBytes
    );

    assertReady();

    const signatureBytes = new Uint8Array(signature);

    if (
      signatureBytes.length !== CONFIG.rawSignatureBytes
    ) {
      throw new Error(
        "Unexpected ECDSA signature format."
      );
    }

    return Object.freeze({
      envelope: deepFreezeJSON(envelope),
      signature: bytesToBase64(signatureBytes)
    });
  }

  /* =========================================
     PUBLIC KEY VALIDATION
  ========================================= */

  function validatePublicJWK(jwk) {
    if (
      !jwk ||
      typeof jwk !== "object" ||
      Array.isArray(jwk) ||
      jwk.kty !== "EC" ||
      jwk.crv !== "P-256" ||
      typeof jwk.x !== "string" ||
      typeof jwk.y !== "string" ||
      Object.prototype.hasOwnProperty.call(jwk, "d")
    ) {
      throw new Error(
        "Invalid public key."
      );
    }

    if (
      !hasExactKeys(jwk, [
        "kty",
        "crv",
        "x",
        "y"
      ])
    ) {
      throw new Error(
        "Unexpected public key property."
      );
    }

    if (
      !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) ||
      !/^[A-Za-z0-9_-]{43}$/.test(jwk.y)
    ) {
      throw new Error(
        "Invalid P-256 public key coordinates."
      );
    }

    return Object.freeze({
      kty: "EC",
      crv: "P-256",
      x: jwk.x,
      y: jwk.y
    });
  }

  async function importPublicKey(jwk) {
    const normalized = validatePublicJWK(jwk);

    return window.crypto.subtle.importKey(
      "jwk",
      normalized,
      {
        name: "ECDSA",
        namedCurve: "P-256"
      },
      false,
      ["verify"]
    );
  }

  async function fingerprintPublicKey(jwk) {
    const normalized = validatePublicJWK(jwk);

    return sha256(
      canonicalJSON(normalized)
    );
  }

  /* =========================================
     PEER TRUST
  ========================================= */

  async function trustPeer(
    jwk,
    expectedFingerprint
  ) {
    assertReady();

    const normalized = validatePublicJWK(jwk);

    if (
      typeof expectedFingerprint !== "string" ||
      expectedFingerprint.length > 100
    ) {
      throw new Error(
        "Expected peer fingerprint is required."
      );
    }

    const fingerprint = await fingerprintPublicKey(
      normalized
    );

    if (fingerprint !== expectedFingerprint) {
      throw new Error(
        "Peer fingerprint verification failed."
      );
    }

    await importPublicKey(normalized);

    assertReady();

    state.trustedPeers.set(
      fingerprint,
      Object.freeze({
        publicKey: normalized
      })
    );

    record(
      "Peer trust",
      "VERIFIED",
      "Fingerprint matched the independently supplied value."
    );

    publish();

    return fingerprint;
  }

  function revokePeer(fingerprint) {
    assertReady();

    if (
      typeof fingerprint !== "string" ||
      fingerprint.length > 100
    ) {
      throw new Error(
        "Invalid peer fingerprint."
      );
    }

    const removed = state.trustedPeers.delete(
      fingerprint
    );

    if (removed) {
      record(
        "Peer trust",
        "REVOKED",
        "Peer trust removed from memory."
      );
    }

    publish();

    return removed;
  }

  /* =========================================
     SIGNED MESSAGE VERIFICATION
  ========================================= */

  async function verifyAndConsume(
    packet,
    expectedFingerprint
  ) {
    assertReady();

    if (
      !packet ||
      typeof packet !== "object" ||
      Array.isArray(packet)
    ) {
      throw new Error(
        "Invalid signed packet."
      );
    }

    if (!hasExactKeys(packet, PACKET_KEYS)) {
      throw new Error(
        "Unexpected signed packet properties."
      );
    }

    const packetSnapshot = snapshotJSON(packet);

    if (
      typeof packetSnapshot.signature !== "string"
    ) {
      throw new Error(
        "Invalid signature field."
      );
    }

    const envelope = packetSnapshot.envelope;

    validateEnvelopeShape(envelope);

    const signedData = canonicalJSON(envelope);
    const signedBytes = encoder.encode(signedData);

    const packetBytes = encoder.encode(
      canonicalJSON(packetSnapshot)
    ).byteLength;

    if (
      signedBytes.byteLength > CONFIG.maxMessageBytes ||
      packetBytes > CONFIG.maxMessageBytes + 512
    ) {
      throw new Error(
        "Signed packet exceeds size limit."
      );
    }

    const now = Date.now();

    if (
      envelope.timestamp > now + CONFIG.maxFutureSkew
    ) {
      throw new Error(
        "Message timestamp is in the future."
      );
    }

    if (
      envelope.expiresAt <= now ||
      now - envelope.timestamp > CONFIG.maxMessageAge
    ) {
      throw new Error(
        "Message expired."
      );
    }

    const signatureBytes = normalizeSignature(
      packetSnapshot.signature
    );

    const senderKey = validatePublicJWK(
      envelope.senderPublicKey
    );

    const fingerprint = await fingerprintPublicKey(
      senderKey
    );

    if (
      typeof expectedFingerprint !== "string" ||
      fingerprint !== expectedFingerprint
    ) {
      throw new Error(
        "Sender fingerprint mismatch."
      );
    }

    const trusted = state.trustedPeers.get(
      fingerprint
    );

    if (!trusted) {
      throw new Error(
        "Unknown or untrusted sender."
      );
    }

    if (
      canonicalJSON(trusted.publicKey) !==
      canonicalJSON(senderKey)
    ) {
      throw new Error(
        "Sender key does not match trusted peer."
      );
    }

    const publicKey = await importPublicKey(
      senderKey
    );

    assertReady();

    const valid = await window.crypto.subtle.verify(
      {
        name: "ECDSA",
        hash: "SHA-256"
      },
      publicKey,
      signatureBytes,
      signedBytes
    );

    if (!valid) {
      throw new Error(
        "Digital signature verification failed."
      );
    }

    assertReady();

    await consumeReplayIds(
      envelope.messageId,
      envelope.nonce
    );

    assertReady();

    record(
      "Replay protection",
      "ACCEPTED",
      "Signature verified and both identifiers consumed atomically."
    );

    return Object.freeze({
      valid: true,

      messageId: envelope.messageId,
      timestamp: envelope.timestamp,

      payload: deepFreezeJSON(
        snapshotJSON(envelope.payload)
      ),

      senderFingerprint: fingerprint
    });
  }

  /* =========================================
     CHUNKED FILE INSPECTION
  ========================================= */

  const FILE_RULES = Object.freeze({
    maxBytes: CONFIG.maxFileBytes,
    chunkBytes: CONFIG.fileChunkBytes,

    blockedExtensions: Object.freeze([
      "exe",
      "dll",
      "bat",
      "cmd",
      "com",
      "msi",
      "scr",
      "ps1",
      "vbs",
      "js",
      "jar",
      "apk",
      "sh",
      "hta",
      "reg",
      "php",
      "cgi",
      "pl",
      "py"
    ])
  });

  async function inspectFile(file) {
    assertReady();

    if (
      typeof File === "undefined" ||
      !(file instanceof File)
    ) {
      throw new Error(
        "Valid File object required."
      );
    }

    if (
      !Number.isSafeInteger(file.size) ||
      file.size <= 0 ||
      file.size > FILE_RULES.maxBytes
    ) {
      throw new Error(
        "File size rejected."
      );
    }

    const name = String(file.name || "unnamed")
      .replace(/[\u0000-\u001f\u007f]/g, "")
      .slice(0, 255);

    const extension = name.includes(".")
      ? name.split(".").pop().toLowerCase()
      : "";

    if (
      FILE_RULES.blockedExtensions.includes(extension)
    ) {
      record(
        "File inspection",
        "QUARANTINED",
        "Blocked file extension."
      );

      return Object.freeze({
        eligibleForReview: false,

        status: "QUARANTINED",
        trust: "UNTRUSTED",

        name,
        size: file.size,

        reason: "Blocked file extension."
      });
    }

    const chunkHashes = [];
    let firstHeader = null;

    for (
      let offset = 0;
      offset < file.size;
      offset += FILE_RULES.chunkBytes
    ) {
      assertReady();

      const end = Math.min(
        offset + FILE_RULES.chunkBytes,
        file.size
      );

      const chunk = await file
        .slice(offset, end)
        .arrayBuffer();

      if (
        chunk.byteLength !== end - offset
      ) {
        throw new Error(
          "File chunk read integrity failed."
        );
      }

      if (offset === 0) {
        firstHeader = new Uint8Array(
          chunk.slice(
            0,
            Math.min(32, chunk.byteLength)
          )
        );
      }

      chunkHashes.push(
        await sha256(chunk)
      );
    }

    const fileSignature = Array.from(
      firstHeader || new Uint8Array(0)
    )
      .map(byte =>
        byte.toString(16).padStart(2, "0")
      )
      .join("");

    const chunkedFingerprint = await sha256(
      "BB-LOCK-CHAIN-FILE-CHUNK-HASH-V1\n" +
      String(file.size) +
      "\n" +
      chunkHashes.join("\n")
    );

    record(
      "File inspection",
      "UNSCANNED",
      "Chunked fingerprint generated; antivirus not performed."
    );

    return Object.freeze({
      eligibleForReview: true,

      status: "UNSCANNED",
      trust: "UNTRUSTED",

      name,
      size: file.size,

      declaredType: file.type || "unknown",
      extension,

      fileSignature,

      chunkedFingerprint,
      chunkCount: chunkHashes.length,

      fingerprintAlgorithm:
        "BB-LOCK-CHAIN-FILE-CHUNK-HASH-V1",

      reason:
        "Fingerprint generated. This is not an antivirus verdict."
    });
  }

  /* =========================================
     TEXT VALIDATION
  ========================================= */

  function validateTextInput(value) {
    assertReady();

    if (typeof value !== "string") {
      throw new Error(
        "Text input required."
      );
    }

    if (value.length > CONFIG.maxTextLength) {
      throw new Error(
        "Input length exceeded."
      );
    }

    if (value.includes("\u0000")) {
      throw new Error(
        "Null byte rejected."
      );
    }

    return value;
  }

  /* =========================================
     PRIVACY STATUS
  ========================================= */

  function getPrivacyStatus() {
    return Object.freeze({
      analytics: false,
      trackingCookies: false,
      trackingIdentifiers: false,
      thirdPartyRequests: false,

      persistentUserIdentity: false,

      messageIds: "RANDOM_256_BIT_ONE_TIME",
      nonces: "RANDOM_256_BIT_ONE_TIME",

      replayStorage:
        "LOCAL_INDEXEDDB_RANDOM_IDS_ONLY",

      replayRecordsContainPersonalData: false,
      replayRecordsContainTimestamps: false,

      replayRecordsWrittenToBlockchain: false,

      replayCapacity: CONFIG.maxReplayRecords,

      replayCapacityPolicy:
        "FAIL_CLOSED_NO_AUTOMATIC_DELETION",

      replayCounter:
        "ATOMIC_INDEXEDDB_METADATA_COUNTER",

      replayCountScan:
        "STARTUP_RECONCILIATION_ONLY",

      peerTrust:
        "EXPLICIT_FINGERPRINT_REQUIRED",

      peerTrustPersistence:
        "MEMORY_ONLY",

      fatalLockScope:
        "CURRENT_PAGE_LIFETIME",

      geolocation:
        "NOT_IMPLEMENTED_IN_LAYER_2",

      webrtcIpProtection:
        "NETWORK_CONFIGURATION_REQUIRED",

      torEnforcement:
        "TOR_NETWORK_REQUIRED",

      malwareScanning:
        "REAL_SCANNER_REQUIRED",

      distributedReplayProtection:
        "LAYER_3_NODE_VALIDATION_REQUIRED",

      fileInspection:
        "CHUNKED_FINGERPRINT_ONLY"
    });
  }

  /* =========================================
     LAYER 3 ADAPTER
  ========================================= */

  function connectLayer3(adapter) {
    assertReady();

    if (
      !adapter ||
      typeof adapter !== "object" ||
      typeof adapter.registerSecurity !== "function"
    ) {
      throw new Error(
        "Invalid Layer 3 adapter."
      );
    }

    if (state.layer3Connected) {
      throw new Error(
        "Layer 3 is already connected."
      );
    }

    const securityInterface = Object.freeze({
      version: VERSION,

      createEphemeralIdentity,
      signMessage,
      verifyAndConsume,

      fingerprintPublicKey,
      trustPeer,
      revokePeer,

      inspectFile,
      validateTextInput,

      getPrivacyStatus
    });

    adapter.registerSecurity(securityInterface);

    state.layer3Connected = true;

    record(
      "Layer 3 integration",
      "CONNECTED",
      "Layer 3 security adapter registered."
    );

    publish();

    return true;
  }

  /* =========================================
     STARTUP UNLOCK
  ========================================= */

  function unlockIfReady() {
    if (
      !state.layer1Ready ||
      !state.databaseReady ||
      state.fatalLocked
    ) {
      state.locked = true;
      state.ready = false;

      publish();

      return false;
    }

    const wasReady = state.ready;

    state.locked = false;
    state.ready = true;

    if (!wasReady) {
      record(
        "Layer 2",
        "READY",
        "Layer 1 and local replay database verified."
      );

      publish();

      try {
        window.dispatchEvent(
          new CustomEvent("bb-ledger-ready", {
            detail: {
              version: VERSION
            }
          })
        );
      } catch {
        // Internal readiness remains established.
      }
    } else {
      publish();
    }

    return true;
  }

  /* =========================================
     LAYER 1 INTEGRATION
  ========================================= */

  function onLayer1Ready() {
    if (state.fatalLocked) {
      return;
    }

    const report = readLayer1Report();

    if (!isLayer1ReportReady(report)) {
      fail(
        "Layer 1 did not report a valid ready state."
      );

      return;
    }

    state.layer1Ready = true;

    record(
      "Layer 1 integration",
      "VERIFIED",
      "Layer 1 readiness report accepted."
    );

    unlockIfReady();
  }

  function onLayer1Locked(event) {
    const reason =
      event &&
      event.detail &&
      typeof event.detail.reason === "string"
        ? event.detail.reason
        : "Layer 1 security locked.";

    fail(
      "Layer 1 locked: " + reason
    );
  }

  /* =========================================
     INITIALIZATION
  ========================================= */

  async function initialize() {
    if (state.initialized) {
      return;
    }

    state.initialized = true;

    try {
      if (
        !window.isSecureContext ||
        !window.crypto ||
        !window.crypto.subtle ||
        !window.crypto.getRandomValues
      ) {
        throw new Error(
          "Secure browser cryptography unavailable."
        );
      }

      if (!window.indexedDB) {
        throw new Error(
          "IndexedDB unavailable."
        );
      }

      state.database = await openDatabase();

      if (state.fatalLocked) {
        state.database.close();
        return;
      }

      await reconcileReplayCounter(
        state.database
      );

      if (state.fatalLocked) {
        state.database.close();
        return;
      }

      state.databaseReady = true;

      record(
        "Replay database",
        "READY",
        "Local atomic replay database initialized."
      );

      record(
        "Replay counter",
        "READY",
        "Metadata counter reconciled at startup."
      );

      record(
        "Replay privacy",
        "READY",
        "Only random message IDs and nonces are stored locally."
      );

      record(
        "Blockchain privacy",
        "READY",
        "Replay records are not written to blockchain."
      );

      record(
        "Cryptography",
        "READY",
        "ECDSA P-256, SHA-256 and secure random available."
      );

      record(
        "One-time identifiers",
        "READY",
        "256-bit random message IDs and nonces enabled."
      );

      record(
        "Peer authentication",
        "LOCKED",
        "Unknown peers require independently verified fingerprints."
      );

      record(
        "File inspection",
        "READY",
        "Chunk-based fingerprint enabled."
      );

      record(
        "Antivirus",
        "NOT_CONNECTED",
        "No real antivirus scanner is connected."
      );

      record(
        "Tor",
        "NOT_ENFORCED",
        "Tor routing requires network architecture."
      );

      const report = readLayer1Report();

      if (report) {
        if (isLayer1ReportReady(report)) {
          state.layer1Ready = true;

          record(
            "Layer 1 startup",
            "VERIFIED",
            "Existing Layer 1 report is ready."
          );
        } else {
          fail(
            "Layer 1 is not ready or is already locked."
          );

          return;
        }
      } else {
        record(
          "Layer 1 startup",
          "WAITING",
          "Waiting for Layer 1 readiness event."
        );
      }

      unlockIfReady();

    } catch (error) {
      fail(
        error && error.message
          ? error.message
          : "Layer 2 initialization failed."
      );
    }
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
        !state.fatalLocked
      );
    },

    get status() {
      return publish();
    },

    createEphemeralIdentity,
    signMessage,
    verifyAndConsume,

    fingerprintPublicKey,
    trustPeer,
    revokePeer,

    inspectFile,
    validateTextInput,

    getPrivacyStatus,
    connectLayer3
  });

  Object.defineProperty(
    window,
    GLOBAL,
    {
      configurable: false,
      enumerable: false,
      writable: false,
      value: API
    }
  );

  /* =========================================
     EVENT LISTENERS
  ========================================= */

  window.addEventListener(
    "bb-security-ready",
    onLayer1Ready
  );

  window.addEventListener(
    "bb-security-locked",
    onLayer1Locked
  );

  /* =========================================
     EXISTING LAYER 1 REPORT
  ========================================= */

  const existingReport = readLayer1Report();

  if (existingReport) {
    if (isLayer1ReportReady(existingReport)) {
      state.layer1Ready = true;

      record(
        "Layer 1 startup",
        "VERIFIED",
        "Layer 1 was already ready."
      );
    } else {
      fail(
        "Layer 1 was not ready at startup."
      );
    }
  } else {
    record(
      "Layer 1 startup",
      "WAITING",
      "Waiting for Layer 1 readiness report."
    );
  }

  publish();
  initialize();

})();
