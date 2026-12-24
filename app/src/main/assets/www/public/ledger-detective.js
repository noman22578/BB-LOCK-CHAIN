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


if (
          !descriptor ||
          !descriptor.enumerable ||
          !Object.prototype.hasOwnProperty.call(
            descriptor,
            "value"
          )
        ) {
          throw new Error(
            "Object accessor properties rejected."
          );
        }

        parts.push(
          JSON.stringify(key) +
          ":" +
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

  /* =========================================
     MESSAGE VALIDATION
  ========================================= */

  function validateMessageSize(value) {
    const serialized = canonicalJSON(value);
    const size = encoder.encode(serialized).length;

    if (size > CONFIG.maxMessageBytes) {
      throw new Error(
        "Message exceeds maximum allowed size."
      );
    }

    return serialized;
  }

  function validateEnvelope(envelope) {
    if (
      !envelope ||
      typeof envelope !== "object" ||
      Array.isArray(envelope)
    ) {
      throw new Error(
        "Invalid message envelope."
      );
    }

    const allowedKeys = [
      "version",
      "id",
      "timestamp",
      "sender",
      "recipient",
      "payload",
      "signature"
    ];

    const keys = Object.keys(envelope);

    if (
      keys.length !== allowedKeys.length ||
      keys.some(key => !allowedKeys.includes(key))
    ) {
      throw new Error(
        "Unexpected envelope fields."
      );
    }

    if (envelope.version !== VERSION) {
      throw new Error(
        "Unsupported envelope version."
      );
    }

    if (!isValidRandomId(envelope.id)) {
      throw new Error(
        "Invalid message identifier."
      );
    }

    if (
      !Number.isSafeInteger(envelope.timestamp) ||
      envelope.timestamp <= 0
    ) {
      throw new Error(
        "Invalid message timestamp."
      );
    }

    const now = Date.now();

    if (
      envelope.timestamp > now + CONFIG.maxFutureSkew ||
      now - envelope.timestamp > CONFIG.maxMessageAge
    ) {
      throw new Error(
        "Message timestamp outside accepted window."
      );
    }

    if (
      typeof envelope.sender !== "string" ||
      envelope.sender.length < 16 ||
      envelope.sender.length > 128
    ) {
      throw new Error(
        "Invalid sender fingerprint."
      );
    }

    if (
      typeof envelope.recipient !== "string" ||
      envelope.recipient.length < 16 ||
      envelope.recipient.length > 128
    ) {
      throw new Error(
        "Invalid recipient fingerprint."
      );
    }

    if (
      typeof envelope.signature !== "string" ||
      envelope.signature.length > 256
    ) {
      throw new Error(
        "Invalid message signature."
      );
    }

    validateMessageSize(envelope.payload);

    return true;
  }

  /* =========================================
     INDEXEDDB
  ========================================= */

  function openDatabase() {
    return new Promise((resolve, reject) => {
      if (!window.indexedDB) {
        reject(
          new Error(
            "IndexedDB is unavailable."
          )
        );
        return;
      }

      let request;

      try {
        request = indexedDB.open(
          CONFIG.database,
          CONFIG.databaseVersion
        );
      } catch (error) {
        reject(error);
        return;
      }

      request.onupgradeneeded = event => {
        const database = event.target.result;

        if (
          !database.objectStoreNames.contains(
            CONFIG.replayStore
          )
        ) {
          database.createObjectStore(
            CONFIG.replayStore,
            {
              keyPath: "id"
            }
          );
        }

        if (
          !database.objectStoreNames.contains(
            CONFIG.metadataStore
          )
        ) {
          database.createObjectStore(
            CONFIG.metadataStore,
            {
              keyPath: "key"
            }
          );
        }
      };

      request.onsuccess = () => {
        const database = request.result;

        database.onversionchange = () => {
          try {
            database.close();
          } catch {
            // No action.
          }

          fail(
            "Ledger database version changed unexpectedly."
          );
        };

        database.onclose = () => {
          fail(
            "Ledger database connection closed."
          );
        };

        resolve(database);
      };

      request.onerror = () => {
        reject(
          request.error ||
          new Error(
            "Unable to open ledger database."
          )
        );
      };

      request.onblocked = () => {
        reject(
          new Error(
            "Ledger database upgrade is blocked."
          )
        );
      };
    });
  }

  function databaseTransaction(
    stores,
    mode,
    operation
  ) {
    assertReady();

    return new Promise((resolve, reject) => {
      let transaction;

      try {
        transaction = state.database.transaction(
          stores,
          mode
        );
      } catch (error) {
        reject(error);
        return;
      }

      let result;
      let operationError = null;

      transaction.oncomplete = () => {
        if (operationError) {
          reject(operationError);
        } else {
          resolve(result);
        }
      };

      transaction.onerror = () => {
        reject(
          transaction.error ||
          new Error(
            "Ledger transaction failed."
          )
        );
      };

      transaction.onabort = () => {
        reject(
          transaction.error ||
          new Error(
            "Ledger transaction aborted."
          )
        );
      };

      try {
        result = operation(transaction);
      } catch (error) {
        operationError = error;

        try {
          transaction.abort();
        } catch {
          reject(error);
        }
      }
    });
  }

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

