
(() => {
  "use strict";

  const style = document.createElement("style");
  style.textContent = `
    #bb-app {
      position: fixed;
      inset: 0;
      z-index: 100;
      display: none;
      overflow-y: auto;
      background: #080b10;
      color: #e8edf5;
      font-family: Arial, sans-serif;
    }
    #bb-app * { box-sizing: border-box; }
    .bb-wrap { max-width: 600px; min-height: 100%; margin: auto; padding: 18px 15px 90px; }
    .bb-header { display:flex; align-items:center; justify-content:space-between; padding:12px 0 20px; border-bottom:1px solid #202a38; }
    .bb-brand { display:flex; align-items:center; gap:10px; font-size:17px; font-weight:700; }
    .bb-mark { width:34px; height:34px; object-fit:contain; border-radius:8px; }
    .bb-status { color:#91b6a2; font-size:12px; }
    .bb-title { margin:24px 0 8px; font-size:23px; }
    .bb-sub { color:#9ba8b8; font-size:13px; line-height:1.6; }
    .bb-card { margin-top:15px; padding:17px; border:1px solid #273345; border-radius:13px; background:#0e141e; }
    .bb-card h3 { margin:0 0 8px; font-size:16px; }
    .bb-card p { color:#aab5c4; font-size:13px; line-height:1.6; }
    .bb-grid { display:grid; grid-template-columns:1fr 1fr; gap:11px; margin-top:15px; }
    .bb-tile { min-height:105px; padding:15px; text-align:left; border:1px solid #273345; border-radius:12px; background:#101824; color:#e8edf5; cursor:pointer; }
    .bb-tile strong { display:block; margin-bottom:8px; font-size:15px; }
    .bb-tile span { color:#9ba8b8; font-size:12px; }
    .bb-button { width:100%; padding:13px; margin-top:12px; border:1px solid #477ba8; border-radius:9px; background:#183653; color:#fff; font-size:14px; font-weight:700; cursor:pointer; }
    .bb-button.secondary { background:#151d29; border-color:#344256; }
    .bb-input { width:100%; padding:14px; margin-top:10px; border:1px solid #344256; border-radius:9px; background:#080d15; color:#fff; font-size:16px; outline:none; }
    .bb-code { margin:15px 0; padding:20px 10px; border:1px dashed #6686a7; border-radius:10px; text-align:center; font-size:30px; letter-spacing:7px; font-weight:700; color:#d9e9ff; }
    .bb-note { margin-top:12px; color:#9ba8b8; font-size:12px; line-height:1.6; }
    .bb-nav { position:fixed; bottom:0; left:0; right:0; display:flex; justify-content:center; gap:4px; padding:10px 5px max(10px, env(safe-area-inset-bottom)); background:#0b111a; border-top:1px solid #273345; }
    .bb-nav button { flex:1; max-width:110px; padding:10px 3px; border:0; border-radius:8px; background:transparent; color:#aab5c4; font-size:11px; cursor:pointer; }
    .bb-nav button.active { background:#1b2a3c; color:#fff; }
    .bb-page { display:none; }
    .bb-page.active { display:block; }
    .bb-empty { padding:25px 10px; text-align:center; color:#9ba8b8; font-size:13px; line-height:1.7; }
    .bb-back { padding:8px 0; border:0; background:transparent; color:#b9c9dc; cursor:pointer; }
    @media(max-width:360px) { .bb-grid { grid-template-columns:1fr; } }
  `;
  document.head.appendChild(style);

  const app = document.createElement("div");
  app.id = "bb-app";
  app.innerHTML = `
    <div class="bb-wrap">
      <header class="bb-header">
        <div class="bb-brand">
          <img class="bb-mark" src="./public/bb-mask-1.png" alt="">
          <span>BB LOCK CHAIN</span>
        </div>
        <span class="bb-status">Privacy Interface</span>
      </header>

      <section class="bb-page active" data-page="home">
        <h1 class="bb-title">Security Dashboard</h1>
        <p class="bb-sub">আপনার ডিভাইস ও নিরাপত্তা ব্যবস্থার সারাংশ।</p>

        <div class="bb-card">
          <h3>Network Security</h3>
          <p id="bb-tor-status">Tor connection এখনো যাচাই করা হয়নি।</p>
          <p class="bb-note">এই UI নিজে Tor সংযোগ নিশ্চিত করে না।</p>
        </div>

        <div class="bb-grid">
          <button class="bb-tile" data-open="p2p"><strong>P2P Network</strong><span>Peer সংযোগ ও Pairing</span></button>
          <button class="bb-tile" data-open="blocks"><strong>Blocks</strong><span>ব্লক ও যাচাইয়ের তথ্য</span></button>
          <button class="bb-tile" data-open="chat"><strong>Secure Chat</strong><span>ব্যক্তিগত টেক্সট যোগাযোগ</span></button>
          <button class="bb-tile" data-open="profile"><strong>Profile</strong><span>ডিভাইস পরিচয় ও প্রোফাইল</span></button>
          <button class="bb-tile" data-open="security"><strong>Security Center</strong><span>নিরাপত্তা সেটিংস</span></button>
          <button class="bb-tile" data-open="settings"><strong>Settings</strong><span>Privacy ও অ্যাপ সেটিংস</span></button>
        </div>
      </section>

      <section class="bb-page" data-page="p2p">
        <button class="bb-back" data-open="home">← Home</button>
        <h1 class="bb-title">P2P Network</h1>
        <p class="bb-sub">অন্য ডিভাইসের সঙ্গে নিরাপদ Peer pairing শুরু করুন।</p>

        <div class="bb-card">
          <h3>আপনার ৮ সংখ্যার Pairing Code</h3>
          <div class="bb-code" id="bb-pair-code">--------</div>
          <p id="bb-code-expiry">কোড তৈরি করা হয়নি।</p>
          <button class="bb-button" id="bb-generate">Generate New Code</button>
          <p class="bb-note">কোডটি ৫ মিনিট পর মেয়াদোত্তীর্ণ হবে। এটি Master Key নয় এবং একা পরিচয় যাচাই করে না।</p>
        </div>

        <div class="bb-card">
          <h3>অন্য Peer-এর কোড</h3>
          <input class="bb-input" id="bb-peer-code" inputmode="numeric" maxlength="8" placeholder="৮ সংখ্যার কোড লিখুন">
          <button class="bb-button secondary" id="bb-peer-request">Connection Request</button>
          <p class="bb-note" id="bb-peer-result">এখানে Peer-এর কোড লিখুন।</p>
        </div>
      </section>

      <section class="bb-page" data-page="blocks">
        <button class="bb-back" data-open="home">← Home</button>
        <h1 class="bb-title">Blocks</h1>
        <p class="bb-sub">ব্লকের তালিকা ও যাচাইয়ের তথ্য।</p>
        <div class="bb-card">
          <h3>Block Explorer</h3>
          <div class="bb-empty">এখনো কোনো যাচাইকৃত ব্লক লোড করা হয়নি।<br>বাস্তব Block Engine যুক্ত হলে এখানে ব্লকের তথ্য দেখা যাবে।</div>
        </div>
      </section>

      <section class="bb-page" data-page="chat">
        <button class="bb-back" data-open="home">← Home</button>
        <h1 class="bb-title">Secure Chat</h1>
        <p class="bb-sub">শুধু টেক্সট মেসেজ। Voice ও Call ফিচার নেই।</p>
        <div class="bb-card">
          <div class="bb-empty">এখনো কোনো যাচাইকৃত Peer Conversation নেই।<br>P2P পরিচয় যাচাই ও E2E Transport যুক্ত হলে এখানে চ্যাট চালু হবে।</div>
        </div>
      </section>

      <section class="bb-page" data-page="profile">
        <button class="bb-back" data-open="home">← Home</button>
        <h1 class="bb-title">Profile</h1>
        <div class="bb-card">
          <h3>Device Profile</h3>
          <p>স্থায়ী Global User ID দেখানো বা তৈরি করা হচ্ছে না।</p>
          <p class="bb-note">ডিভাইস পরিচয় ও Master Key-এর নিরাপদ ব্যবস্থা পরবর্তী ধাপে যুক্ত হবে।</p>
        </div>
      </section>

      <section class="bb-page" data-page="security">
        <button class="bb-back" data-open="home">← Home</button>
        <h1 class="bb-title">Security Center</h1>
        <div class="bb-card">
          <h3>Security Verification</h3>
          <p>Tor, cryptographic identity, key storage ও peer verification এখনো আলাদাভাবে সংযুক্ত করতে হবে।</p>
        </div>
      </section>

      <section class="bb-page" data-page="settings">
        <button class="bb-back" data-open="home">← Home</button>
        <h1 class="bb-title">Settings</h1>
        <div class="bb-card">
          <h3>Privacy Settings</h3>
          <p>Language, privacy ও notification controls পরবর্তী ধাপে যুক্ত হবে।</p>
        </div>
      </section>
    </div>

    <nav class="bb-nav" aria-label="Main navigation">
      <button data-open="home" class="active">Home</button>
      <button data-open="p2p">P2P</button>
      <button data-open="blocks">Blocks</button>
      <button data-open="chat">Chat</button>
      <button data-open="profile">Profile</button>
    </nav>
  `;
  document.body.appendChild(app);

  function showPage(name) {
    app.querySelectorAll(".bb-page").forEach(page => {
      page.classList.toggle("active", page.dataset.page === name);
    });
    app.querySelectorAll(".bb-nav button").forEach(button => {
      button.classList.toggle("active", button.dataset.open === name);
    });
    app.scrollTop = 0;
  }

  app.addEventListener("click", event => {
    const button = event.target.closest("[data-open]");
    if (button) showPage(button.dataset.open);
  });

  let expiryTimer = null;

  function createPairingCode() {
    if (!window.crypto || !crypto.getRandomValues) {
      document.getElementById("bb-code-expiry").textContent =
        "এই ব্রাউজারে নিরাপদ Random Generator পাওয়া যায়নি।";
      return;
    }

    const random = new Uint32Array(1);
    const limit = Math.floor(4294967296 / 90000000) * 90000000;
    let value;

    do {
      crypto.getRandomValues(random);
      value = random[0];
    } while (value >= limit);

    const code = String(10000000 + (value % 90000000));
    const codeBox = document.getElementById("bb-pair-code");
    const expiryText = document.getElementById("bb-code-expiry");

    codeBox.textContent = code;
    const expiresAt = Date.now() + 5 * 60 * 1000;

    if (expiryTimer) clearInterval(expiryTimer);

    expiryTimer = setInterval(() => {
      const remaining = expiresAt - Date.now();

      if (remaining <= 0) {
        clearInterval(expiryTimer);
        expiryTimer = null;
        codeBox.textContent = "EXPIRED";
        expiryText.textContent = "কোডের মেয়াদ শেষ। নতুন কোড তৈরি করুন।";
        return;
      }

      const minutes = Math.floor(remaining / 60000);
      const seconds = Math.floor((remaining % 60000) / 1000);
      expiryText.textContent =
        `মেয়াদ বাকি: ${minutes}:${String(seconds).padStart(2, "0")}`;
    }, 1000);
  }

  document.getElementById("bb-generate")
    .addEventListener("click", createPairingCode);

  const peerInput = document.getElementById("bb-peer-code");
  peerInput.addEventListener("input", () => {
    peerInput.value = peerInput.value.replace(/[^0-9]/g, "").slice(0, 8);
  });

  document.getElementById("bb-peer-request")
    .addEventListener("click", () => {
      const result = document.getElementById("bb-peer-result");

      if (!/^[0-9]{8}$/.test(peerInput.value)) {
        result.textContent = "সঠিক ৮ সংখ্যার Peer Code লিখুন।";
        return;
      }

      result.textContent =
        "কোডের ফরম্যাট ঠিক আছে। বাস্তব Peer Discovery ও Tor Transport এখনো সংযুক্ত নয়; তাই সংযোগের দাবি করা হচ্ছে না।";
    });

  // Existing welcome animation and notice remain untouched.
  const welcome = document.getElementById("welcome");
  let welcomeWasShown = false;

  if (welcome) {
    const observer = new MutationObserver(() => {
      if (welcome.classList.contains("show")) {
        welcomeWasShown = true;
      } else if (welcomeWasShown) {
        app.style.display = "block";
        observer.disconnect();
      }
    });

    observer.observe(welcome, {
      attributes: true,
      attributeFilter: ["class"]
    });
  }
})();
