# Local database in the browser for a zero-knowledge (E2EE) finance web app: security and product trade-offs (as of December 2026)

Scope: whether and how an E2EE personal finance web app (Uangku web: Vue, `@uangku/core-crypto`, envelope v3 per field) should persist data in the browser (SQLite WASM on OPFS, or IndexedDB), and what comparable E2EE products do. Research done 2026-12-08; ~17 searches and fetches. Several vendor pages are old or not specific to the web client. Those cases are flagged.

## 1. What comparable E2EE / zero-knowledge web apps do for local persistence

### Takeaway
Password managers (Bitwarden, 1Password) keep only ciphertext on disk, or nothing, and hold decrypted data in memory only. Proton stores derived data (a search index) in IndexedDB re-encrypted with its own key, and its Pass offline mode is opt-in and Argon2-protected. Note-takers moved to full local databases with at-rest encryption (Notesnook uses SQLite plus SQLite3MultipleCiphers, Standard Notes encrypts all local payloads). The one local-first budgeting app, Actual Budget, keeps the local database **unencrypted** and E2EE covers sync only. No finance product in this set stores plaintext ledgers in the browser and also claims zero-knowledge at rest.

### Cited Findings
- **Bitwarden.** Data on the device "is encrypted and only decrypted when you unlock your vault"; decrypted data is held in memory and "never written to persistent storage." The web vault's data lives in browser Local Storage (inspectable under DevTools > Application). — [Bitwarden: Data storage](https://bitwarden.com/help/data-storage/)
- **Bitwarden.** When locked or logged out, vault data exists only on the server in encrypted form. Login downloads the encrypted vault and decrypts it locally, in memory. — [Bitwarden: Log in vs. Unlock](https://bitwarden.com/en-gb/help/understand-log-in-vs-unlock.md)
- **Bitwarden (community, not official).** An encrypted copy is kept in persistent storage while logged in, and logout purges it. — [Bitwarden community thread](https://community.bitwarden.com/t/is-the-database-deleted-after-closing-the-browser-with-the-extension/70194.md)
- **1Password web (staff replies, partly dated).** The web app gets encrypted data after SRP auth and decrypts it with WebCrypto in the browser. Only what is on screen is held decrypted in memory. The Secret Key is kept in browser local storage until it is cleared. A 6.x-era staff answer says the hosted web interface does not keep the vault in browser storage. The desktop app keeps an encrypted on-disk cache that sign-out removes. — [1Password community: Secret Key in browser storage](https://www.1password.community/1password-at-home-31/secret-key-unencrypted-within-browser-developer-settings-normal-behavior-24296); [1Password community: data when unlocked](https://www.1password.community/discussions/1password/data-when-1password-is-unlocked/74328/replies/74329); [discussions.agilebits.com: where is my data stored](https://discussions.agilebits.com/discussion/comment/346756)
- **1Password.** Browser-side security assumes "that you trust your web browser and your other browser extensions." — [1Password browser security](https://support.1password.com/1password-browser-security/)
- **Proton Mail web.** Content search builds a local index in IndexedDB. The plaintext and metadata are "encrypted again ... by a symmetric encryption key, using WebCrypto" and the ciphertext is stored in IDB. The index survives sign-out on that device, must be rebuilt per browser and device, and private mode may block it. — [Proton engineering: message content search](https://proton.me/blog/engineering-message-content-search); [Proton support: search message content](https://proton.me/support/search-message-content)
- **Proton Pass.** Offline access is on by default on mobile but must be enabled in settings on desktop and web. Proton describes the offline store as protected with Argon2. It is tied to paid plans, and users report it is read-only. Offline mode for browser extensions is on the 2026 roadmap. — [Proton support: Pass offline access](https://proton.me/ko/support/pass-offline-access); [Proton blog: Pass Windows app](https://proton.me/blog/fi/proton-pass-windows-app); [Proton Pass roadmap spring/summer 2026](https://proton.me/blog/pass-roadmap-spring-summer-2026); [Proton UserVoice: offline access](https://protonmail.uservoice.com/forums/953584-proton-pass/suggestions/47642750-offline-access) (user reports)
- **Standard Notes.** With an account, "all local data is encrypted by default," including key-value storage. A wrapped root key is stored locally as an encrypted payload, and items keys are encrypted with the master key. The team adopted WebCrypto plus IndexedDB for E2EE and offline search. — [Standard Notes: encryption](https://StandardNotes.org/help/security/encryption); [Standard Notes engineering post (DEV repost, dated)](https://dev.to/bitario/moving-beyond-localstorage)
- **Notesnook.** Item-level XChaCha20-Poly1305 encryption "only takes place when you sync". The browser key is stored in IndexedDB as a CryptoKey rather than as plain text. v3 added at-rest encryption "on all platforms" thanks to SQLite and sqlite-multiple-ciphers. — [Notesnook: how is my data encrypted](https://help.notesnook.com/how-is-my-data-encrypted); [Notesnook v3 announcement](https://blog.notesnook.com/introducing-notesnook-v3) (the web-specific VFS details were not confirmed from an official source)
- **Actual Budget.** E2EE is optional per budget file and encrypts changes before they leave the device, but "Data on your local device is still unencrypted," and full-disk encryption is recommended. Bank sync tokens are not covered by E2EE. Encryption cannot be turned off once enabled. — [Actual docs: sync and E2EE](https://actualbudget.org/docs/getting-started/sync/)
- **Actual Budget storage.** The web app stores each budget in IndexedDB through absurd-sql (needs SharedArrayBuffer) and is trialling a new browser storage backend. — [Actual docs: browser storage](https://actualbudget.org/docs/troubleshooting/browser-storage)
- **Signal Desktop** (Electron, not web, for reference). It uses an SQLCipher database whose key sat in plaintext in `config.json` until 2024, when it moved to Electron `safeStorage` (DPAPI, Keychain, or a Linux keyring). DPAPI only protects against other OS users. — [Signal-Desktop PR #6849](https://www.github.com/signalapp/Signal-Desktop/pull/6849); [BleepingComputer 2024](https://www.bleepingcomputer.com/news/security/signal-downplays-encryption-key-flaw-fixes-it-after-x-drama/?web_view=true); [Linux keyring migration write-up 2025](https://www.yingtongli.me/blog/2025/08/13/signal-secrets.html)

### Inferences
- There are two families. (a) **Vault apps** (Bitwarden, 1Password, Proton web): server is the source of truth, local data is ciphertext only or nothing, plaintext only in RAM. (b) **Local-first apps** (Actual, Notesnook, Standard Notes): a full local database, with at-rest protection ranging from none (Actual) to whole-DB encryption (Notesnook) to per-item encryption (Standard Notes).
- Signal's history shows the core lesson: an encrypted local DB is only as strong as where its key lives. Signal needed OS keychains, and a browser has no equivalent.
- For a product that markets "zero-knowledge," Actual's "local data is unencrypted" is the cautionary example. It is acceptable for a self-hosted, single-user desktop tool, but a poor fit for a web app used on shared or family devices.

### Gaps
- No current official 1Password or Bitwarden whitepaper section was fetched that details the **web vault's** browser storage (IndexedDB vs localStorage) as of 2026. The 1Password statements come from staff forum replies, some from older versions.
- How Proton Pass **web** protects its offline cache (key derivation, PIN, wipe) was not confirmed. The Argon2 statements come from desktop-app posts.
- Notesnook web's exact storage layer (OPFS vs IndexedDB VFS) and key placement for the web build were not confirmed from primary docs.
- Whether Actual's new browser storage backend changes encryption was not found.

## 2. Threats of storing decrypted vs encrypted data in OPFS/IndexedDB

### Takeaway
Browser storage gives no confidentiality. Anything in IndexedDB or OPFS can be read by XSS, by any extension with access to the origin, by anyone with the OS account, and by forensic tools after deletion. Plaintext finance data at rest therefore breaks the zero-knowledge promise on the device. Ciphertext-only storage, where the key never persists in a usable form, keeps most of it. Separately, storage is best-effort and can vanish (LRU eviction, Safari's 7-day rule, private mode), so a browser DB can never be the only copy.

### Cited Findings
- **OWASP.** Avoid storing sensitive data in client-side storage, since JavaScript, including XSS, can read it. "Do not assume IndexedDB provides confidentiality". Avoid storing session tokens, credentials or secrets there. A non-extractable CryptoKey does not guarantee protection of persisted keys from device access, and it does not stop hostile scripts from *using* the key. Treat data read back as untrusted, because XSS can write it. — [OWASP HTML5 Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html)
- **Where the key lives.** A Dec 2024 analysis argues that putting the encryption key in localStorage, IndexedDB or OPFS "just takes us in a circle," because the key sits on the same disk as the data. — [Browsertech Digest, 17 Dec 2024, via search snippet](https://buttondown.com/browsertech/archive/browsertech-digest-encrypting-offline-storage-for/) (the full article body could not be fetched)
- **RxDB (vendor with an interest).** States that IndexedDB is not encrypted at rest. — [RxDB: IndexedDB encryption](https://rxdb.info/articles/indexeddb/indexeddb-encryption.html)
- **Extensions.** 1Password says it assumes you trust your browser and other extensions. That is an explicit admission that extensions with page access are outside the threat model. — [1Password browser security](https://support.1password.com/1password-browser-security/)
- **Eviction.** Default storage is best-effort and evicted silently under storage pressure (LRU, per origin), or when all origins exceed the browser cap (Chrome 80% of disk). Eviction is all-or-nothing per origin (IndexedDB, Cache, OPFS together). `navigator.storage.persist()` exempts an origin. Firefox prompts the user, while Chrome and Safari grant or deny silently based on engagement. — [MDN: Storage quotas and eviction criteria](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria)
- **Quotas.** Chromium allows up to 60% of disk per origin. Firefox allows the smaller of 10% of disk or 10 GiB best-effort, and up to 50% persistent. Safari 17+ allows ~60% per origin and 80% across all origins in browser apps (15%/20% for embedded WebKit apps), 1/10 of the parent for cross-origin iframes, and throws `QuotaExceededError` on overflow. — [MDN quotas](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria); [WebKit: Updates to storage policy](https://webkit.org/blog/14403/updates-to-storage-policy/)
- **WebKit eviction.** An origin is protected if it has an active page or is in persistent mode. Otherwise it is best-effort and can be evicted, including after a period of no use. Persistence is granted by heuristics, for example running as a Home Screen Web App. — [WebKit: Updates to storage policy](https://webkit.org/blog/14403/updates-to-storage-policy/)
- **Safari 7-day cap.** With tracking prevention on, an origin with no user interaction for 7 days of Safari use loses all script-writable storage (IndexedDB, localStorage, service worker registrations...), while server-set cookies are exempt. Home Screen web apps keep their own day counter, which resets with real use. — [MDN quotas](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria); [WebKit bug 209501 / 2020 policy discussion](https://bugs.webkit.org/show_bug.cgi?id=209501); [WebKit bug 237350 (home-screen cookie reports)](https://bugs.webkit.org/show_bug.cgi?id=237350)
- **Private browsing.** Private modes may lower quotas or remove persistence, and data is usually deleted when the session ends. SQLite says there is no way to detect these modes. — [MDN quotas](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria); [sqlite.org WASM persistence](https://sqlite.org/wasm/doc/tip/persistence.md)

### Inferences
- **Threat matrix**, plaintext at rest vs ciphertext at rest with a key only in memory:
  - *Shared or family computer, next OS user or a family member with the same OS account*: plaintext is fully exposed, even after "logout" if the wipe failed or the tab crashed. Ciphertext is safe.
  - *Stolen or forensically imaged disk*: plaintext is exposed. Deleted IDB/OPFS pages may be recoverable (SSD/FS dependent; no source fetched, so treat as a general caution). Ciphertext is safe.
  - *XSS or a malicious extension while the app is unlocked*: **both lose**, since the attacker can read decrypted state in memory or call the in-memory key. At-rest encryption does not help against live-page compromise. Strict CSP (Uangku already ships one) and supply-chain hygiene are the controls.
  - *XSS while locked or signed out*: plaintext at rest is exposed. Ciphertext is safe if no usable key persists.
- **A persisted non-extractable CryptoKey** (Uangku's `DeviceKeyStore` pattern, also Notesnook's) stops key *exfiltration* but not *use* by same-origin script or by someone with the unlocked profile. It protects against copying files to another machine, not against the shared-computer threat. Any DB key that unlocks without user input is effectively "plaintext at rest" for a local attacker using the same browser profile.
- **Eviction and the 7-day rule** rule out the local DB as source of truth for a finance ledger on Safari or iOS unless the app is installed to the Home Screen and persistence is granted. Even then it is best treated as a cache.

### Gaps
- No primary source fetched on forensic recoverability of IndexedDB/LevelDB or OPFS files after deletion. Chromium IndexedDB is LevelDB-backed with compaction, but this was not verified here.
- No current (2025–2026) WebKit statement confirms how the 7-day cap treats OPFS specifically, or Home Screen web apps on iOS 18/19. The sources are 2020–2023 policy plus bug reports with conflicting user experiences.

## 3. SQLCipher or encrypted SQLite for WASM, vs app-level field envelopes

### Takeaway
Official SQLite SEE is not distributed for WASM (its license conflicts with client-side distribution). **SQLite3MultipleCiphers** ships a precompiled encrypted `sqlite3.wasm` (since v1.8.1) and is used in production by PowerSync and Notesnook. So whole-DB encryption in the browser is feasible. But its key must come from somewhere every session, and the browser has no keychain. For a zero-knowledge app that already seals every field in signed envelopes, storing the **server's ciphertext envelopes as-is** in the local DB, and decrypting into memory, is the better fit. It adds no new key, no new crypto surface, and keeps the same anti-rollback and signature checks. The cost is that queries over encrypted columns are impossible, so aggregations run in memory after decryption.

### Cited Findings
- **SEE.** sqlite.org does not provide pre-built WASM SEE builds, and SEE's license "is at odds with distribution of SQLite via client-side WASM." — [sqlite.org: SEE in WASM](https://sqlite.org/wasm/doc/tip/see.md)
- **SQLite3MultipleCiphers.** v1.8.1 (SQLite 3.44.2) "includes for the first time a precompiled bundle of sqlite3.wasm and its JavaScript APIs with encryption support." — [SQLite3MultipleCiphers v1.8.1 release](https://github.com/utelle/SQLite3MultipleCiphers/releases/tag/v1.8.1); [project docs](https://utelle.github.io/SQLite3MultipleCiphers)
- **PowerSync.** On the web, encryption requires SQLite3MultipleCiphers, and it distributes a `sqlite3mc.wasm`. — [PowerSync: data encryption](https://docs.powersync.com/client-sdks/advanced/data-encryption)
- **Other projects.** absurder-sql docs say browser environments cannot use SQLCipher and recommend Web Crypto separately. — [absurder-sql ENCRYPTION.md](https://docs.rs/crate/absurder-sql/0.1.23/source/docs/ENCRYPTION.md)
- **Notesnook.** Achieved at-rest encryption on all platforms via SQLite plus sqlite-multiple-ciphers. — [Notesnook v3](https://blog.notesnook.com/introducing-notesnook-v3)
- **Standard Notes.** Uses per-item (application-level) encryption, with items keys wrapped by the master key. — [Standard Notes encryption](https://StandardNotes.org/help/security/encryption)

### Inferences
- **Whole-DB cipher (SQLite3MC):**
  - *Pros*: indexes and SQL over plaintext columns, and one key protects everything including metadata.
  - *Cons*: the key must be derived each unlock (from the password or Secret Key, or a separate local PIN with Argon2/PBKDF2, as Proton Pass does), or stored locally, which defeats it. It adds roughly 1 MB+ of WASM plus a Worker plus (for the `opfs` VFS) COOP/COEP headers. Page-level encryption also does not authenticate *who* wrote a row, so a same-origin attacker with the key can write rows.
- **App-level envelopes** (already Uangku's model: envelope v3, signed, `kid`, context-bound `(table, id, field, scope, revision)`):
  - *Pros*: the cache stores exactly what the server returned, so no new key exists at rest. On reload the app needs the same unlock it needs today, and data read back is re-verified (signature, context, revision floor). This directly addresses OWASP's "treat stored data as untrusted."
  - *Cons*: no SQL filtering or sorting on amounts, names or dates unless they are plaintext. Searching means decrypting into memory, which is fine at personal-finance scale (thousands to tens of thousands of rows).
- **Hybrid** (Proton search-index style): derive a local index key from the unlocked session (not persisted), encrypt a derived index blob, and store it. This is only worth it if full-text search over large histories becomes a product need.

### Gaps
- Not verified: whether SQLite3MC's WASM build works with every OPFS VFS (`opfs`, `opfs-sahpool`, `opfs-wl`), or its current bundle size and the version matching SQLite 3.5x.
- No benchmark found for decrypt-into-memory cost of N envelopes with `@uangku/core-crypto`. This should be measured in-house.

## 4. Multi-tab consistency and logout/wipe

### Takeaway
SQLite on OPFS is single-writer per file. You need the `opfs`/`opfs-wl` VFS (COOP/COEP headers, Web Locks) for multi-tab use, or `opfs-sahpool` with one owner (a leader tab or SharedWorker). IndexedDB handles multi-tab transactions natively. Logout must delete the local stores, broadcast to other tabs (which must close their handles first, or deletion blocks), and ideally the server sends `Clear-Site-Data`. Wipe cannot be guaranteed: a crashed tab, a closed browser or a lost device never runs it. That is the decisive argument for storing ciphertext only.

### Cited Findings
- **OPFS availability.** OPFS works only in Worker threads, not the main UI thread. Under the sync-access-handle model "no two database handles can have the same OPFS-hosted database open at one time." `desktop-grade concurrency is not a real thing in browser environments`, though 8–10 concurrent workers have been handled with short transactions and `SQLITE_BUSY` handling. — [sqlite.org WASM persistence](https://sqlite.org/wasm/doc/tip/persistence.md)
- **VFS choice.** `opfs-sahpool` has the best performance and needs no COOP/COEP, but does not support multiple simultaneous connections (except via the pause/unpause API). Multi-tab apps should use `opfs` (needs SharedArrayBuffer, so `Cross-Origin-Embedder-Policy: require-corp` plus `Cross-Origin-Opener-Policy: same-origin`) or `opfs-wl` (3.53.0+, Web Locks, needs `Atomics.waitAsync()`). Safari before 17 is incompatible with the `opfs` VFS. — [sqlite.org WASM persistence](https://sqlite.org/wasm/doc/tip/persistence.md)
- **Actual.** absurd-sql on IndexedDB requires SharedArrayBuffer and adds round trips per change, and the storage choice is per browser. — [Actual docs: browser storage](https://actualbudget.org/docs/troubleshooting/browser-storage)
- **Eviction is per origin.** It covers IndexedDB, Cache and OPFS together. — [MDN quotas](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria)
- **`Clear-Site-Data`.** The response header (e.g. `"cache", "cookies", "storage"`) lets the server ask the browser to clear the origin's data. It was noted by the fetch tool from general knowledge, so verify directives and support on MDN. — [MDN Clear-Site-Data](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Clear-Site-Data)
- **Proton** keeps its encrypted search index across sign-out on purpose (it is ciphertext). — [Proton support](https://proton.me/support/search-message-content)
- **Bitwarden** purges its encrypted cache on logout (community report). — [Bitwarden community](https://community.bitwarden.com/t/is-the-database-deleted-after-closing-the-browser-with-the-extension/70194.md)

### Inferences
- Uangku already has the building blocks: `authLock` (Web Locks), `authChannel` (BroadcastChannel `login`/`logout`) and `sessionWiring`. A local DB would add:
  1. One DB owner, either a dedicated Worker or SharedWorker, or a leader elected via a Web Lock. Other tabs talk to it over BroadcastChannel or MessagePort.
  2. On `logout`, each tab closes its DB handle, then the owner deletes the OPFS directory or `indexedDB.deleteDatabase()`. Deletion is blocked while any connection is open (an IndexedDB `onblocked` event).
  3. Per-user namespacing (DB file named by user id), so a second account on the same browser never reads the first's cache. This mirrors the current "dropped when the user changes" rule.
  4. The server sends `Clear-Site-Data` on the logout response as a backstop.
- COOP/COEP for the `opfs` VFS interacts with the existing strict CSP and with any cross-origin resources, for example Google Fonts, the storage origin for category icons and `VITE_API_BASE_URL` on another subdomain. `require-corp` would demand CORP/CORS headers on all of them. `opfs-sahpool` with a single owner avoids this.
- If only ciphertext is stored, a failed wipe is a privacy leak of metadata (row counts, timestamps, ids, sizes), not of amounts or names. That is acceptable for "zero-knowledge." A failed wipe of plaintext is not.

### Gaps
- No source fetched on Safari/Firefox behavior of OPFS deletion with open sync access handles in other tabs. This needs testing.
- No source fetched on `Clear-Site-Data` support in Safari for `"storage"` as of 2026.

## 5. When does offline-first on the web pay off for a finance app vs server-as-truth with an in-memory cache?

### Takeaway
For Uangku web today (server as source of truth, every field an E2EE signed envelope with revisions and 409 conflicts, family wallets shared between users, Safari eviction risk, shared-device users), offline-first in the browser costs far more than it returns. The local-first finance precedent (Actual) needed a CRDT/HLC sync engine and gave up at-rest encryption. Comparable E2EE web vaults (Bitwarden, 1Password, Proton) stay server-as-truth with in-memory plaintext, and offer offline only as an opt-in, often read-only, often paid extra. The recommended path is: in-memory cache now. Later, if needed, an **opt-in ciphertext-only persistent cache** (envelopes as received, per-user, wiped on logout) for faster cold start and read-only offline viewing. Offline *writes* only with an explicit outbox, never on shared-wallet data until conflict rules exist.

### Cited Findings
- **Actual Budget.** Built local-first, storing all data locally to work without a network and syncing changes to the server in the background. Its creator discusses hybrid logical clocks as the sync mechanism. — [Actual docs: sync](https://actualbudget.org/docs/getting-started/sync/); [localfirst.fm #7: James Long, Actual Budget, HLC and absurd-sql](https://metacast.app/podcast/localfirst-fm/0uiP5YFv/7---james-long-actual-budget-hybrid-logical-clocks-and-absurd-sql/BSZTYxzt)
- **Actual E2EE trade-offs.** Encoding and decoding during sync costs performance. Losing the password with no local copy means the data is unrecoverable. With a local copy, resetting the key performs a sync reset. — [Actual docs: sync](https://actualbudget.org/docs/getting-started/sync/)
- **Proton Pass.** Offline is opt-in on web and desktop, needs an online setup step, and is tied to paid plans. User reports say it is read-only offline. — [Proton support: Pass offline access](https://proton.me/ko/support/pass-offline-access); [Proton UserVoice](https://protonmail.uservoice.com/forums/953584-proton-pass/suggestions/47642750-offline-access)
- **Bitwarden.** Logging in downloads the encrypted vault and decrypts it in memory. The server copy stays authoritative. — [Bitwarden: Log in vs. Unlock](https://bitwarden.com/en-gb/help/understand-log-in-vs-unlock.md)
- **Storage reliability.** Best-effort data can be evicted silently, and Safari deletes script-written data after 7 days without interaction. — [MDN quotas](https://developer.mozilla.org/en-US/docs/Web/API/Storage_API/Storage_quotas_and_eviction_criteria)
- **SQLite WASM constraints.** Worker-only, COOP/COEP for multi-tab, and single-connection limits. — [sqlite.org WASM persistence](https://sqlite.org/wasm/doc/tip/persistence.md)

### Inferences
- **Offline-first pays off when**:
  - users routinely enter transactions with no connectivity (a stronger case on mobile, where the native KMP app with Room/SQLDelight and an OS keystore is the right home for it, not the web);
  - data is single-owner;
  - the dataset needs heavy local querying (reports over years) that the server cannot do because it only sees ciphertext.

  The last point is real for a ZK finance app: the server cannot aggregate, so reports must be computed client-side. That argues for a *ciphertext cache to avoid re-downloading*, not for a plaintext DB.
- **Cost of sync and conflicts with E2EE.** The server cannot merge ciphertext, so conflict resolution happens on the client. Uangku already uses revision numbers plus 409-then-retry for wallets. Offline writes would require an outbox, revision rebasing, re-sealing envelopes at the new revision, and user-visible conflict UI for family-shared wallets. Balance snapshots (derived state) make offline writes risky: two devices each writing a snapshot from stale bases yield a wrong balance. Without CRDT-style operation logs (Actual's approach), this is a large and ongoing engineering cost.
- **Product framing.** The web client is most likely used on laptops, often shared or family computers, where "nothing decrypted at rest" is a selling point consistent with the Secret Key and Emergency Kit model. Keep the web app server-as-truth, and offer "Remember this device" style persistence only as opt-in. This mirrors the current Secret Key checkbox, which is off by default on login.
- **For a KMP "Room 3 for web" plan.** If the shared data layer targets a SQLite-on-web driver, configure the web target as a **cache of envelopes** (same schema as mobile, but encrypted columns stored as envelope blobs, no plaintext columns). Use the `opfs-sahpool` VFS with a single owner worker to avoid COOP/COEP. Keep an in-memory fallback for private mode, Safari eviction and failure of `persist()`.

### Gaps
- No published user-research or product metrics were found on how often personal-finance web users need offline entry.
- No write-up was found from a ZK finance product, other than Actual, on browser persistence decisions.
- Room 3 / SQLDelight web-driver specifics (which VFS, encryption support) are out of this note's scope, and other researchers cover them.
