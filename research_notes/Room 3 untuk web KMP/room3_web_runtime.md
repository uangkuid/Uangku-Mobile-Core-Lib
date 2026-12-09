# Room 3 / androidx.sqlite web runtime (Kotlin/JS and Kotlin/wasmJs), as of December 2026

Versions current at the time of research (8 Dec 2026): Room 3 stable `androidx.room3:room3-*:3.0.3` (9 Sep 2026), alpha `3.1.0-alpha04` (18 Nov 2026); androidx.sqlite stable `2.7.1` (9 Sep 2026), alpha `2.8.0-alpha04` (18 Nov 2026); `@sqlite.org/sqlite-wasm` latest on npm `3.54.1-build1`. — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3); [SQLite release notes](https://developer.android.com/jetpack/androidx/releases/sqlite); [npm registry](https://registry.npmjs.org/@sqlite.org/sqlite-wasm/latest)

## 1. What is the web driver and how does it work? Does the app supply the worker?

### Takeaway
The driver is `WebWorkerSQLiteDriver` in `androidx.sqlite:sqlite-web` (stable since 2.7.0, 1 Jul 2026). It is only a message-passing client: it ships **no worker**. The app must supply a `Worker` that speaks a small protocol (`open`/`prepare`/`step`/`close`). Google's reference worker (in AOSP test code, not published to npm) uses sqlite.org's `@sqlite.org/sqlite-wasm` and `sqlite3.oo1.OpfsDb`, i.e. the `"opfs"` VFS.

### Cited Findings
- Room 3.0.0 (1 Jul 2026) adds JS and WasmJs as KMP targets; combined with `androidx.sqlite:sqlite` web targets and the new `WebWorkerSQLiteDriver` in `androidx.sqlite:sqlite-web`, Room can be used in common code on all major KMP platforms. — [Room3 release notes 3.0.0](https://developer.android.com/jetpack/androidx/releases/room3)
- "Currently the `WebWorkerSQLiteDriver` does not ship with a default worker that implements the communication protocol"; the androidx codebase contains an example worker (`sqlite/sqlite-web-worker-test/web-worker/worker.js`) that "uses SQLite's WASM and stores the database in OPFS"; it is consumed as a local NPM package via Kotlin's npm dependency support. "A future version of the Web driver might contain a default worker published in NPM." — [Room3 release notes 3.0.0](https://developer.android.com/jetpack/androidx/releases/room3)
- Official setup snippet:
  ```kotlin
  fun createDatabase(): MusicDatabase =
      Room.databaseBuilder<MusicDatabase>("music.db")
          .setDriver(WebWorkerSQLiteDriver(createWorker()))
          .build()
  fun createWorker() =
      Worker(js("""new URL("sqlite-web-worker/worker.js", import.meta.url)"""))
  ```
  — [Room3 release notes 3.0.0](https://developer.android.com/jetpack/androidx/releases/room3)
- Protocol (from the KDoc): every message has an `id`; requests carry `data.cmd`. `open(fileName)` → `databaseId`; `prepare(databaseId, sql)` → `statementId`, `parameterCount`, `columnNames`; `step(statementId, bindings)` → `rows`, `columnTypes` (whole result set returned in one message); `close(statementId|databaseId)` is one-way; failures return `error` string. — [WebWorkerSQLiteDriver.kt (AOSP)](https://android.googlesource.com/platform/frameworks/support/+/androidx-main/sqlite/sqlite-web/src/commonMain/kotlin/androidx/sqlite/driver/web/WebWorkerSQLiteDriver.kt)
- Reference worker: `import sqlite3InitModule from '@sqlite.org/sqlite-wasm'`, opens DBs with `new sqlite3.oo1.OpfsDb(fileName)`, queues messages until `sqlite3InitModule()` resolves. Reviewer note from reading it: request validation uses `&&` where `||` seems intended, and `close` lacks a `return` after closing a statement (falls through). It does no cross-tab coordination. — [worker.js (AOSP)](https://android.googlesource.com/platform/frameworks/support/+/androidx-main/sqlite/sqlite-web-worker-test/web-worker/worker.js)
- Google's demo (danysantiago/room-web-demo) has two worker modules: `sqliteWasmWorker` (`@sqlite.org/sqlite-wasm ^3.50.1-build1`, `OpfsDb`) and `sqlJsWorker` (sql.js, in-memory only). Worker module is a KMP module with `js { browser(); useEsModules() }` / `wasmJs { browser(); useEsModules() }`, `api(androidx.sqlite:sqlite-web)` and `npm("sqlite-wasm-worker", layout.projectDirectory.dir("worker").asFile)`. Worker created with `new Worker(new URL("sqlite-wasm-worker/worker.js", import.meta.url))`. Demo pins Room 3.0.0-alpha04, sqlite 2.7.0-alpha04, Kotlin 2.3.21, KSP via `kspJs`/`kspWasmJs`. — [room-web-demo](https://github.com/danysantiago/room-web-demo) (files `sqliteWasmWorker/build.gradle.kts`, `sqliteWasmWorker/worker/package.json`, `.../SQLiteWasmWorker.wasmJs.kt`, `gradle/libs.versions.toml`)
- Web forces async APIs: once a project targets web only `SQLiteDriver.open()/prepare()/step()` suspend variants exist; `androidx.sqlite:sqlite-async` provides expect/actual top-level suspend functions for common code. Room APIs taking `SQLiteStatement` (e.g. `Migration.onMigrate()`, `Callback.onCreate()`) are suspend. — [SQLite release notes 2.7.0](https://developer.android.com/jetpack/androidx/releases/sqlite); [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Room offers a pattern for exposing DAOs to JS as `Promise` via a custom `@DaoReturnTypeConverter` (`db.getCoroutineScope().promise { ... }`). — [Room3 release notes 3.0.0](https://developer.android.com/jetpack/androidx/releases/room3)
- A community sample (Kotlin/Wasm + OPFS) exists, pinned to older alphas (Room 3.0.0-alpha03, sqlite-web 2.7.0-alpha03). — [SeijinD/KMPWebRoom](https://github.com/SeijinD/KMPWebRoom)

### Inferences
- Since the worker is "bring your own", an app could write its own worker using the `opfs-sahpool` VFS (no COOP/COEP needed) instead of the reference `OpfsDb` — the protocol is tiny (4 commands). This is the main lever for avoiding cross-origin isolation (see §3).
- `step` returns all rows at once per call, so large result sets are serialized via `postMessage` structured clone in one go (memory/latency cost for big queries).
- For a Vue app, the Room module would be exported from Kotlin/JS or Kotlin/Wasm as an ES module library; the worker is a separate JS file the Vue/Vite build must emit and serve.

### Gaps
- Exact constructor overloads of `WebWorkerSQLiteDriver` (only `WebWorkerSQLiteDriver(worker: Worker)` is evidenced in docs/samples).
- No evidence yet that Google has published an official npm worker as of Dec 2026 (release notes still say "might").

## 2. Storage backend: OPFS VFS choice, persistence, multi-tab

### Takeaway
The reference worker stores the DB persistently in OPFS through sqlite-wasm's `"opfs"` VFS (`OpfsDb`), which **requires SharedArrayBuffer, hence COOP/COEP**. Room forces a single connection on web because of OPFS locking. A second tab opening the same DB contends for OPFS sync-access-handle locks; with `"opfs"` it can work with retry/`SQLITE_BUSY`, with `"opfs-sahpool"` the second tab fails outright unless the first pauses the VFS.

### Cited Findings
- "OPFS is only available in Worker-thread contexts, not the main UI thread." The `"opfs"` VFS needs `SharedArrayBuffer`, available only with COOP/COEP headers; `OpfsDb` is the `oo1.DB` subclass that uses `"opfs"`. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- In the npm build the `"opfs"` VFS refuses to install without SAB: error text "Cannot install OPFS: Missing SharedArrayBuffer and/or Atomics. The server must emit the COOP/COEP response headers…". It spawns a second worker from `sqlite3-opfs-async-proxy.js` via `new Worker(new URL("sqlite3-opfs-async-proxy.js", import.meta.url).toString())`. — inspected `dist/index.mjs` of [@sqlite.org/sqlite-wasm 3.54.1-build1 tarball](https://registry.npmjs.org/@sqlite.org/sqlite-wasm/-/sqlite-wasm-3.54.1-build1.tgz)
- sqlite-wasm README worker example falls back to a transient in-memory DB when `'opfs' in sqlite3` is false. — [sqlite-wasm README](https://github.com/sqlite/sqlite-wasm/)
- Multi-tab with `"opfs"`: sync access handle locks the file exclusively; SQLite retries briefly then fails with `SQLITE_BUSY`/I/O error. 2026-03 testing handled 8–10 concurrent workers if clients keep transactions short and handle `SQLITE_BUSY`. `opfs-unlock-asap=1` URI flag improves concurrency but can slow I/O-heavy work up to 400%. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- `"opfs-wl"` VFS (sqlite 3.53.0+): like `"opfs"` but uses Web Locks with FIFO fairness; requires `Atomics.waitAsync()`; class `oo1.OpfsWlDb`. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- `"opfs-sahpool"` (3.43+): **no COOP/COEP needed**, fastest OPFS option, works on major browsers since March 2023; no multi-connection support across contexts; `installOpfsSAHPoolVfs()` fails if another browsing context of the same origin already uses the directory; `pauseVfs()`/`unpauseVfs()` (3.50+) to hand over between tabs; files stored under internal names; `initialCapacity` default 6 (journal files count). — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- kvvfs (localStorage/sessionStorage) is ~5MB, main-thread only (v2 has no persistence in workers). Incognito/guest modes may reduce or remove persistence. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- Room 3.0.0-alpha04: "Restrict Web targets to use a single connection pool to avoid 'database locked' issues that arise with OPFS" ([b/496255935](https://issuetracker.google.com/issues/496255935)). — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Safari limits WordPress Playground to one worker because an OPFS SQLite file can't be accessed simultaneously from multiple workers. — [WebKit bug 301520 (search snippet)](https://bugs.webkit.org/show_bug.cgi?id=301520)

### Inferences
- Room's `InvalidationTracker` is per-database-instance; nothing in the driver/worker broadcasts changes between tabs, so a write in tab A will not invalidate Flows in tab B (would need BroadcastChannel or a SharedWorker design). Not verified against Room source.
- A robust multi-tab design for a web app is: one leader tab owns the DB (Web Locks), or a SharedWorker hosting sqlite (`opfs-sahpool` works there since it is one context) — but the reference worker is a dedicated `Worker`.
- Persistence is "best-effort" OPFS storage subject to browser eviction unless `navigator.storage.persist()` is granted (general web knowledge, not verified in these sources).

### Gaps
- No Google Issue Tracker bug specifically about multi-tab Room web was found.
- No measurements of OPFS quota/eviction behavior specific to Room.

## 3. Cross-origin isolation (COOP/COEP) — required? What breaks?

### Takeaway
With the reference worker (`OpfsDb` / `"opfs"` VFS) and Google's demo: **yes**, `Cross-Origin-Opener-Policy: same-origin` + `Cross-Origin-Embedder-Policy: require-corp` are required. With a custom worker on `opfs-sahpool` (or in-memory), no. Cross-origin isolation breaks cross-origin resources without CORP/CORS and severs `window.opener` for cross-origin popups.

### Cited Findings
- Demo `composeApp/webpack.config.d/webpack.config.js` sets devServer headers `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp`. — [room-web-demo](https://github.com/danysantiago/room-web-demo)
- sqlite-wasm README: worker+OPFS usage "need[s]" COOP `same-origin` and COEP `require-corp`; for Vite add `server.headers` with both and `optimizeDeps.exclude: ['@sqlite.org/sqlite-wasm']`. — [sqlite-wasm README](https://github.com/sqlite/sqlite-wasm/)
- COEP may be `credentialless` instead, but "whether or not that will work... depends on how it uses other remote assets." — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- `credentialless` loads no-CORP cross-origin resources without credentials; cross-origin iframes still need `require-corp` conditions. — [Chrome blog: COEP credentialless](https://developer.chrome.com/blog/coep-credentialless-origin-trial)
- Safari: a 2021 Chromium intent thread said Safari had "no plan yet" for `credentialless`; tracked in [WebKit bug 230550](https://bugs.webkit.org/show_bug.cgi?id=230550). I found no confirmation of Safari shipping it. — [blink-dev Intent to Ship](https://groups.google.com/a/chromium.org/g/blink-dev/c/Zr9n9_LG7s4)
- `opfs-sahpool` needs no COOP/COEP. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)

### Inferences
- For the Uangku Vue app: `require-corp` would block any cross-origin subresource without CORP/CORS, e.g. category icon images from a storage origin (`VITE_STORAGE_ORIGIN`) unless that host sends `Cross-Origin-Resource-Policy: cross-origin` or images are loaded with `crossorigin` + CORS. Google Fonts CSS/woff2 generally send CORS headers and should load with `crossorigin` (hypothesis; test it).
- COOP `same-origin` breaks OAuth/payment popups that rely on `window.opener` postMessage across origins (`same-origin-allow-popups` is not enough for cross-origin isolation). Currently Uangku has no OAuth popup flow, so impact is mainly on embedded third-party resources.
- Because Safari lacks `credentialless` (unverified), a cross-platform deploy would need `require-corp` and CORP on every cross-origin asset.
- Recommendation-grade inference: write a custom worker using `opfs-sahpool` to avoid COOP/COEP entirely, accepting single-tab ownership.

### Gaps
- No primary source measured the Google Fonts / OAuth breakage specifically under Room web.
- Current (Dec 2026) Safari status of COEP `credentialless` not confirmed.

## 4. CSP requirements

### Takeaway
SQLite WASM requires `script-src 'wasm-unsafe-eval'` (not full `'unsafe-eval'`). Kotlin/Wasm output also instantiates WebAssembly, so it needs the same. Workers need `worker-src` to allow the worker scripts (same-origin `'self'` suffices if they're emitted as files, no `blob:` needed with the npm sqlite-wasm build). No `eval`/`new Function` found in sqlite-wasm's bundle.

### Cited Findings
- sqlite.org: emit `script-src 'wasm-unsafe-eval'` "along with any other required script-src directives" because the JS compiles small WASM binaries to bind functions; alternatively emit no CSP. — [sqlite.org CSP doc](https://sqlite.org/wasm/doc/tip/csp.md)
- MDN: `'wasm-unsafe-eval'` allows WebAssembly compilation without allowing JS string eval; `'unsafe-eval'` overrides it. — [MDN script-src](https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/script-src)
- Firefox shipped `wasm-unsafe-eval` around Firefox 102. — [Mozilla bug 1740263](https://bugzilla.mozilla.org/show_bug.cgi?id=1740263); [public-webappsec](https://lists.w3.org/Archives/Public/public-webappsec/2022May/0004.html)
- Inspection of `@sqlite.org/sqlite-wasm@3.54.1-build1` `dist/index.mjs`: 0 occurrences of `eval(` and `new Function`; uses `WebAssembly.instantiateStreaming`/`instantiate`; no `blob:`/`createObjectURL`; loads `sqlite3.wasm` via `new URL("sqlite3.wasm", import.meta.url)` and the OPFS proxy worker via `new URL("sqlite3-opfs-async-proxy.js", import.meta.url)`. — [npm tarball](https://registry.npmjs.org/@sqlite.org/sqlite-wasm/-/sqlite-wasm-3.54.1-build1.tgz)
- Typical error when missing: "Refused to create a WebAssembly object because 'unsafe-eval' or 'wasm-unsafe-eval' is not an allowed source of script." — [Apple dev forums](https://developer.apple.com/forums/thread/764426)

### Inferences
- Needed additions to Uangku's strict policy: `script-src 'self' 'wasm-unsafe-eval'`; `worker-src 'self'` (or `script-src` fallback); `connect-src 'self'` for `fetch` of `.wasm` (instantiateStreaming fetches it) — `default-src`/`connect-src` must allow the wasm URL. Note CSP of a worker is determined by the worker script's own response headers (for same-origin workers delivered by `vite preview`/the host), so the header must also be served on the worker JS, while a `<meta>` CSP in `index.html` does not apply inside workers.
- Kotlin/JS output: `js("...")` calls are inlined at compile time, not `eval`; I found no source saying Kotlin/JS needs `'unsafe-eval'` (unverified — test by building with the strict policy).
- Kotlin/Wasm: the generated loader uses WebAssembly instantiation, so `'wasm-unsafe-eval'` is required (no Kotlin doc found stating CSP needs).

### Gaps
- No official Kotlin documentation on CSP for Kotlin/JS or Kotlin/Wasm (kotlinlang wasm FAQ has no CSP guidance — [Kotlin/Wasm FAQ](https://kotlinlang.org/docs/wasm-faq.html)).

## 5. Bundle size

### Takeaway
SQLite WASM alone is ~0.88 MB raw / ~0.41 MB gzip for the `.wasm`, plus ~0.66 MB raw / ~0.18 MB gzip of JS glue (the reference `OpfsDb` path also loads the 32 KB OPFS proxy worker). No published measurements of Kotlin/JS or Kotlin/Wasm + Room runtime size were found.

### Cited Findings
- Measured from `@sqlite.org/sqlite-wasm@3.54.1-build1` (own measurement, gzip -9): `sqlite3.wasm` 879,084 B raw / 406,471 B gz; `index.mjs` 656,872 B raw / 178,558 B gz (unminified ES module; a minifier would shrink it); `sqlite3-opfs-async-proxy.js` 32,462 B raw; package unpackedSize 3,017,489 B. — [npm tarball](https://registry.npmjs.org/@sqlite.org/sqlite-wasm/-/sqlite-wasm-3.54.1-build1.tgz)
- No blog or doc with Room web bundle-size numbers found. — search results only surfaced docs and [SeijinD/KMPWebRoom](https://github.com/SeijinD/KMPWebRoom) without size figures.
- Kotlin 2.3.0+ enables `KClass.qualifiedName` by default on Kotlin/Wasm (earlier opt-in "increases the application size"). — [Kotlin/Wasm FAQ](https://kotlinlang.org/docs/wasm-faq.html)

### Inferences
- Realistic total for a headless Room data layer (no Compose) is likely on the order of: SQLite ~0.6 MB gz + Kotlin stdlib/coroutines/Room runtime (several hundred KB to >1 MB, unmeasured). Must be measured with `jsBrowserProductionLibraryDistribution` / `wasmJsBrowserDistribution`. Compare with Uangku's current bundle before deciding.
- Lazy-loading: everything SQLite lives in the worker, so it can load after first paint; Kotlin runtime in the main thread cannot be lazily split as finely.

### Gaps
- Kotlin/JS (IR, ES modules, DCE) and Kotlin/Wasm sizes for room3-runtime + sqlite-web + kotlinx-coroutines: no measurements found; needs local build.

## 6. Vite integration

### Takeaway
No official Vite guidance from Google; all official tooling is Kotlin Gradle + webpack. Using it from Vite means consuming Kotlin's ES-module output as a library and making Vite emit the worker plus sqlite-wasm's `.wasm` and `sqlite3-opfs-async-proxy.js` correctly. sqlite-wasm documents a Vite config (headers + `optimizeDeps.exclude`).

### Cited Findings
- sqlite-wasm Vite config: `server.headers` COOP/COEP and `optimizeDeps: { exclude: ['@sqlite.org/sqlite-wasm'] }`. — [sqlite-wasm README](https://github.com/sqlite/sqlite-wasm/)
- Google's demo uses Kotlin's webpack (`webpack.config.d`) and Gradle `jsBrowserDevelopmentRun`/`wasmJsBrowserDevelopmentRun`; the worker module uses `useEsModules()`. — [room-web-demo](https://github.com/danysantiago/room-web-demo)
- Room's snippet resolves the worker by `new URL("sqlite-web-worker/worker.js", import.meta.url)` — a bare npm package path relative to the bundle, which relies on webpack's resolution of `new URL(..., import.meta.url)`. — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- sqlite-wasm spawns the OPFS proxy via `new Worker(url.toString())` with a computed URL; if the file isn't emitted next to the bundle the error is a generic "Error initializing OPFS asyncer"; `proxyUri` can be configured. — [sqlite.org source](https://sqlite.org/src/artifact/e99e3d99); own inspection of the npm tarball

### Inferences
- Vite only rewrites `new Worker(new URL('literal', import.meta.url))` when the URL is a literal in source it processes; the Kotlin snippet uses a bare-specifier path `"sqlite-web-worker/worker.js"` which Vite will not resolve to node_modules the way webpack does. Practical approach: own the worker in the Vue project (`src/.../sqlite.worker.ts` with `new Worker(new URL('./sqlite.worker.ts', import.meta.url), { type: 'module' })`), create the `Worker` in TS and pass it into Kotlin (export a factory taking `Worker`), and exclude sqlite-wasm from optimizeDeps.
- `sqlite3-opfs-async-proxy.js` is not emitted by Vite automatically in production builds (computed URL) → copy to `public/` or set `proxyUri`; unnecessary if using `opfs-sahpool`.
- Kotlin/Wasm output (`.mjs` + `.wasm`) consumed by Vite: Vite must treat the `.wasm` as an asset loaded by `new URL(..., import.meta.url)`; worked examples with Vite are not documented officially.
- Vitest/jsdom has no Worker/OPFS; unit tests would need to mock the repository layer.

### Gaps
- No official or community writeup found of Room 3 web inside a Vite (non-webpack) app.

## 7. Browser support (OPFS sync access handles, WasmGC)

### Takeaway
OPFS+sqlite: Chromium ~108+, Firefox 111+, Safari 16.4+ (but `"opfs"` VFS needs Safari 17+). Kotlin/Wasm: Chrome 119+, Firefox 120+, Safari 18.2+ (iOS follows Safari version). Kotlin/JS target has broader reach.

### Cited Findings
- sqlite OPFS: Chromium from ~mid-2022 (v108 changed sync APIs), Firefox 111 (Mar 2023), Safari 16.4 (Mar 2023); "Safari versions below 17 are incompatible" with `"opfs"` VFS; sahpool works on 16.4+. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- Kotlin/Wasm minimums: Chrome 119, Firefox 120, Safari 18.2; relies on WasmGC and exception handling. — [Kotlin/Wasm FAQ](https://kotlinlang.org/docs/wasm-faq.html)
- Safari 18.2 shipped WasmGC (Dec 2024); 18.0/18.1 lacked it. — [kotlinlang Slack](https://slack-chats.kotlinlang.org/t/25978743/wasm-gc-required-for-kotlin-wasm-in-safari-is-coming-https-x); [slack thread](https://slack-chats.kotlinlang.org/t/23077752/we-re-just-one-version-away-from-getting-wasm-to-work-on-seq?t=v2)
- Demo README: Wasm target is faster for modern browsers; JS target for older browsers. — [room-web-demo](https://github.com/danysantiago/room-web-demo)

### Inferences
- For a finance web app also used on iOS Safari, Kotlin/JS is the safer target; Kotlin/Wasm excludes iOS < 18.2.

### Gaps
- Exact iOS Safari OPFS behavior under storage pressure / in PWA vs tab not researched.

## 8. Known limitations / bugs

### Takeaway
Web support is stable as of Room 3.0.0 but young: there's no shipped worker, single connection only, and early bugs around coroutine cancellation in transactions were fixed in 3.0.3 / sqlite 2.7.1.

### Cited Findings
- Fixed in sqlite 2.7.1 / Room 3.0.3 (9 Sep 2026): "cancelling a coroutine during a transaction could cause the database and connection to get into a bad state, preventing further usages" on web/suspending drivers ([b/549860940](https://issuetracker.google.com/issues/549860940)). — [SQLite release notes](https://developer.android.com/jetpack/androidx/releases/sqlite); [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Web restricted to a single connection pool due to OPFS 'database locked' ([b/496255935](https://issuetracker.google.com/issues/496255935)). — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Room 3.0.2: suspending queries/invalidation tracker throw `IllegalStateException` after the DB is closed ([b/543076356](https://issuetracker.google.com/issues/543076356)). — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- No default worker; sql.js alternative is in-memory only. — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3); [room-web-demo](https://github.com/danysantiago/room-web-demo)
- Issue tracker components: Room 413107, SQLite 460784. — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3); [SQLite release notes](https://developer.android.com/jetpack/androidx/releases/sqlite)
- sahpool had a same-thread multi-connection locking bug before sqlite 3.54. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)

### Inferences
- The reference worker is test code with minor bugs (validation, close fall-through); production use should vendor and harden it.
- Encryption at rest: OPFS files are plain SQLite; nothing in the driver encrypts. For a Zero-Knowledge app like Uangku, sensitive fields should stay encrypted envelopes inside the DB (unverified need; product inference).

### Gaps
- Could not browse the Google Issue Tracker list for open web-specific Room bugs (search found none specific to multi-tab or Vite).
