# KMP (Room 3) data layer consumed from a TypeScript Vue 3 + Vite app: interop cost and web-native alternatives (as of December 2026)

Context for the report writer: the user's repo already ships one KMP module to the web this way. `libs/core_crypto/build.gradle.kts` in Uangku-Mobile-Core-Lib uses `js(IR)` with `binaries.library()`, `generateTypeScriptDefinitions()` and `useEsModules()`, and publishes it to npm as `@uangku/core-crypto` (exports `./uangku-core-crypto.mjs` plus `.d.mts`). Its comment records why it uses `js` and not `wasmJs`: "@JsExport on wasmJs cannot export classes" (local file, not a web source). That is the "contract via KMP npm package" precedent the questions refer to.

## 1. Kotlin/JS `@JsExport` limits (Kotlin 2.2 to 2.4.20) and js vs wasmJs

### Takeaway
On the `js` target, exporting to TypeScript works for classes, interfaces, enums, value classes and (since 2.4.20) data classes with ignored members. The things a Room repository returns are still the weak points: suspend, Long, `List`/`Flow` and generics in Promises. Suspend export and Long-as-BigInt are still **Experimental** compiler flags in December 2026. `Flow` has no export mapping at all. `wasmJs` can export only top-level functions over primitive and `JsAny` types, so for a library consumed by a TS app `js` is clearly the better target.

### Cited Findings
- `@JsExport` applies to top-level declarations and exports nested ones. It works from common code and only affects the JS target. Use `@JsName` to fix overload clashes. — [Kotlin docs: JS interop](https://kotlinlang.org/docs/js-to-kotlin-interop.html)
- Collections: `List`/`MutableList` export as `KtList`/`KtMutableList`, not as JS arrays. Getting an `Array` takes `asJsReadonlyArrayView`/`asJsArrayView`, and `Map` and `Set` work the same way through `KtMap` and `KtSet` views. Primitive arrays map to typed arrays (`IntArray` → `Int32Array`), and `Array` maps to `Array`. — [Kotlin docs: JS interop](https://kotlinlang.org/docs/js-to-kotlin-interop.html)
- Long: `Long` maps to `BigInt` only with an ES2020 target or `-Xes-long-as-bigint`. Exporting `Long` also needs `-XXLanguage:+JsAllowLongInExportedDeclarations`. Both are marked Experimental, and unsigned types are unsupported. — [Kotlin docs: JS interop](https://kotlinlang.org/docs/js-to-kotlin-interop.html)
- Suspend export: Kotlin 2.3.0 added `@JsExport` of suspend functions as **Experimental** behind `-Xenable-suspend-function-exporting`, so a suspend function becomes `async ...: Promise<T>` in TS. Tracked in KT-56281. — [What's new in Kotlin 2.3.0](https://kotlinlang.org/docs/whatsnew23.html). A Slack post quoting the 2.3.0 changelog names it as the language feature `JsAllowExportingSuspendFunctions` instead ([kotlinlang Slack](https://slack-chats.kotlinlang.org/t/32888564/kotlin-https-github-com-jetbrains-kotlin-releases-tag-v2-3-0)). The flag names conflict, so verify against the Gradle setup actually used.
- Kotlin 2.4.0 (14 July 2026) made value class export **Stable** and kept `in`/`out` variance in the `.d.ts`. It added `@JsNoRuntime`, which maps an interface to a plain TS interface but forbids `is`/`as`, `::class` and reified use, and it allowed nested classes and named companions in exported interfaces. Its notes do not say suspend export became stable. — [What's new in Kotlin 2.4.0](https://kotlinlang.org/docs/whatsnew24.html)
- Kotlin 2.4.20 (7 Sep 2026) fixed `@JsExport.Ignore` on data class properties, so the synthetic `copy()`/`componentN()` no longer warn when they reference non-exported types. It also added export of suspend *lambdas* as `async` functions behind `-Xsuspend-lambda-exporting`, which the docs mark experimental. — [What's new in Kotlin 2.4.20](https://kotlinlang.org/docs/whatsnew2420.html); [Kotlin docs: JS interop](https://kotlinlang.org/docs/js-to-kotlin-interop.html)
- A user on Kotlin 2.1.21 reported a `Promise<List<Item>>` return typed as `Promise<any /* KtList<Item> */>` in the `.d.ts`. The advice there was to convert to a JS array first. — [kotlinlang Slack](https://slack-chats.kotlinlang.org/t/28961765/can-someone-tell-why-promise-lt-list-gt-is-exported-as-promi)
- History of the pain, from older versions: Touchlab's 2022 guide (Kotlin 1.6.10) reported buggy sealed-class export, non-exportable interfaces, unmapped `Long`, `Map` replaced by `Json`/`Record`, and `List` replaced by `Array` with iOS side effects. Its workaround for suspend was `GlobalScope.promise {}` wrappers. Most of these are partly fixed now, but they explain why teams write facades. — [Touchlab: JsExport guide](https://dev.to/touchlab/jsexport-guide-for-exposing-kotlin-to-js-20l9)
- Kotlin/Wasm exports only package-level functions. The types allowed are numbers, `Long`/`ULong` as BigInt, `Boolean`, `String`, function types, `JsAny` subtypes (`JsArray`, `JsString`, `Promise`, ...) and `JsReference<T>`, which is an opaque, frozen handle to a Kotlin object. Kotlin classes are not exportable; you pass a `JsReference` and export unwrap functions. Kotlin arrays are unsupported, so you convert to `JsArray` with `kotlinx-browser`. Wasm's TypeScript definition generation is **Experimental**, and the page says its JS interop "is still evolving." — [Kotlin docs: Wasm JS interop](https://kotlinlang.org/docs/wasm-js-interop.html)
- Kotlin 2.4.20 Wasm: `wasmExports` access other than `memory` is now prohibited (a breaking change). The new compilation-mode property `kotlin.wasm.compilationMode` has `monolith` as the default. — [What's new in Kotlin 2.4.20](https://kotlinlang.org/docs/whatsnew2420.html)

### Inferences
- A Room DAO's typical signatures map badly to TS. `suspend fun getAll(): List<WalletEntity>` needs the experimental suspend flag, and its `List` becomes `KtList` (or `any`). A `Long` primary key needs two experimental flags and turns into `bigint` in TS. A `Flow<List<T>>` can't be exported at all, so it needs a hand-written subscribe(callback) or `Disposable` facade. In practice the web team gets a **hand-written `@JsExport` facade per feature** that converts to arrays, strings and numbers.
- `wasmJs` is worse for a library API: no classes, everything is opaque handles plus free functions, and the `.d.ts` is experimental. Its benefits (speed, smaller binaries) matter for Compose/Wasm apps, not for a data layer called from Vue. This matches the choice already made for `@uangku/core-crypto`.

### Gaps
- No official source confirms a stability promotion (Beta/Stable) for suspend export or Long-as-BigInt in 2.4.x. As of 2.4.20 they still appear as experimental flags.
- No official rules found for exporting generic classes (beyond variance) or sealed hierarchies in 2.4.x.

## 2. Room 3: Kotlin-only codegen, web support and real-world KMP-to-TS sharing

### Takeaway
Room 3.0 went stable on 1 July 2026 (3.0.3 on 9 Sep 2026; 3.1.0-alpha04 on 18 Nov 2026) and supports `js` and `wasmJs`. It is KSP-only and generates Kotlin only, so entities, DAOs and the `RoomDatabase` must live in a Kotlin/KSP module. Everything Room generates is internal Kotlin, so TypeScript can only reach it through exported Kotlin wrappers. The web driver has no default worker, needs one you supply, and stores data in OPFS. I found no published case study of a company consuming a KMP *local database* layer from a TS (non-Compose) web frontend.

### Cited Findings
- Room 3.0.0 stable was released 1 July 2026, with 3.0.3 on 9 Sep 2026 and 3.1.0-alpha04 on 18 Nov 2026. The package and coordinates are new (`androidx.room3:room3-runtime`). 3.1.0-alpha03 says "Libraries now target Kotlin 2.2 and require kotlinc 2.2". — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- "Room 3.0 only generates Kotlin code and is only a Kotlin Symbol Processor (KSP)." There is no Java codegen and no KAPT/JavaAP. KSP can process Java sources, but the output is Kotlin. Google recommends a separate module "where Room usage is concentrated." — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- All DAO functions must be suspend or return a reactive type such as `Flow` or a custom DAO return type. `InvalidationTracker` is Flow-based (`createFlow()`). — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Web: "Room 3.0 release adds JavaScript and WasmJs as KMP targets." The new `WebWorkerSQLiteDriver` (`androidx.sqlite:sqlite-web`) runs SQL in a Web Worker and can store data in OPFS. Web-only code must use the async driver APIs (`openAsync`, `prepareAsync`, `stepAsync`). — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- "Currently the `WebWorkerSQLiteDriver` does not ship with a default worker." The androidx repo has a sample `worker.js` built on SQLite's WASM and OPFS that you publish as a local NPM package. The worker is created in Kotlin with `Worker(js("""new URL("sqlite-web-worker/worker.js", import.meta.url)"""))`. Sample: [danysantiago/room-web-demo](https://github.com/danysantiago/room-web-demo/). — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- 3.0.0-alpha04 restricted web targets to a single connection pool "to avoid 'database locked' issues that arise with OPFS". 3.1.0-alpha01/3.0.3 fixed a web bug where cancelling a coroutine mid-transaction left the database unusable. — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Room 3 can return `Promise<T>` from DAOs through a custom `@DaoReturnTypeConverter`: `db.getCoroutineScope().promise { executeAndConvert() }`. That is an official path to Promise-returning DAOs without the experimental suspend-export flag. The rows would still be Kotlin objects and `KtList`. — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Community sample [SeijinD/KMPWebRoom](https://github.com/SeijinD/KMPWebRoom) runs Room 3.0.0-alpha03 on Kotlin/Wasm with a worker driver and OPFS. It needs COOP/COEP headers, which it sets in its webpack config.
- Real-world reports, all informal: an Autodesk team shipped a KMP library to iOS, Android and a TypeScript React app. They hand-wrote a TS wrapper, could not `@JsExport` classes holding lists of data classes, found that switching to arrays broke iOS, and built a separate collections-bridge library. — [kotlinlang Slack (Autodesk)](https://slack-chats.kotlinlang.org/t/4976835/hello-my-team-at-autodesk-uses-kotlin-multiplatform-to-creat). Other users report `.d.ts` references to missing types (for example atomicfu `TraceBase`) that force `skipLibCheck: true`. — [discuss.kotlinlang.org](https://discuss.kotlinlang.org/t/generate-javascript-library-from-multiplatform-project/23705); [Slack](https://slack-chats.kotlinlang.org/t/12972729/in-our-final-evaluation-of-kotlin-mp-js-these-are-the-main-i)
- Deezer's [KustomExport](https://fr.github.com/deezer/KustomExport) is a KSP plugin that generates JS-friendly wrappers (for example `List` → `Array`, `Long` → `number`). It shows that companies automated the facade layer. Maintenance status was not checked.

### Inferences
- Answer to "must entities and DAOs be written in Kotlin?": **yes**. KSP and Kotlin codegen are mandatory, and the generated `_Impl` classes are plain Kotlin, not exported. For TS to use Room, someone writes Kotlin `@JsExport` facades per feature (or generates them with KSP), plus mapping types without `Long`, `List` or `Flow`. So the Vue team either learns Kotlin or depends on the mobile team for every query change.
- The worker URL is created inside Kotlin-compiled code with `import.meta.url`. Whether Vite's worker detection rewrites it correctly from inside a prebuilt npm package is not documented. Expect bundler friction like the sqlite-wasm/Vite issues in section 4.
- Bundle cost: the facade bundle includes the Kotlin stdlib parts used (after DCE), kotlinx-coroutines, Room runtime and the androidx sqlite driver, on top of the SQLite WASM binary. No published number was found.

### Gaps
- No public case study (JetBrains, Touchlab or a company blog) of sharing a Room or SQLDelight *persistence* module with a TS/React/Vue frontend. Known KMP-web stories are Compose for Web or shared business logic, not storage.
- No measured bundle size for Room 3 on `js` was found.

## 3. TypeScript definitions, npm publishing, tree-shaking, debugging in Vite

### Takeaway
On the `js` target, `.d.ts` generation, ESM output and npm publishing work (the user's crypto package proves it). The costs are a monolithic library bundle that the consumer's bundler can't tree-shake well, generated typings that sometimes degrade to `any`, and weak source-map debugging of Kotlin from a Vite app.

### Cited Findings
- `generateTypeScriptDefinitions()` in `js {}` emits a `.d.ts` from `@JsExport` declarations. Module kinds include UMD, CommonJS, AMD and ES modules. — [Kotlin docs: IR compiler](https://kotlinlang.org/docs/js-ir-compiler.html)
- Output granularity: `kotlin.js.ir.output.granularity` = `per-module` (default), `whole-program` or `per-file` (needs es2015/es2020). — [Kotlin docs: IR compiler](https://kotlinlang.org/docs/js-ir-compiler.html)
- Kotlin DCE runs only in production tasks and keeps `@JsExport` declarations as roots. The stdlib alone is about 1.3 MB of JS before DCE. Production builds also minify member names (`-Xir-minimized-member-names`). — [Kotlin docs: IR compiler](https://kotlinlang.org/docs/js-ir-compiler.html)
- Kotlin 2.3 made `@JsExport.Default` (default exports) and uniform companion access across module systems the default. — [What's new in Kotlin 2.3.0](https://kotlinlang.org/docs/whatsnew23.html)
- Publishing: the npm-publish Gradle plugin (v1.0) packages IR output with TypeScript declarations. Touchlab notes npm package names can't have uppercase letters. — [Slack: npm-publish](https://slack-chats.kotlinlang.org/t/481692/npm-publish-https-gitlab-com-lt-petuska-npm-publish-releases); [Touchlab: distributing Kotlin/JS libraries](https://dev.to/touchlab/different-ways-to-distribute-and-integrate-kotlinjs-library-1hg3). The user's own build uses the KGP `packageJson {}` DSL plus a custom `exports` map instead (local file).
- Source maps: developers report maps that "don't make any sense" once the library is packaged and consumed from npm. An older thread said the IR compiler lacked source-map support (dated). The kotlin-vite plugin's 0.6.3 notes say source maps "now work for the current module", which implies cross-module maps were still incomplete. — [Slack](https://slack-chats.kotlinlang.org/t/16136388/when-exporting-a-library-as-a-package-using-jsbrowserdevelop); [kotlin-vite issue 56](https://gitlab.com/opensavvy/automation/kotlin-vite/-/issues/56); [kotlin-vite 0.6.3](https://gitlab.com/opensavvy/automation/kotlin-vite/-/tags/0.6.3)
- Kotlin 2.4.20 added an experimental browser test DSL (Playwright + Mocha + webpack, "to be replaced with Vite in future releases"). So Kotlin's own JS tooling is still webpack-based. — [What's new in Kotlin 2.4.20](https://kotlinlang.org/docs/whatsnew2420.html)

### Inferences
- The consuming Vite app sees one prebuilt ESM file per Kotlin module. Kotlin DCE already removed what the exported facade doesn't reach, but Rollup can't tree-shake further inside it, so every exported DAO facade ships even if a page uses one.
- Debugging a Room query bug from the Vue side means stepping through minified, compiled Kotlin unless source maps and sources are shipped in the package. That is a real day-to-day cost for a frontend team that doesn't know Kotlin.

### Gaps
- No 2026 first-hand report of debugging a KMP npm package inside Vite with working source maps was found.

## 4. Web-native alternatives and schema sharing

### Takeaway
On the web, SQLite in a worker on OPFS is what every serious option runs on: Room's own sample worker, SQLDelight's community worker, sqlite-wasm and wa-sqlite. The schema can therefore be shared as **SQL** (Room's exported schema JSON / migration SQL, or SQLDelight `.sq`/`.sqm` files) without sharing Kotlin code. Dexie (IndexedDB) and PGlite (Postgres) can't reuse a SQLite schema directly.

### Cited Findings
- **SQLDelight**: the official `app.cash.sqldelight:web-worker-driver` is async (`generateAsync = true`, `awaitAs*()`) and "only compatible with browser targets". The documented worker is SQL.js (`@cashapp/sqldelight-sqljs-worker`), which keeps data in memory, and the setup uses webpack. Custom workers are allowed through a message protocol. — [SQLDelight JS docs](https://sqldelight.github.io/sqldelight/2.1.0/js_sqlite/). A wasmJs variant exists only as a community artifact (`me.gulya.sqldelight:web-worker-driver-wasm-js`). A sqlite-wasm/OPFS sample reportedly failed on Safari, which can't spawn workers from workers. — [Maven Central](https://central.sonatype.com/artifact/me.gulya.sqldelight/web-worker-driver-wasm-js); [SQLite forum](https://sqlite.org/forum/forumpost/449ae66eb1?t=c)
- SQLDelight generated code has the same `@JsExport` problem as Room for TS consumers, and its docs don't mention TS. Its advantage is that the schema and queries are plain `.sq` SQL files that other tools can read. — [SQLDelight JS docs](https://sqldelight.github.io/sqldelight/2.1.0/js_sqlite/)
- **@sqlite.org/sqlite-wasm (official)** has these VFS options:
  - `opfs`: worker only, needs COOP/COEP (SharedArrayBuffer), multi-tab with exclusive file locks (`SQLITE_BUSY`), not Safari < 17.
  - `opfs-wl`: Web Locks, v3.53+.
  - `opfs-sahpool`: no COOP/COEP, fastest, but one instance per directory and no concurrent multi-tab use.
  - `kvvfs`: localStorage, about 5 MB.
  Browsers: Chromium since mid-2022, Firefox 111+, Safari 16.4+. OPFS is unavailable or limited in incognito, and OPFS data can be lost to cleanup or antivirus. — [sqlite.org persistence](https://sqlite.org/wasm/doc/trunk/persistence.md)
- sqlite-wasm with Vite: community guides report needing to exclude `@sqlite.org/sqlite-wasm` from `optimizeDeps` and use ES-module workers. 3.51.x created workers without `{type:'module'}`. Its worker variant needs cross-origin-isolation headers. — [sqlite-wasm README](https://github.com/sqlite/sqlite-wasm/); [forge-orm browser notes](https://raw.githubusercontent.com/johnsonfash/forge-orm/HEAD/docs/BROWSER.md)
- **wa-sqlite**: PowerSync (Nov 2025, updated May 2026) recommends `OPFSCoopSyncVFS` as the general default. It allows multiple connections, needs no COOP/COEP, and stays fast past 1 GB, but has no concurrent transactions. `IDBBatchAtomicVFS` is the IndexedDB fallback (Safari incognito) and degrades past about 100 MB. `OPFSWriteAheadVFS` (Apr 2026) is Chrome 121+ only. Their production design is one dedicated DB worker, cross-tab messaging and a Web Lock. Official `opfs` is "not recommended yet" because of COOP/COEP. — [PowerSync: SQLite persistence on the web](https://powersync.com/blog/sqlite-persistence-on-the-web). One user report of multi-tab deadlocks with OPFSCoopSyncVFS conflicts with that recommendation. — [powersync-js #785](https://github.com/powersync-ja/powersync-js/issues/785)
- **Dexie (IndexedDB)**: `liveQuery()` turns a Promise query into an Observable that re-runs on relevant committed writes, including writes from other tabs and workers. Vue has no dedicated hook; use `useObservable` from `@vueuse/rxjs`. The schema is declared as `db.version(n).stores({...})`, a key/index description rather than SQL. — [Dexie liveQuery docs](https://dexie.org/docs/liveQuery())
- **PGlite**: Postgres in WASM, about 2.6–3 MB gzipped. Persistence is `idb://` (IndexedDB) or OPFS via an access-handle pool (worker only). It is single-connection, so multiple tabs conflict, and the README calls it Alpha. — [PGlite README](https://github.com/electric-sql/pglite); [RxDB article](https://rxdb.info/articles/tanstack-db/tanstack-db-pglite.html); [InfoQ](https://www.infoq.com/news/2024/05/pglite-wasm-postgres-browser)

### Inferences
- How each option shares schema with mobile:
  - **Room 3 on web**: shares everything (entities, DAOs, migrations) but costs a Kotlin facade per feature and a Kotlin runtime in the bundle.
  - **sqlite-wasm or wa-sqlite in TS**: can reuse Room's exported `schemas/*.json` (CREATE statements, identity hash) or hand-written migration `.sql` files as the single source of truth. Queries are written twice (DAO `@Query` vs TS), and a CI check can diff the schemas.
  - **SQLDelight**: `.sq` files are the most portable shared contract, since TS tooling could generate code from the same SQL. It means moving mobile off Room.
  - **Dexie / PGlite**: share no schema with mobile SQLite. PGlite's dialect differs, and Dexie has no SQL.
- Dexie has the best Vue reactivity story (liveQuery with cross-tab updates). With Room-on-web you would rebuild reactivity by exporting `InvalidationTracker` Flows through callbacks.

### Gaps
- No benchmark comparing Room 3's `WebWorkerSQLiteDriver` with sqlite-wasm or wa-sqlite used directly.
- Whether the androidx sample worker uses `opfs` (COOP/COEP needed) or `opfs-sahpool` was not confirmed. The KMPWebRoom sample needed COOP/COEP, which suggests `opfs`.

## 5. Sharing "contracts" rather than storage engines

### Takeaway
The lower-cost pattern supported by the evidence: share **pure logic and data contracts** through KMP → npm, with small exports of primitives, strings and byte arrays, as `@uangku/core-crypto` already does. Share the **schema as SQL or JSON artifacts**, and let each platform own its storage engine and queries.

### Cited Findings
- `@JsExport` handles simple APIs well: primitives, strings, typed arrays, value classes (Stable in 2.4), enums, `@JsNoRuntime` interfaces. Problems pile up with collections, `Long`, suspend and `Flow`. — [Kotlin docs: JS interop](https://kotlinlang.org/docs/js-to-kotlin-interop.html); [What's new in Kotlin 2.4.0](https://kotlinlang.org/docs/whatsnew24.html)
- Room's Gradle plugin writes exported schema JSON per database version (`schemas/.../1.json`), checked into the repo for validation and auto-migrations. That is a machine-readable schema artifact other tools can read. — [Room 3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- PowerSync is one product with SDKs for both Kotlin and JS on SQLite. Its web side is a TS SDK over wa-sqlite, not Kotlin compiled to JS, which shows a vendor choosing per-platform engines over shared code. — [PowerSync blog](https://powersync.com/blog/sqlite-persistence-on-the-web)

### Inferences
- Recommended split for Uangku:
  - In KMP (as today): crypto, envelope sealing and opening, canonical serialization, validation rules, ID generation, money math. Export them with primitive or `ByteArray`/`Int8Array` signatures.
  - Shared as data: SQL migration files or Room's schema JSON, plus test vectors (JSON fixtures both sides must pass).
  - Per platform: Room on mobile; on web, sqlite-wasm or wa-sqlite (`OPFSCoopSyncVFS`), or Dexie if SQL parity isn't needed, behind a TS repository.
- Since the data layer for an end-to-end-encrypted finance app mostly stores ciphertext, the high-value shared part is the crypto and envelope contract, which is already shared, not the DAO layer.

### Gaps
- No public write-up found of a team doing exactly "KMP logic as npm + SQL schema shared, separate storage engines" with a Vue frontend. The pattern is inferred from the limits documented above.
