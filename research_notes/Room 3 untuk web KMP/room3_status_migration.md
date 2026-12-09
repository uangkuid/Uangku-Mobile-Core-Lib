# Room 3 (androidx.room3): release status and breaking changes from Room 2.7 to 3.0 (as of 8 December 2026)

Context for the migration questions: the `libs/core_database` module in this repo uses Room 2.7.2 (`androidx.room`), KSP 2.3.2, `androidx.sqlite:sqlite-bundled` 2.5.1 and the `androidx.room` Gradle plugin. Its targets are Android, `iosX64`, `iosArm64` and `iosSimulatorArm64`, and it has a generic `BaseDao<T>` with suspend `@Insert(REPLACE)`, `@Update` and `@Delete`. In the repo, `DatabaseBuilder.android.kt` and `DatabaseBuilder.ios.kt` call `setQueryCoroutineContext` and `fallbackToDestructiveMigration(true)` but not `setDriver`, even though their KDoc says "Uses BundledSQLiteDriver". The Android file imports `SupportSQLiteDatabase` and `FrameworkSQLiteOpenHelperFactory`.

## Q1. Which Room 3 versions exist, when were they released, and what are the coordinates?

### Takeaway
Room 3.0.0 went stable on 1 July 2026. The latest stable is **3.0.3** (9 September 2026), and the latest pre-release is **3.1.0-alpha04** (18 November 2026). The coordinates are `androidx.room3:room3-*` with the Gradle plugin `androidx.room3`. Room 3.0.x needs `androidx.sqlite` 2.7.x, and the current stable sqlite is 2.7.1.

### Cited Findings
- Release table on the official release page, last updated 18 November 2026: Stable 3.0.3, no RC or beta, Alpha 3.1.0-alpha04 — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Version history from the same page:
  - 3.0.0-alpha01: 11 March 2026
  - alpha02: 25 March 2026
  - alpha03: 8 April 2026
  - alpha04: 6 May 2026
  - alpha05: 19 May 2026
  - alpha06: 3 June 2026
  - rc01: 17 June 2026
  - **3.0.0: 1 July 2026**
  - 3.0.1: 29 July 2026
  - 3.0.2: 26 August 2026
  - 3.0.3: 9 September 2026
  - 3.1.0-alpha01: 9 September 2026
  - 3.1.0-alpha03: 21 October 2026
  - 3.1.0-alpha04: 18 November 2026

  Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- The Android Developers Blog announced the first alpha on 13 March 2026 in "Room 3.0 – Modernizing Room" — [Android Developers Blog](https://android-developers.googleblog.com/2026/03/room-30-modernizing-room.html)
- Dependencies: `implementation("androidx.room3:room3-runtime:3.0.3")` and `ksp("androidx.room3:room3-compiler:3.0.3")`. Gradle plugin: `id("androidx.room3")`, with a `room3 { schemaDirectory("$projectDir/schemas") }` extension. "Setting a `schemaDirectory` is required when using the Room Gradle Plugin." — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Artifacts listed in the room3-compiler 3.0.3 POM's dependencyManagement:
  - room3-common, room3-runtime, room3-compiler
  - room3-gradle-plugin, room3-migration, room3-testing
  - room3-paging, room3-paging-guava, room3-paging-rxjava3
  - room3-rxjava3, room3-guava, room3-livedata
  - room3-sqlite-wrapper
  - room3-compiler-processing, room3-external-antlr

  Source: [room3-compiler-3.0.3.pom](https://dl.google.com/android/maven2/androidx/room3/room3-compiler/3.0.3/room3-compiler-3.0.3.pom)
- room3-runtime 3.0.3 Gradle metadata, common dependencies:
  - `androidx.sqlite:sqlite` 2.7.1
  - `androidx.sqlite:sqlite-async` 2.7.1
  - `sqlite-framework` 2.7.0
  - `kotlin-stdlib` 2.1.20
  - `kotlinx-coroutines-core` 1.9.0
  - `atomicfu` 0.28.0

  The 3.0.0 runtime depended on sqlite 2.7.0. Sources: [room3-runtime-3.0.3.module](https://dl.google.com/android/maven2/androidx/room3/room3-runtime/3.0.3/room3-runtime-3.0.3.module), [room3-runtime-3.0.0.module](https://dl.google.com/android/maven2/androidx/room3/room3-runtime/3.0.0/room3-runtime-3.0.0.module)
- androidx.sqlite versions:
  - Stable is 2.7.1 (9 September 2026); alpha is 2.8.0-alpha04 (18 November 2026)
  - 2.7.0 (1 July 2026, the same day as Room 3.0.0) added js/wasmJs targets
  - 2.7.0 added the `sqlite-async` artifact (suspend expect/actual helpers in the `androidx.sqlite.async` package) and `sqlite-web` (`WebWorkerSQLiteDriver`)

  Source: [SQLite release notes](https://developer.android.com/jetpack/androidx/releases/sqlite)
- The official KMP Room page's version catalog now shows `room3 = "3.1.0-alpha04"` and `sqlite = "2.7.1"` with `androidx.sqlite:sqlite-bundled` — [Room (Kotlin Multiplatform)](https://developer.android.com/kotlin/multiplatform/room)
- Room 2.x status: the latest stable is 2.8.5 (9 September 2026), with no alpha or beta. The blog says 2.x is in maintenance mode, with bug fixes and dependency updates "until Room 3 becomes stable". The 2.x release page gives no end-of-life date. Sources: [Room release notes](https://developer.android.com/jetpack/androidx/releases/room), [Android Developers Blog](https://android-developers.googleblog.com/2026/03/room-30-modernizing-room.html)

### Inferences
- For a production migration, pin `room3 = "3.0.3"` and `sqlite-bundled = "2.7.1"`. The current sqlite-bundled 2.5.1 must be bumped, because room3-runtime pulls `androidx.sqlite` 2.7.x and the bundled driver should match it.
- 3.1.0 is still alpha and needs Kotlin 2.2+ (see Q4). Use it only if you need `allowDataLossOnRecovery`, the `kotlin.uuid.Uuid` converter or property-centric annotations.

### Gaps
- 3.1.0-alpha02 does not appear on the release page. I could not tell whether it was skipped or is missing from the page.
- The API reference says `setConnectionPoolTimeout` and `allowDataLossOnRecovery` were "Added in 3.1.0-alpha04". The release notes put them in alpha01 and alpha03. This is a minor documentation inconsistency.

## Q2. Which KMP targets does Room 3 officially support, and since when?

### Takeaway
room3-runtime publishes these targets:
- Android and JVM
- iosArm64 and iosSimulatorArm64
- macosArm64
- linuxX64 and linuxArm64
- tvOS and watchOS
- js and wasmJs

**There is no iosX64, macosX64, tvosX64 or watchosX64**, and no mingw. This is a blocking issue for this repo, which declares `iosX64` and `kspIosX64`.

### Cited Findings
- Native variants in room3-runtime 3.0.0:
  - iosArm64, iosSimulatorArm64
  - linuxArm64, linuxX64
  - macosArm64
  - tvosArm64, tvosSimulatorArm64
  - watchosArm32, watchosArm64, watchosDeviceArm64, watchosSimulatorArm64

  No iosX64, macosX64, tvosX64 or watchosX64, and no mingw. Source: [room3-runtime-3.0.0.module](https://dl.google.com/android/maven2/androidx/room3/room3-runtime/3.0.0/room3-runtime-3.0.0.module)
- 3.0.3 has the same native set, plus android, jvm, js and wasmJs variants — [room3-runtime-3.0.3.module](https://dl.google.com/android/maven2/androidx/room3/room3-runtime/3.0.3/room3-runtime-3.0.3.module)
- 3.1.0-alpha04 removed the `watchosArm32` target, "which Kotlin 2.5 no longer supports" — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- JS and WasmJS are new in Room 3.0, from 3.0.0-alpha01 onward. The web driver is `WebWorkerSQLiteDriver` in `androidx.sqlite:sqlite-web` and stores data in OPFS. No default worker ships with it; the androidx repo has an example worker and [room-web-demo](https://github.com/danysantiago/room-web-demo/). Web targets are restricted to a single connection pool (from 3.0.0-alpha04). Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- 3.0.0-alpha02 added js, wasmJs, tvOS and watchOS targets to `room3-paging` — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Room 2.x history:
  - KMP support (Android, iOS, JVM and other native targets) arrived in 2.7.0 (April 2025)
  - watchOS and tvOS arrived in 2.8.0-alpha01 / 2.8.0

  Source: [Room release notes](https://developer.android.com/jetpack/androidx/releases/room)
- Blog: Room 3.0 adds JS and WASM "to the existing Android, iOS, and JVM desktop targets" — [Android Developers Blog](https://android-developers.googleblog.com/2026/03/room-30-modernizing-room.html)

### Inferences
- Before switching to room3, remove `iosX64()` (Intel Mac simulator) and `kspIosX64` from `libs/core_database`. Because this module is an `api` dependency of consumers, the other modules and `composeApp`, which declare `iosX64` too, would also fail to resolve room3 for that target. Most likely `iosX64` has to be dropped across the whole build.
- I did not verify when x64 Apple targets were dropped. Room 2.7 shipped iosX64, so this is a new constraint relative to 2.7.2.

### Gaps
- I found no release-note line announcing the removal of iosX64. I inferred it from the Gradle module metadata, not from prose.

## Q3. What are the breaking changes from 2.x to 3.0, and do any affect `BaseDao<T>`?

### Takeaway
The breaking changes are:
- a new package and coordinates
- KSP-only, Kotlin-codegen-only
- coroutines only: DAO functions must be `suspend` unless they return Flow or a converter type
- no SupportSQLite: a `SQLiteDriver` is mandatory
- suspend `SQLiteConnection`-based migrations and callbacks
- renamed type-converter annotations
- reactive integrations moved to `@DaoReturnTypeConverters`
- the Observer-based InvalidationTracker removed

Nothing in the sources changes `@Insert`, `@Update`, `@Delete`, `@Upsert` or `OnConflictStrategy`. A suspend generic `BaseDao<T>` should migrate with import changes only (not verified by a compile).

### Cited Findings
**Package and coordinates**
- The package is `androidx.room3`, and every artifact moved, for example `androidx.room:room-runtime` → `androidx.room3:room3-runtime`. The purpose is "to prevent compatibility issues with existing Room 2.x implementations and for libraries with transitive dependencies to Room (for example, WorkManager)". Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- Migration step: "Replace `import androidx.room.*` with `import androidx.room3.*`" — [Migrate from Room 2.x to Room 3.0](https://developer.android.com/training/data-storage/room/migration-2-to-3)

**KSP and Kotlin only**
- "Room 3.0 only generates Kotlin code and is only a Kotlin Symbol Processor (KSP)... configuration of annotation processor via KAPT or JavaAP is no longer possible." KSP can still process Java sources. Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)

**Coroutines only**
- "DAO functions have to be suspending unless they are returning a reactive type, such as a `Flow` or a custom DAO return type."
- `Executor` configuration is gone; you provide a `CoroutineContext` via the builder instead.
- `RoomDatabase.useReaderConnection` and `useWriterConnection` are suspend.

  Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- The blog states it directly: "Room 3.0 disallows blocking DAO functions." — [Android Developers Blog](https://android-developers.googleblog.com/2026/03/room-30-modernizing-room.html)

**No SupportSQLite; a driver is required**
- "A `SQLiteDriver` is now *required* to build a `RoomDatabase`."
- The `RoomDatabase` APIs that mirrored `SupportSQLiteDatabase` are removed, and so is `openHelper`.
- Mappings: `runInTransaction{}` → `withWriteTransaction{}`; `query(...)`/Cursor → `useReaderConnection { it.usePrepared(...) }`

  Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- In Room 2.8, leaving out `setDriver` meant compatibility mode. In Room 3 that mode no longer exists. Source: [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3)
- The compat artifact `androidx.room3:room3-sqlite-wrapper` provides `roomDatabase.getSupportWrapper()` (replacing `openHelper.writableDatabase`). The KMP guide adds it in `androidMain` only. Sources: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3), [Room KMP guide](https://developer.android.com/kotlin/multiplatform/room)

**Migrations and callbacks**
- They now take `SQLiteConnection` and are **`suspend`**:
  - `Migration.migrate(connection)`
  - `AutoMigrationSpec.onPostMigrate(connection)`
  - `RoomDatabase.Callback.onCreate`, `onOpen` and `onDestructiveMigration`
- The guide's example uses `androidx.sqlite.async.executeSQL`.

  Sources: [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3), [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- `@RawQuery` takes `RoomRawQuery` instead of `SupportSQLiteQuery` — [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3)

**Type converter renames (3.0.0-rc01)**
- `@TypeConverter` → `@ColumnTypeConverter`
- `@TypeConverters` → `@ColumnTypeConverters`
- `@ProvidedTypeConverter` → `@ProvidedColumnTypeConverter`
- `Builder.addTypeConverter` → `addColumnTypeConverter`

  Sources: [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3), [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)

**Reactive and Paging types**
- These now need `@DaoReturnTypeConverters(...)` on the `@Dao` or `@Database`:

  | Return type | Converter | Artifact |
  |---|---|---|
  | `PagingSource` | `PagingSourceDaoReturnTypeConverter` | `room3-paging` |
  | Rx types | `RxDaoReturnTypeConverters` | `room3-rxjava3` |
  | `ListenableFuture` | `GuavaDaoReturnTypeConverter` | `room3-guava` |
  | `LiveData` | `LiveDataDaoReturnTypeConverter` | `room3-livedata` |

- `Flow` remains built in.

  Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)

**InvalidationTracker**
- `InvalidationTracker.Observer`, `addObserver` and `removeObserver` are removed. Use `invalidationTracker.createFlow("Table")`. Source: [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3)

**Other API changes in the 3.0 cycle**
- `clearAllTables()` is common and `suspend` (alpha02).
- `fallbackToDestructiveMigration(dropAllTables: Boolean = true)` now has a default value.
- `DatabaseConfiguration` is removed from the public API (alpha04).
- New builder functions: `setSingleConnectionPool()` and `setMultipleConnectionPool()` (alpha04).
- Context-less `Room.databaseBuilder` and `Room.inMemoryDatabaseBuilder` overloads (alpha03).
- `@Relation` / `@Junction` `parentColumns` and `entityColumns` became arrays (alpha05). This breaks sources that pass a single string.
- New features: `@Entity(withoutRowId=…)`, `@Fts5`, `PrimaryKey.algorithm`, and constructor default values in query result classes.

  Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)

**Builder API that still exists in 3.0**
- In common code: `setDriver`, `setQueryCoroutineContext` (which throws if the context has no dispatcher), `fallbackToDestructiveMigration(dropAllTables = true)`, `addMigrations`, `addAutoMigrationSpec`, `addCallback`, `addColumnTypeConverter`, `addDaoReturnTypeConverter`, `setJournalMode`.
- Android-only: `allowMainThreadQueries`, `createFromAsset`/`File`/`InputStream`, `enableMultiInstanceInvalidation`, `setAutoCloseTimeout`.

  Source: [RoomDatabase.Builder reference](https://developer.android.com/reference/kotlin/androidx/room3/RoomDatabase.Builder)

**Doc inconsistency to flag**
- The KMP Room page, already set to room3 3.1.0-alpha04, still says to use `RoomDatabase.Builder.setCoroutineContext` and shows a `room { }` extension. The Room3 reference and the migration guide use `setQueryCoroutineContext` and `room3 { }`. Trust the reference. Sources: [Room KMP guide](https://developer.android.com/kotlin/multiplatform/room), [Builder reference](https://developer.android.com/reference/kotlin/androidx/room3/RoomDatabase.Builder)
- The KMP page's KSP example also still lists `kspIosX64`, which conflicts with the published targets in Q2.

**Schema export and proguard**
- Schema export works through the room3 Gradle plugin, with output per variant, e.g. `schemas/flavorOneDebug/<db>/1.json` — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- New proguard rule: `-keep class * extends androidx.room3.RoomDatabase { <init>(); }` — [Room KMP guide](https://developer.android.com/kotlin/multiplatform/room)

### Inferences
**Impact on this repo's `BaseDao<T>`**
- All four functions are already `suspend` and use `@Insert(onConflict = OnConflictStrategy.REPLACE)`, `@Update` and `@Delete`. None of the sources mention changes to these annotations or `OnConflictStrategy`, so only the imports should change, from `androidx.room.*` to `androidx.room3.*`.
- Generic DAO superinterfaces were never listed as removed. Expect them to keep working, but confirm with a compile.

**Impact on `DatabaseBuilder` actuals**
- Both must call `setDriver(BundledSQLiteDriver())`, which is required in Room 3.
- The Android file must drop its unused `SupportSQLiteDatabase` and `FrameworkSQLiteOpenHelperFactory` imports. They come from `androidx.sqlite.db.*`, which Room 3 no longer brings in.
- `setQueryCoroutineContext` and `fallbackToDestructiveMigration(true)` keep the same names.
- Note: on Room 2.7 non-Android targets already require a driver, so the current iOS actual only works if the consumer sets the driver before calling `build(builder)`. Worth checking.

**Gradle**
- Change the plugin alias from `androidx.room` to `androidx.room3`, the extension from `room {}` to `room3 {}`, and the `ksp*` configurations to use `room3-compiler`.
- Existing exported schema JSON should still be usable for auto-migrations. This is not verified.

**Database file compatibility**
- The on-disk SQLite format and Room's identity hash are not described as changing. A same-version open should work, but this is not verified. Test it with a database created by 2.7.2.

### Gaps
- No source explicitly confirms that `@Insert`, `@Update`, `@Delete`, `@Upsert` and `OnConflictStrategy` are unchanged in 3.0. This is concluded from their absence in all change lists.
- No source states whether Room 3's identity hash or schema JSON format differs from 2.x's. Existing schema files and on-device databases should be tested.

## Q4. What are the minimum Kotlin, KSP and AGP versions?

### Takeaway
No official page states minimums for Room 3.0.x. The artifacts suggest:
- Kotlin ≥ 2.1.x for runtime consumers
- a compiler built against Kotlin 2.3.20 / KSP API 2.0.10-1.0.24
- **3.1.0 needs kotlinc 2.2**

Kotlin 2.3.0 with KSP 2.3.x (this repo) should satisfy 3.0.x, but this is not officially confirmed.

### Cited Findings
- 3.1.0-alpha03: "Libraries now target Kotlin 2.2 and require kotlinc 2.2". The same change is in sqlite 2.8.0-alpha03. Sources: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3), [SQLite release notes](https://developer.android.com/jetpack/androidx/releases/sqlite)
- room3-runtime 3.0.0 and 3.0.3 depend on `kotlin-stdlib` 2.1.20 and `kotlinx-coroutines-core` 1.9.0 — [room3-runtime-3.0.3.module](https://dl.google.com/android/maven2/androidx/room3/room3-runtime/3.0.3/room3-runtime-3.0.3.module)
- room3-compiler 3.0.3 depends on `kotlin-stdlib` 2.3.20, `symbol-processing-api` 2.0.10-1.0.24 and KotlinPoet 2.0.0 — [room3-compiler-3.0.3.pom](https://dl.google.com/android/maven2/androidx/room3/room3-compiler/3.0.3/room3-compiler-3.0.3.pom)
- The room3-runtime 3.0.3 module was published with Gradle 9.5.0 (metadata only, not a requirement) — [room3-runtime-3.0.3.module](https://dl.google.com/android/maven2/androidx/room3/room3-runtime/3.0.3/room3-runtime-3.0.3.module)
- Room 2.x baselines:
  - 2.7.0 requires Kotlin 2.0+ and recommends KSP2
  - The 2.8.0-rc02 Room Gradle Plugin requires AGP 8.4+
  - minSdk was raised to 23 in 2.8.0

  Source: [Room release notes](https://developer.android.com/jetpack/androidx/releases/room)
- sqlite 2.6.0 raised the Android minSdk from 21 to 23 — [SQLite release notes](https://developer.android.com/jetpack/androidx/releases/sqlite)
- The blog post gives no exact Kotlin, KSP or AGP versions — [Android Developers Blog](https://android-developers.googleblog.com/2026/03/room-30-modernizing-room.html)

### Inferences
- Plan for Android minSdk ≥ 23 and AGP ≥ 8.4, carried over from Room 2.8.
- Because room3-compiler's POM pulls kotlin-stdlib 2.3.20 onto the KSP processor classpath, a Kotlin 2.3.0 project should be fine. Gradle may resolve stdlib 2.3.20 for the processor; this is not verified.
- The repo's KSP 2.3.2 is a KSP2 release that is decoupled from the Kotlin version, so it should work.

### Gaps
- No official minimum Kotlin, KSP or AGP is documented for Room 3.0.x. The Room3 page does not state the Room3 Gradle plugin's AGP minimum; 8.4 is inherited from 2.8 and assumed.

## Q5. What are the official migration guide steps?

### Takeaway
Google recommends two phases:
1. Modernize on Room 2.8.x: KSP, suspend DAOs, driver APIs, `setDriver` last, `createFlow`.
2. Switch to Room 3: swap coordinates and imports, rename converters, make migrations and callbacks suspend, register DAO return type converters.

For a module that is already KMP on 2.7, it is "mostly updating import references".

### Cited Findings
- Guide URL: https://developer.android.com/training/data-storage/room/migration-2-to-3. It recommends "migrating in two distinct phases: first preparing and modernizing your codebase in Room 2.x, and then switching to Room 3.0". Phase 1 uses Room 2.8 (example `room2 = "2.8.4"`). Source: [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3)
- Phase 1 (on 2.8.x):
  1. KAPT → KSP
  2. Make DAOs `suspend` (except Flow/Rx)
  3. Executor → `setQueryCoroutineContext`
  4. Migrations, callbacks and `@RawQuery` → `SQLiteConnection` / `RoomRawQuery`
  5. `withTransaction`/`runInTransaction` → `useWriterConnection { it.immediateTransaction { } }`
  6. Use `room-sqlite-wrapper` for leftover SupportSQLite code
  7. Call `setDriver(BundledSQLiteDriver())` as the final step. "After you set a driver, Room disables compatibility mode, and any remaining direct calls to SupportSQLiteDatabase APIs... throw an exception."
  8. Replace `InvalidationTracker.Observer` with `createFlow`

  Source: [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3)
- Phase 2 (to 3.0):
  1. Swap `androidx.room` → `androidx.room3` dependencies and imports
  2. Rename converter APIs
  3. Make `Migration.migrate` and `Callback.*` suspend functions
  4. Add `@DaoReturnTypeConverters` for Paging, Rx, Guava and LiveData
  5. Confirm Observer removal
  6. Optionally replace `useWriterConnection{immediateTransaction{}}` with `withWriteTransaction`/`withReadTransaction`

  Source: [Migration guide](https://developer.android.com/training/data-storage/room/migration-2-to-3)
- "If Room was being used in a KMP project, then migrating to 3.0 is simpler as it mostly involves updating import references" — [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)
- The blog advises isolating Room in its own module so that the Kotlin and KSP setup does not affect the rest of the codebase — [Android Developers Blog](https://android-developers.googleblog.com/2026/03/room-30-modernizing-room.html)
- The release notes are at https://developer.android.com/jetpack/androidx/releases/room3. Issue tracker component: 413107. Source: [Room3 release notes](https://developer.android.com/jetpack/androidx/releases/room3)

### Inferences
Concrete checklist for `libs/core_database`:
1. Remove `iosX64` and `kspIosX64` (blocking).
2. `libs.versions.toml`:
   - `room3 = "3.0.3"`, `sqlite-bundled = "2.7.1"`
   - libraries `androidx.room3:room3-runtime` and `androidx.room3:room3-compiler`
   - plugin `androidx.room3`
3. `room {}` → `room3 { schemaDirectory(...) }`.
4. Replace `androidx.room.*` imports with `androidx.room3.*` (Dao, Insert, Update, Delete, OnConflictStrategy, RoomDatabase, Database, ConstructedBy, RoomDatabaseConstructor, …).
5. Add `.setDriver(BundledSQLiteDriver())` to both `DatabaseBuilder` actuals and remove the `androidx.sqlite.db.*` imports.
6. Rename any `@TypeConverter(s)` and make any `Migration`/`Callback` overrides `suspend`.
7. Update the proguard keep rule to `androidx.room3.RoomDatabase`.
8. Test opening a database created by 2.7.2.

Skipping the 2.8 intermediate step is reasonable here, because the module is already KMP, KSP and suspend-only.

### Gaps
- The guide does not cover `MigrationTestHelper` / `room3-testing` changes. I found none documented.
