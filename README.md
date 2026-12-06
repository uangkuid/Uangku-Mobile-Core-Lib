# Uangku Mobile Core Library

A Kotlin Multiplatform library (Android and iOS, plus Web for `core_crypto`) that provides the core building
blocks of the Uangku platform: networking, dependency injection, Zero-Knowledge cryptography, navigation, and
database access.

This is a **library, not an app**. Every public declaration is API surface that other projects depend on.
Consumers own the composition root: these modules never call `startKoin`, never hardcode endpoints, and make
no assumptions about the structure of the host app.

## Modules

| Module | Artifact ID | Targets | Status | Documentation |
|--------|-------------|---------|--------|---------------|
| `core_network` | `core-network` | Android, iOS | Ready: Ktor client, error mapping, authentication, retry, serialization, Koin module | [docs/core_network.md](docs/core_network.md) |
| `core_crypto` | `core-crypto` | Android, iOS, Web (Kotlin/JS) | Ready: Zero-Knowledge 2SKD toolkit, see below | [docs/core_crypto.md](docs/core_crypto.md) |
| `core_database` | `core-database` | Android, iOS | Ready: Room KMP abstraction (`DatabaseBuilder`, `BaseDao`, `BaseRepository`, `SafeDatabaseCall`) | [docs/core_database.md](docs/core_database.md) |
| `core_di` | `core-di` | Android, iOS | **Placeholder**: contains only `Platform` boilerplate, no implementation yet | [docs/core_di.md](docs/core_di.md) |
| `core_navigation` | `core-navigation` | Android, iOS | **Placeholder**: contains only `Platform` boilerplate, no navigation logic yet | [docs/core_navigation.md](docs/core_navigation.md) |

> The per-module documentation in `docs/` is written in Bahasa Indonesia.

### `core_crypto` at a glance

A single `commonMain` codebase shared by every platform:

- 2SKD key derivation: PBKDF2-HMAC-SHA256 and HKDF-SHA256, with NFC normalization.
- AES-256-GCM (`SealedData`, `AesGcmCipher`), RSA-OAEP-SHA256 4096, and ECDSA P-256.
- Hybrid envelope v3 (`ek` / `ct` / `sig`) with the envelope context bound as AAD, plus `openWithAnyKey` and
  `reseal` to re-sign data after a password reset.
- Key identity and TOFU pinning (`KeyFingerprint`, `KeyPinStore`).
- The `AccountCrypto` facade for register, login, password change, and reset flows.
- `LocalCacheKeyring` for encrypted local cache keys.
- `SecureStorage` backed by the Android Keystore and the iOS Keychain (not available on Web yet).
- Outputs are verified byte-for-byte against the backend's test vectors.

The module handles cryptography only and performs **no HTTP**; the host app calls the backend endpoints. The
underlying engine is `cryptography-kotlin` (JCA on Android, CryptoKit and CommonCrypto on iOS, WebCrypto on
Web).

## Installation (Android and iOS)

### Step 1: Add the snapshot repository

In `settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositories {
        maven("https://central.sonatype.com/repository/maven-snapshots/")
        google()
        mavenCentral()
    }
}
```

### Step 2: Add the dependencies

The group is `com.oratakashi.uangku` and the current version is `0.0.1-SNAPSHOT`. These are Kotlin
Multiplatform libraries, so depend on the root artifact (no `-android` suffix); Gradle selects the matching
platform variant through Gradle module metadata.

In the `commonMain` source set of your KMP project:

```kotlin
commonMain.dependencies {
    implementation("com.oratakashi.uangku:core-network:0.0.1-SNAPSHOT")
    implementation("com.oratakashi.uangku:core-crypto:0.0.1-SNAPSHOT")
    implementation("com.oratakashi.uangku:core-database:0.0.1-SNAPSHOT")
    // Placeholders, nothing to consume yet:
    // implementation("com.oratakashi.uangku:core-di:0.0.1-SNAPSHOT")
    // implementation("com.oratakashi.uangku:core-navigation:0.0.1-SNAPSHOT")
}
```

For a plain Android project, use the same coordinates in a regular `dependencies { }` block.

## Installation (Web, `core_crypto`)

`core_crypto` is also compiled to Kotlin/JS (ES module with TypeScript definitions) on top of WebCrypto and
published to npm as `@uangku/core-crypto`:

```bash
npm i @uangku/core-crypto            # release (dist-tag: latest)
npm i @uangku/core-crypto@snapshot   # snapshot built from dev
```

Local build instructions, the TypeScript facade API (`UangkuCrypto`, `UnlockedSession`, and others), and the
npm Trusted Publishing setup are documented in [docs/core_crypto.md](docs/core_crypto.md#web-kotlinjs).

## Repository structure

```
libs/
  core_network/      Ktor client + Koin
  core_crypto/       2SKD crypto (commonMain, mobileMain, androidMain, iosMain, jsMain)
  core_database/     Room KMP
  core_di/           placeholder
  core_navigation/   placeholder
composeApp/          Compose Multiplatform sample app (shared code)
androidApp/          Android application, entry point for the sample app
iosApp/              Xcode project, iOS entry point
build-logic/         Convention plugin `uangku.maven-publish`
docs/                Per-module documentation
.github/workflows/   CI: tests and npm publishing for core_crypto
```

Other documents at the repository root:

- [AGENT.md](AGENT.md): working rules for AI agents and contributors (`CLAUDE.md` is a symlink to this file).
- [plan.md](plan.md) and [handoff.md](handoff.md): the plan and status of the most recent Zero-Knowledge
  hardening work on `core_crypto`, used as the handoff protocol between agents (see AGENT.md).
- [encryption.md](encryption.md), [vector-report.md](vector-report.md), [faq-backend.md](faq-backend.md):
  encryption contract notes, the test vector report, and the backend FAQ.

## Tech stack

| Component | Version |
|-----------|---------|
| Kotlin | 2.3.0 |
| Android Gradle Plugin | 9.0.0 |
| Compose Multiplatform | 1.10.0 |
| Ktor client | 3.4.0 |
| Koin BOM | 4.2.0 |
| Room / SQLite bundled | 2.7.2 / 2.5.1 |
| cryptography-kotlin | 0.6.0 |
| kotlinx-coroutines / serialization | 1.8.1 / 1.7.3 |
| Android | minSdk 24, compileSdk and targetSdk 36 |

The authoritative versions live in [gradle/libs.versions.toml](gradle/libs.versions.toml).

## Development

Prerequisites: JDK 17. iOS targets can only be built and tested on macOS.

```shell
# Build the Android sample app
./gradlew :composeApp:assembleDebug        # Windows: .\gradlew.bat :composeApp:assembleDebug

# core_crypto tests
./gradlew :libs:core_crypto:testAndroidHostTest      # JCA, runs on the JVM
./gradlew :libs:core_crypto:jsNodeTest               # WebCrypto, requires Node >= 20
./gradlew :libs:core_crypto:iosSimulatorArm64Test    # requires macOS and an iOS runtime

# All tests
./gradlew allTests
```

To run the iOS app, open [iosApp](iosApp) in Xcode and run it from there.

### Publishing

Maven coordinates are configured in `gradle.properties` (root and per module) and applied by the
[`uangku.maven-publish`](build-logic/src/main/kotlin/uangku.maven-publish.gradle.kts) convention plugin
(Maven Central Portal, signing enabled).

### Continuous integration

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| [core-crypto-tests.yml](.github/workflows/core-crypto-tests.yml) | Push or PR touching `libs/core_crypto` | Runs `:libs:core_crypto:testAndroidHostTest` |
| [publish-core-crypto.yml](.github/workflows/publish-core-crypto.yml) | Push to `dev` (snapshot), tag `core-crypto-v<semver>` (release) | Publishes `@uangku/core-crypto` to npm via Trusted Publishing (OIDC) |

## License

[MIT](LICENSE)
