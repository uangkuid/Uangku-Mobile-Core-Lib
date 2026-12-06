# Uangku Mobile Core Library

Kotlin Multiplatform library (Android, iOS, dan Web untuk `core_crypto`) yang berisi modul inti Uangku:
networking, dependency injection, kriptografi Zero-Knowledge, navigasi, dan database.

Library ini **bukan app**. Setiap deklarasi publik adalah API yang dipakai project lain. Consumer yang
memegang composition root: modul-modul ini tidak memanggil `startKoin`, tidak meng-hardcode endpoint, dan
tidak mengasumsikan struktur app.

## Modul

| Modul | Artifact ID | Target | Status | Dokumentasi |
|-------|-------------|--------|--------|-------------|
| `core_network` | `core-network` | Android, iOS | Siap dipakai: Ktor client, error mapping, auth, retry, serialisasi, Koin module | [docs/core_network.md](docs/core_network.md) |
| `core_crypto` | `core-crypto` | Android, iOS, Web (Kotlin/JS) | Siap dipakai: toolkit Zero-Knowledge 2SKD, lihat di bawah | [docs/core_crypto.md](docs/core_crypto.md) |
| `core_database` | `core-database` | Android, iOS | Siap dipakai: abstraksi Room KMP (`DatabaseBuilder`, `BaseDao`, `BaseRepository`, `SafeDatabaseCall`) | [docs/core_database.md](docs/core_database.md) |
| `core_di` | `core-di` | Android, iOS | **Placeholder**: baru berisi boilerplate `Platform`, belum ada implementasi | [docs/core_di.md](docs/core_di.md) |
| `core_navigation` | `core-navigation` | Android, iOS | **Placeholder**: baru berisi boilerplate `Platform`, belum ada logika navigasi | [docs/core_navigation.md](docs/core_navigation.md) |

### `core_crypto` secara singkat

Satu codebase `commonMain` yang sama untuk semua platform:

- Derivasi kunci 2SKD: PBKDF2-HMAC-SHA256 + HKDF-SHA256, dengan normalisasi NFC.
- AES-256-GCM (`SealedData`, `AesGcmCipher`), RSA-OAEP-SHA256 4096, dan ECDSA P-256.
- Hybrid envelope v3 (`ek`/`ct`/`sig`) dengan konteks sebagai AAD, plus `openWithAnyKey` dan `reseal`
  untuk rotasi kunci setelah reset password.
- Identitas dan pinning TOFU (`KeyFingerprint`, `KeyPinStore`).
- Facade `AccountCrypto` untuk register, login, ganti password, dan reset.
- `LocalCacheKeyring` untuk kunci cache lokal terenkripsi.
- `SecureStorage` di atas Android Keystore dan iOS Keychain (Web belum ada).
- Nilai-nilai di dalamnya sudah diverifikasi byte-identik terhadap test vector backend.

Library ini hanya mengurus kripto dan **tanpa HTTP**. App yang memanggil endpoint backend.
Engine-nya `cryptography-kotlin` (JCA di Android, CryptoKit/CommonCrypto di iOS, WebCrypto di Web).

## Instalasi (Android / iOS)

### Langkah 1: tambahkan repository snapshot

Di `settings.gradle.kts`:

```kotlin
dependencyResolutionManagement {
    repositories {
        maven("https://central.sonatype.com/repository/maven-snapshots/")
        google()
        mavenCentral()
    }
}
```

### Langkah 2: tambahkan dependency

Group: `com.oratakashi.uangku`, versi saat ini: `0.0.1-SNAPSHOT`. Ini library Kotlin Multiplatform, jadi
pakai artifact root (tanpa suffix `-android`). Gradle memilih varian platform yang sesuai lewat Gradle module
metadata.

Di source set `commonMain` project KMP kamu:

```kotlin
commonMain.dependencies {
    implementation("com.oratakashi.uangku:core-network:0.0.1-SNAPSHOT")
    implementation("com.oratakashi.uangku:core-crypto:0.0.1-SNAPSHOT")
    implementation("com.oratakashi.uangku:core-database:0.0.1-SNAPSHOT")
    // Placeholder, belum ada isinya:
    // implementation("com.oratakashi.uangku:core-di:0.0.1-SNAPSHOT")
    // implementation("com.oratakashi.uangku:core-navigation:0.0.1-SNAPSHOT")
}
```

Untuk project Android murni, koordinat yang sama dipakai di blok `dependencies { }` biasa.

## Instalasi (Web, `core_crypto`)

`core_crypto` juga dikompilasi ke Kotlin/JS (ES module + TypeScript definitions) di atas WebCrypto dan
dipublish ke npm sebagai `@uangku/core-crypto`:

```bash
npm i @uangku/core-crypto            # rilis (dist-tag latest)
npm i @uangku/core-crypto@snapshot   # snapshot dari branch dev
```

Cara build dan pasang lokal, daftar API facade TypeScript (`UangkuCrypto`, `UnlockedSession`, dst.), dan
setup npm Trusted Publishing ada di [docs/core_crypto.md](docs/core_crypto.md#web-kotlinjs).

## Struktur repository

```
libs/
  core_network/      Ktor client + Koin
  core_crypto/       2SKD crypto (commonMain, mobileMain, androidMain, iosMain, jsMain)
  core_database/     Room KMP
  core_di/           placeholder
  core_navigation/   placeholder
composeApp/          Compose Multiplatform sample app (shared code)
androidApp/          Android application, entry point untuk sample app
iosApp/              Xcode project, entry point iOS
build-logic/         Convention plugin `uangku.maven-publish`
docs/                Dokumentasi per modul (Bahasa Indonesia)
.github/workflows/   CI: tes dan publish npm untuk core_crypto
```

Dokumen lain di root yang berguna:

- [AGENT.md](AGENT.md): aturan kerja untuk AI agent dan kontributor (`CLAUDE.md` adalah symlink ke file ini).
- [plan.md](plan.md) dan [handoff.md](handoff.md): rencana dan status pekerjaan hardening Zero-Knowledge
  `core_crypto` (protokol handoff antar agent, lihat AGENT.md).
- [encryption.md](encryption.md), [vector-report.md](vector-report.md), [faq-backend.md](faq-backend.md):
  catatan kontrak enkripsi, laporan test vector, dan FAQ backend.

## Tech stack

| Komponen | Versi |
|----------|-------|
| Kotlin | 2.3.0 |
| Android Gradle Plugin | 9.0.0 |
| Compose Multiplatform | 1.10.0 |
| Ktor client | 3.4.0 |
| Koin BOM | 4.2.0 |
| Room / SQLite bundled | 2.7.2 / 2.5.1 |
| cryptography-kotlin | 0.6.0 |
| kotlinx-coroutines / serialization | 1.8.1 / 1.7.3 |
| Android | minSdk 24, compileSdk dan targetSdk 36 |

Versi sebenarnya ada di [gradle/libs.versions.toml](gradle/libs.versions.toml).

## Development

Prasyarat: JDK 17. iOS target hanya bisa dibangun dan dites di macOS.

```shell
# Build sample app Android
./gradlew :composeApp:assembleDebug        # Windows: .\gradlew.bat :composeApp:assembleDebug

# Tes core_crypto
./gradlew :libs:core_crypto:testAndroidHostTest      # JCA, jalan di JVM
./gradlew :libs:core_crypto:jsNodeTest               # WebCrypto, butuh Node >= 20
./gradlew :libs:core_crypto:iosSimulatorArm64Test    # butuh macOS + iOS runtime

# Semua tes
./gradlew allTests
```

Untuk iOS, buka [iosApp](iosApp) di Xcode dan jalankan dari sana.

### Publishing

Konfigurasi koordinat Maven ada di `gradle.properties` (root dan per modul) dan dikerjakan convention plugin
[`uangku.maven-publish`](build-logic/src/main/kotlin/uangku.maven-publish.gradle.kts) (Central Portal,
penandatanganan aktif).

### CI

| Workflow | Pemicu | Fungsi |
|----------|--------|--------|
| [core-crypto-tests.yml](.github/workflows/core-crypto-tests.yml) | push / PR yang menyentuh `libs/core_crypto` | Menjalankan `:libs:core_crypto:testAndroidHostTest` |
| [publish-core-crypto.yml](.github/workflows/publish-core-crypto.yml) | push ke `dev` (snapshot), tag `core-crypto-v<semver>` (rilis) | Publish `@uangku/core-crypto` ke npm lewat Trusted Publishing (OIDC) |

## Lisensi

[MIT](LICENSE)
