# Handoff: `core_crypto` di web lewat Kotlin/JS

> Handoff sebelumnya (Keychain iOS / harness XCTest, Step 2 belum dimulai) ada di
> `git show HEAD:handoff.md`. Tidak dibatalkan — hanya bukan tugas aktif.

## Which plan, which step

Plan: **`plan.md`** (web / Kotlin/JS). Step 1–7 selesai. **Phase 1 web (P1–P6) selesai.**
**Belum di-commit**; perubahan sengaja ditinggalkan di working tree.

## Phase 1 web: done (terverifikasi)

- `kdf/KdfConstants.kt`: `INFO_LOCAL_CACHE_WRAP = "uangku-local-cache-wrap-v1"` (hanya lokal).
- Baru `commonMain/.../cache/LocalCacheKeyring.kt` (`create` / `open` / `rewrap`, `CacheKeyMaterial`).
  Tidak masuk Koin.
- Facade: handle `CacheKey` (`WebHandles.kt`), `CacheKeyResult` (`WebResults.kt`), dan
  `createCacheKey` / `openCacheKey` / `rewrapCacheKey` / `sealCacheChunk` / `openCacheChunk`
  (`UangkuCrypto.kt`).
- Test: `commonTest/.../cache/LocalCacheKeyringTest.kt` (5 test, termasuk pin formula derivasi dan
  domain separation dari authKey) dan 2 test cache di `jsTest` `UangkuCryptoTest`.
- Hasil:
  - `jsNodeTest` 76/76, `testAndroidHostTest` 68/68, metadata `mobileMain`/`iosMain` OK, vector Set A–E
    tetap lulus.
  - Smoke test paket (`npm pack` → install offline → `tsc --strict`) termasuk alur cache dan simulasi
    reload: OK.
  - Bundle ±115 KiB min+gzip.
- Pengukuran (Node 24, sekali jalan): `openEnvelope` 4,06 ms/field vs `openCacheChunk` 2,3 ms per
  500 baris. Dicatat di `docs/core_crypto.md`.
- Session ala 1Password: tidak ada kode library; panduan FE ada di docs. FE (`Uangku-FE`) belum
  dikerjakan.

## Done (terverifikasi)

- `libs/core_crypto/build.gradle.kts`: target `js(IR)` (browser + nodejs/mocha 120s, library, `.d.ts`,
  ES modules, package `@uangku/core-crypto@0.0.1-snapshot.0`); grup hierarchy `mobile` (android + ios);
  Koin dipindah dari `commonMain` ke `mobileMain`; pin `kotlin-stdlib`/`kotlin-dom-api-compat`/`kotlin-test`
  di konfigurasi `js*` ke versi compiler (lihat Decisions).
- `git mv` `di/cryptoModule.kt` + `di/secureStorageModule.kt` → `src/mobileMain/...` (package sama).
- `src/jsMain/.../text/TextNormalizer.js.kt`; `src/jsMain/.../web/` — `UangkuCrypto.kt`,
  `WebHandles.kt`, `WebResults.kt`, `UangkuCryptoError.kt`.
- `src/jsTest/.../web/UangkuCryptoTest.kt` (6 test).
- `docs/core_crypto.md` bagian "Web (Kotlin/JS)", `README.md` tabel modul.
- Hasil: `jsNodeTest` 69/69 (termasuk `KeyDerivationVectorTest` Set A–E @600k), `testAndroidHostTest`
  63/63, `compileMobileMainKotlinMetadata` + `compileIosMainKotlinMetadata` + `compileAndroidMain` OK.
  Module metadata publikasi: varian android/ios masih `api` Koin, varian js tanpa Koin.
- `jsBrowserProductionLibraryDistribution` → `npm pack` → `npm install --offline` ke proyek scratch →
  `tsc --strict` OK → flow register/login/envelope + `INTEGRITY_CHECK_FAILURE` jalan via import nama paket.

## Not done

- `SecureStorage` web: sengaja tidak dibuat. Phase 1 memilih session ala 1Password (hanya Secret Key
  yang disimpan FE). Persistensi ala Proton ditunda.
- Integrasi FE (`Uangku-FE`) dan migrasi SQLCipher Android ke `LocalCacheKeyring`: di luar scope.
- `openEnvelope` meng-import ulang PEM private key di setiap panggilan (`RsaOaepCryptor.decrypt`).
  Kemungkinan besar ini penyumbang terbesar 4 ms/field. Belum diprofil dan belum dioptimasi.
- `jsBrowserTest` tidak dijalankan (tidak ada Chrome di WSL).
- iOS link/test tidak bisa di Linux; hanya kompilasi metadata `iosMain`.
- Tidak publish npm, workflow `.github` tidak disentuh.

## State of the tree

Build hijau untuk Android + JS + metadata iOS. Tidak ada yang rusak yang diketahui.

## Decisions made

- **Pin stdlib JS ke 2.3.0.** `cryptography-kotlin` 0.6.0 menarik stdlib 2.3.20; compiler 2.3.0 crash di
  linker JS IR. Alternatif (naikkan Kotlin repo ke 2.3.20) menyentuh semua modul — di luar scope.
- `DefaultAccountCrypto` dibangun `(Pbkdf2HkdfKeyDerivationEngine, RsaOaepCryptor, AesGcmCipher)` —
  urutan konstruktor sebenarnya; `HybridEnvelopeCryptor` terpisah untuk envelope.
- `prepareLogin` mengembalikan `LoginStart { authKey, preparation }` karena handle tidak boleh punya
  field publik tapi authKey harus dikirim ke server.
- `completeLogin` menyalin unlockKey ke session lalu selalu menghancurkan `LoginPreparation` (single-use;
  tanpa salinan, destroy preparation akan menolkan session karena objek core berbagi `SecretBytes`).
- `generateSecretKey()` juga `Promise<string>` (konsisten "semua method Promise").
- Default 600k diekspos sebagai `crypto.defaultKdfIterations`, bukan top-level export (ESM Kotlin/JS
  mengekspor top-level val sebagai `{ get() }`).

## Next action

User me-review diff, lalu commit (belum diminta). Setelah itu, integrasi FE mengikuti
`docs/core_crypto.md` § "Cache lokal terenkripsi".
