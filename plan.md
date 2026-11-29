# Plan: `core_crypto` dipakai di web (Vue 3 + TS) lewat Kotlin/JS

> **Status: done** (29 November 2026). Step 1–7 dan **Phase 1 web (P1–P6)** selesai dan
> terverifikasi (lihat `handoff.md`). Belum di-commit.
>
> **Supersede:** dokumen ini menggantikan plan "Keychain iOS diuji di app bundle sungguhan
> (harness XCTest)". Plan itu **belum selesai** — Step 2 (harness XCTest) belum dimulai — tapi
> tidak dibatalkan; isinya utuh di git (`git show HEAD:plan.md`, `git show HEAD:handoff.md`). Ditimpa
> hanya karena workflow repo menyimpan satu plan aktif; tugas web ini tidak menyentuh jalur Keychain.

## Context

- **Sekarang:** `core_crypto` hanya Android + iOS. Frontend `Uangku-FE` (Vue 3, Vite, TS) tidak punya
  implementasi 2SKD/AES-GCM/RSA-OAEP/envelope sendiri; kalau ditulis ulang di TS, byte-identity dengan
  backend harus dibuktikan ulang dari nol.
- **Target:** target Kotlin/JS (IR, ES module + `.d.ts`) dari kode `commonMain` yang sama, provider
  WebCrypto, gate vector Set A–E lulus di Node. Facade TS tipis (`UangkuCrypto`) berbasis `Promise`.
- **Bukan wasmJs:** `@JsExport` di wasmJs tidak bisa mengekspor class.
- **Celah:** `commonMain` meng-`api` bundle Koin yang berisi `koin-compose*` (tidak relevan di web),
  dan `secureStorageModule` adalah `expect` tanpa `actual` web.

## Steps

1. **Target JS + verifikasi provider** — `libs/core_crypto/build.gradle.kts`. `cryptography-provider-optimal`
   0.6.0 punya varian `-js`; cek dependensinya menarik `cryptography-provider-webcrypto` dan algoritma
   PBKDF2/HKDF/AES-GCM/RSA-OAEP(PEM)/random tersedia. Kalau tidak → berhenti, lapor.
2. **Source set `mobileMain`** — lewat hierarchy template (bukan `dependsOn` manual, yang mematikan
   template default). Pindahkan Koin + `di/cryptoModule.kt` + `expect val secureStorageModule` ke
   `mobileMain`, package sama. *Android/iOS:* `androidMain`/`iosMain` tetap melihat Koin lewat
   `mobileMain`; artefak yang dipublish tetap membawa Koin sebagai `api` → konsumen tidak berubah.
3. **`actual` JS** — `text/TextNormalizer.js.kt` (`String.prototype.normalize("NFC")`). Tidak ada
   `SecureStorage` web (keputusan keamanan, menunggu user).
4. **Facade `web/`** di `jsMain` — `UangkuCrypto`, handle opaque `UnlockedSessionHandle`/`LoginPreparationHandle`,
   kelas output polos, error ber-`code`. Tanpa DI.
5. **Test** — `commonTest` di `jsNodeTest` (termasuk vector 600k), `jsTest` untuk facade, plus
   `testAndroidHostTest` sebagai regresi Android.
6. **Paket npm lokal** — `@uangku/core-crypto@0.0.1-snapshot.0`, ukur min+gzip. Tidak publish.
7. **Docs** — `docs/core_crypto.md` bagian "Web (Kotlin/JS)", tabel modul `README.md`.

## Phase 1 web: session ala 1Password + cache transaksi terenkripsi

Keputusan user (29 Nov 2026):
- **Session ala 1Password.** Secret Key disimpan di perangkat oleh FE, password diketik setiap
  reload, tidak ada perubahan backend.
- **Cache terenkripsi ikut Phase 1.**
- **SQLCipher Android memakai kunci turunan unlockKey**, jadi primitif cache ditaruh di `commonMain`.
  Sifatnya additive; Android belum memakainya.

Desain kunci:

```
cacheKey = random(32)
wrapKey  = HKDF-SHA256(ikm=unlockKey, salt=null, info="uangku-local-cache-wrap-v1", 32)
wrapped  = SealedData(AES-GCM(wrapKey, cacheKey))
chunk    = SealedData(AES-GCM(cacheKey, utf8(json)))
```

Label `info` baru hanya dipakai lokal, bukan kontrak backend. Algoritma, container, dan vector yang
ada tidak berubah. Container tanpa AAD, jadi FE menaruh `chunkId`/`userId` di dalam plaintext dan
memverifikasinya setelah dibuka.

P1. `kdf/KdfConstants.kt`: tambah `INFO_LOCAL_CACHE_WRAP`.
P2. `commonMain/.../cache/LocalCacheKeyring.kt`: `create` / `open` / `rewrap`. Tidak masuk Koin.
P3. Facade web: handle `CacheKey`, `CacheKeyResult`, serta `createCacheKey` / `openCacheKey` /
    `rewrapCacheKey` / `sealCacheChunk` / `openCacheChunk`.
P4. Test: `commonTest/cache/LocalCacheKeyringTest.kt` dan tambahan di `jsTest` `UangkuCryptoTest`.
P5. Pengukuran sekali jalan: waktu `openEnvelope` per field vs `openCacheChunk` per chunk.
P6. Docs: "Cache lokal terenkripsi" di `docs/core_crypto.md`.

*Android/iOS:* hanya ada kelas baru di `commonMain`; perilaku yang ada tidak berubah. Di luar scope:
persistensi session ala Proton, SQLite WASM, `SecureStorage` web, migrasi SQLCipher Android.

## Open questions

- Persistensi session ala Proton (endpoint `ClientKey`) ditunda ke phase berikutnya.
- iOS tidak bisa di-link/dijalankan di WSL; regresi iOS hanya diverifikasi lewat kompilasi metadata
  `mobileMain`/`iosMain` sejauh yang bisa di Linux.
