# core_crypto

Toolkit **Zero-Knowledge (2SKD)** untuk Android, iOS, dan web (Kotlin/JS). Menyediakan primitif + facade yang
mengembalikan data class polos — **tanpa HTTP**. App yang memanggil endpoint backend; lib ini hanya
mengurus kripto, supaya reusable ke whitelabel/multiproject.

Kontrak interop = `docs/encryption.md` di repo backend (`Uangku-BE`). Nilai-nilai di sini sudah
diverifikasi byte-identik terhadap test vector backend (`docs/test-vectors/kdf-vectors.json`).

## Engine

`cryptography-kotlin` 0.6.0 (`cryptography-provider-optimal`): resolusi **per-algoritma** —
`AES.GCM`/`HKDF` via CryptoKit di iOS, `PBKDF2`/`RSA.OAEP` fallback ke Apple/CommonCrypto (CryptoKit
tidak punya keduanya). Di Android semuanya JCA, di web semuanya WebCrypto
(`cryptography-provider-webcrypto`, ditarik otomatis oleh `-optimal`). Semua operasi `suspend`, internal
`withContext(Dispatchers.Default)`; `SecureStorage` (disk) pakai `Dispatchers.IO` di Android.

## Kontrak derivasi (2SKD)

```
rawSalt   = base64_decode(salt)                                       // 16B dari /auth/salt
kdfPass   = PBKDF2-HMAC-SHA256(NFC(password), rawSalt, iterations, 32)
kdfSecret = HKDF-SHA256(ikm=secretKey_full_with_dashes, salt=rawSalt, info="uangku-secretkey-v1", 32)
unlockKey = kdfPass XOR kdfSecret
authKey   = base64(HKDF-SHA256(ikm=unlockKey, salt=null, info="uangku-auth-v1", 32))   // 44 char
```

- **NFC wajib di klien.** PHP tidak menormalisasi; tanpa `normalizeNfc()` password non-ASCII gagal
  login permanen. `iterations` = parameter runtime dari `/auth/salt`, bukan konstanta.
- `salt=null` (HKDF authKey) ≡ RFC 5869 `zeros(HashLen)` ≡ PHP `hash_hkdf(salt="")`.

## Paket & API inti

| Paket | Tipe utama | Peran |
|---|---|---|
| `key/` | `SecretBytes`, `UangkuSecretKey` | Wrapper zeroization + `toString()` non-bocor; generate/parse Secret Key |
| `text/` | `String.normalizeNfc()` | expect/actual (Android `java.text.Normalizer`, iOS `precomposedStringWithCanonicalMapping`, JS `String.prototype.normalize("NFC")`) |
| `kdf/` | `KeyDerivationEngine` / `Pbkdf2HkdfKeyDerivationEngine`, `KdfParameters` | 2SKD |
| `cipher/` | `SealedData`, `SymmetricCipher` / `AesGcmCipher` | Container `ver‖iv‖ct‖tag`, AES-256-GCM |
| `asymmetric/` | `AsymmetricCryptor` / `RsaOaepCryptor` | RSA-OAEP-SHA256 4096, `maxPlaintextSizeBytes=446` |
| `envelope/` | `HybridEnvelope`, `HybridEnvelopeCodec`, `HybridEnvelopeCryptor` | `{v,ek,ct}` — `ct` pakai ulang `SealedData` |
| `account/` | `AccountCrypto` / `DefaultAccountCrypto` | Facade register/login/change/reset → data class polos |
| `cache/` | `LocalCacheKeyring`, `CacheKeyMaterial` | Kunci cache lokal terenkripsi (dibungkus turunan unlockKey), lihat "Cache lokal terenkripsi" |
| `storage/` | `SecureStorage` (interface) | Android Keystore / iOS Keychain (web: belum ada) |
| `di/` | `cryptoModule` (val), `secureStorageModule` (expect) | Koin — di source set `mobileMain` (Android + iOS saja) |
| `web/` (`jsMain`) | `UangkuCrypto`, `UnlockedSession`, `LoginPreparation`, `UangkuCryptoError` | Facade TypeScript, lihat "Web (Kotlin/JS)" |

## Container AES-GCM

`base64( ver(0x02) ‖ iv(12B) ‖ ciphertext(N) ‖ tag(16B) )`, min 29 byte, tanpa AAD. `SealedData`
memvalidasi versi + panjang; versi ≠ 0x02 → `UnsupportedVersion`, terlalu pendek/base64 rusak →
`InvalidCiphertextFormat`. `AesGcmCipher.open` memetakan kegagalan tag → `IntegrityCheckFailure`
(catatan jujur: kunci salah menghasilkan kegagalan yang sama — bukan bukti tamper eksak).

## Hybrid envelope

`dataKey = random(32)` → `ct = base64(SealedData(AES-GCM(dataKey, plaintext)))`,
`ek = base64(RSA-OAEP(publicKey, dataKey))`. Dipakai untuk **semua** field finansial dan untuk
membungkus family private key (RSA langsung mustahil: PEM RSA-4096 ~3.2KB ≫ limit 446 byte).

## Facade (`AccountCrypto`)

- `prepareRegistration(password, secretKey?, iterations)` → `RegistrationMaterial`
  (`secretKey`, `saltBase64`, `authKey`, `publicKeyBase64`, `wrappedPrivateKeyBase64`, `session`).
- `prepareLogin(...)` → `LoginPreparation(authKey, …)`; kirim `authKey` ke server; lalu
  `completeLogin(prep, EncryptedVault)` → `UnlockedSession` (unlockKey + privateKey). Password salah →
  `IntegrityCheckFailure`.
- `changeCredentials(session, …)` — re-wrap private key lama, **data preserved**.
- `resetCredentials(…)` — keypair baru, **data lama tak terbaca** (batasan E2EE jujur).

## DI

```kotlin
startKoin {
    androidContext(app)                 // Android: SecureStorage resolve Context dari graph
    modules(secureStorageModule, cryptoModule)
}
```

Koin (`api`) + `cryptoModule` + `expect val secureStorageModule` tinggal di source set antara
**`mobileMain`** (`androidMain`/`iosMain` → `mobileMain` → `commonMain`, dideklarasikan lewat hierarchy
template). Package & import tidak berubah, dan artefak Android/iOS tetap membawa Koin sebagai `api`.
`commonMain` sendiri **tidak boleh** mengimpor Koin — supaya target JS tidak menarik `koin-compose*`.

## Web (Kotlin/JS)

Target `js(IR)` (ES module + `.d.mts`) dari kode `commonMain` yang **sama** dengan mobile, di atas
WebCrypto browser. Bukan wasmJs: `@JsExport` di wasmJs tidak bisa mengekspor class.

**Build & pasang lokal:**

```bash
./gradlew :libs:core_crypto:jsBrowserProductionLibraryDistribution
# hasil: libs/core_crypto/build/dist/js/productionLibrary/
#        package.json (@uangku/core-crypto, 0.0.1-snapshot.0), uangku-core-crypto.mjs, .d.mts
cd libs/core_crypto/build/dist/js/productionLibrary && npm pack   # → uangku-core-crypto-0.0.1-snapshot.0.tgz
```

Di FE: `npm install /path/ke/uangku-core-crypto-0.0.1-snapshot.0.tgz` (atau `"file:..."` ke folder
`productionLibrary`). Versi npm diturunkan dari `VERSION_NAME` (`-SNAPSHOT` → `-snapshot.0`), atau
di-override dengan `-PNPM_VERSION=<versi>`. Ukuran
setelah di-bundle (webpack production): ±414 KiB min, **±115 KiB min+gzip** — sebagian besar stdlib
Kotlin + kotlinx-serialization + coroutines; kode crypto-nya sendiri kecil.

**Publish ke npmjs** — workflow [`publish-core-crypto.yml`](../.github/workflows/publish-core-crypto.yml),
auth lewat npm Trusted Publishing (OIDC), tanpa token:

| Jenis    | Pemicu                                         | Versi                                  | dist-tag   |
|----------|------------------------------------------------|----------------------------------------|------------|
| Snapshot | push ke `dev` yang menyentuh `libs/core_crypto` | `<VERSION_NAME tanpa -SNAPSHOT>-snapshot.<run>.<attempt>` | `snapshot` |
| Release  | push tag `core-crypto-v<x.y.z>`                 | `x.y.z`                                | `latest`   |

FE memasang snapshot dengan `npm i @uangku/core-crypto@snapshot`, rilis dengan `npm i @uangku/core-crypto`.
Versi yang sudah dipublish tidak bisa dipakai ulang, jadi naikkan versi sebelum membuat tag rilis.

Setup sekali di npmjs.com (Trusted Publisher hanya bisa diatur untuk paket yang sudah ada):

1. Publish pertama manual: `npm login`, build seperti di atas, lalu dari folder `productionLibrary`
   jalankan `npm publish --access public --tag snapshot`.
2. Halaman paket → **Settings** → **Trusted Publisher** → **GitHub Actions**: organization `uangkuid`,
   repository `Uangku-Mobile-Core-Lib`, workflow filename `publish-core-crypto.yml`, centang
   **npm publish** di Allowed actions (default-nya hanya staged publish).
3. Jalankan workflow dalam **2 hari** (konfigurasi kedaluwarsa kalau belum pernah dipakai).
4. Opsional: **Settings → Publishing access** → "Require two-factor authentication and disallow tokens".

`repository.url` di `package.json` harus persis repo GitHub ini, kalau tidak publish OIDC ditolak; nilainya
diambil dari `POM_URL`.

**Pemakaian TypeScript:**

```ts
import { UangkuCrypto, UangkuCryptoError } from "@uangku/core-crypto";

const crypto = new UangkuCrypto();

// Register — secretKey null = generate baru; tampilkan reg.secretKey ke user SEKALI
const reg = await crypto.prepareRegistration(password, null, crypto.defaultKdfIterations);
// POST /auth/register { salt: reg.saltBase64, iterations: reg.iterations, auth_key: reg.authKey,
//                       public_key: reg.publicKeyBase64, wrapped_private_key: reg.wrappedPrivateKeyBase64 }

// Login
const { saltBase64, iterations } = await api.authSalt(email);
const start = await crypto.prepareLogin(password, secretKey, saltBase64, iterations);
const { wrappedPrivateKey } = await api.login(email, start.authKey);
try {
  const session = await crypto.completeLogin(start.preparation, wrappedPrivateKey); // preparation habis-pakai
  const amount = await crypto.openEnvelope(session, envelopeJson);
  // logout:
  session.destroy();
} catch (e) {
  if (e instanceof UangkuCryptoError && e.code === "INTEGRITY_CHECK_FAILURE") { /* password/secret key salah */ }
}

// Enkripsi field finansial
const envelopeJson = await crypto.sealEnvelope(publicKeyBase64, "150000"); // {"v":2,"ek":…,"ct":…}
```

- Semua method → `Promise`. Biner lewat string base64; `SecretBytes`/`ByteArray` tidak diekspor.
- `UnlockedSession` & `LoginPreparation` = **handle opaque** (hanya `destroy()` / `isDestroyed`).
  `completeLogin` selalu menghancurkan `LoginPreparation` (sukses maupun gagal); handle yang sudah
  di-destroy ditolak dengan `code = "SESSION_DESTROYED"`. `changeCredentials` mengembalikan session
  baru — destroy session lama setelah server menerima perubahan.
- Error: reject dengan `UangkuCryptoError` (subclass `Error`) ber-`code`: `INTEGRITY_CHECK_FAILURE`,
  `UNSUPPORTED_VERSION`, `INVALID_CIPHERTEXT_FORMAT`, `INVALID_SECRET_KEY_FORMAT`, `ENCRYPTION_FAILURE`,
  `DECRYPTION_FAILURE`, `KEY_GENERATION_FAILURE`, `KEY_DERIVATION_FAILURE`, `NOT_AVAILABLE`,
  `SESSION_DESTROYED`, `INVALID_ARGUMENT`, `UNKNOWN`. Pesan tidak memuat password/kunci/plaintext;
  `cause` sengaja tidak dilampirkan.
- Facade membangun graf sendiri (tanpa Koin): `DefaultAccountCrypto(Pbkdf2HkdfKeyDerivationEngine(),
  RsaOaepCryptor(), AesGcmCipher())` + `HybridEnvelopeCryptor(rsa, aes)`.

**Batasan zeroization (jujur).** `destroy()` menolkan `ByteArray` Kotlin (unlockKey, PEM private key).
Yang **tidak** bisa dijamin terhapus: string password & Secret Key (immutable, dikelola GC — baik milik
pemanggil maupun salinan internal), buffer yang dibuat WebCrypto saat import key, dan string Secret
Key di `RegistrationResult`. Tab browser adalah wadah kunci yang lebih lemah dari Keystore/Keychain;
pendekkan umur session.

**Session web (Phase 1, ala 1Password).** `SecureStorage` web belum ada, dan `secureStorageModule`
tidak tersedia di JS. unlockKey dan private key **tidak pernah** disimpan di browser. FE hanya
menyimpan **Secret Key** (opsi "ingat di perangkat ini"; mode perangkat publik = tidak disimpan),
lalu meminta password setiap reload. Ini sesuai tujuan 2SKD: Secret Key melindungi dari kebocoran
server, bukan dari perangkat yang disusupi. Persistensi session ala Proton (`ClientKey` di server)
ditunda ke phase berikutnya.

### Cache lokal terenkripsi

Untuk pencarian transaksi tanpa membuka ulang envelope setiap kali. Hanya dipakai di perangkat dan
**bukan kontrak backend**. Container `SealedData` yang sudah ada dipakai ulang, tanpa format baru.

```
cacheKey = random(32)                                                       // per akun per perangkat
wrapKey  = HKDF-SHA256(ikm=unlockKey, salt=null, info="uangku-local-cache-wrap-v1", 32)
wrapped  = SealedData(AES-GCM(wrapKey, cacheKey))                           // disimpan (IndexedDB)
chunk    = SealedData(AES-GCM(cacheKey, utf8(json)))                        // disimpan per potongan
```

- **Kenapa perlu:** di Node 24, `openEnvelope` ≈ **4 ms per field** (RSA-OAEP-4096 + import PEM
  setiap kali), sedangkan `openCacheChunk` untuk 500 baris (≈45 KiB JSON) ≈ **2,3 ms**. Contoh
  10.000 transaksi × 3 field terenkripsi: ≈ 2 menit lewat envelope, ≈ 0,05 detik lewat cache.
  Angka ini diukur sekali di mesin dev, bukan benchmark resmi.
- **Facade:** `createCacheKey(session)` → `{ wrappedCacheKeyBase64, cacheKey }`,
  `openCacheKey(session, wrapped)`, `rewrapCacheKey(cacheKey, newSession)`,
  `sealCacheChunk(cacheKey, json)` / `openCacheChunk(cacheKey, sealed)`. `CacheKey` adalah handle
  opaque. Akun atau session yang salah, maupun chunk yang diubah, menghasilkan
  `INTEGRITY_CHECK_FAILURE`. Handle yang sudah di-destroy menghasilkan `SESSION_DESTROYED`.
- **Siklus hidup:**
  - `changeCredentials`: `rewrapCacheKey`, simpan wrapped baru, lalu destroy session lama. Chunk
    tidak perlu dienkripsi ulang.
  - `resetCredentials`: hapus seluruh cache.
  - "Kunci": destroy handle, cache tetap disimpan.
  - "Keluar dari perangkat ini": hapus Secret Key + cache, lalu destroy handle.
- **Tanpa AAD:** taruh `chunkId` + `userId` di dalam JSON chunk dan cocokkan setelah dibuka, supaya
  chunk tidak bisa ditukar di disk.
- **Pencarian** dilakukan di memori setelah chunk dibuka. Jangan pernah menyimpan indeks plaintext
  di disk. Minta `navigator.storage.persist()`; kalaupun browser tetap menghapus cache, isinya bisa
  diisi ulang dari server.
- **Mobile:** `LocalCacheKeyring` ada di `commonMain` supaya Android/iOS bisa memakai derivasi yang
  sama untuk kunci SQLCipher (raw key 32 byte, bukan passphrase). Saat ini belum dipakai mobile dan
  tidak terdaftar di `cryptoModule`.

**Catatan build:** `cryptography-kotlin` 0.6.0 dibuild dengan Kotlin 2.3.20 dan menaikkan
`kotlin-stdlib` JS ke 2.3.20, sedangkan compiler repo 2.3.0 — linker JS IR crash (`List is empty`).
`build.gradle.kts` mem-pin stdlib/dom-api-compat/kotlin-test di konfigurasi `js*` ke versi compiler.
Hapus pin itu begitu `kotlin` di catalog ≥ 2.3.20. Target JS juga menambah publikasi Maven
`core-crypto-js` pada publish berikutnya.

## Test & verifikasi

`commonTest` jalan di Android host, iOS simulator, DAN Node (`runTest`, bukan `runBlocking`).

```bash
./gradlew :libs:core_crypto:testAndroidHostTest       # JCA
./gradlew :libs:core_crypto:iosSimulatorArm64Test     # CryptoKit + CommonCrypto (butuh iOS runtime)
./gradlew :libs:core_crypto:jsNodeTest                # WebCrypto (Node ≥ 20), + test facade di jsTest
./gradlew :libs:core_crypto:allTests
```

`jsBrowserTest` butuh Chrome (Karma); opsional.

Fixture `KdfVectors.kt` (di-generate dari `kdf-vectors.json`) mengunci byte-identity Set A–E:
`unlockKey`/`authKey` @600k, konvergensi NFC/NFD, `salt=null`==`salt=""`, buka container/PEM/envelope
buatan PHP. Gate ini = penutup kelas bug "Blocker #1" (derivasi klien ≠ server).

> **Status iOS:** kode compile+link di Kotlin/Native; eksekusi test iOS-simulator menunggu iOS runtime
> terinstall. `KeychainSecureStorage` memanggil Keychain asli (bukan lagi HashMap) tapi perilaku
> on-device belum diverifikasi runtime — lihat `vector-report.md`.
