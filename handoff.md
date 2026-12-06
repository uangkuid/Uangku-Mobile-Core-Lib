# Handoff: hardening Zero-Knowledge `core_crypto`

> Handoff sebelumnya (web / Kotlin/JS, selesai) ada di `git show f6f1b86:handoff.md`.

## Which plan, which step

Plan: **`plan.md`** (hardening ZK). **Fase 2, 3, dan 4 selesai.** **Belum di-commit.**

## Re-seal setelah reset password (6 Desember 2026)

Kontrak: `Uangku-BE/docs/encryption.md` §7.3 (keputusan: opsi 1, penulis menyegel ulang, tanpa riwayat key di server).

**API baru (tambahan, tidak ada yang berubah):**
- `HybridEnvelopeCryptor.openWithAnyKey(priv, envelope, context, signerKeys)`: open dengan key saat ini atau key lama
  yang disimpan. `open` sekarang memanggil ini dengan satu key, perilakunya sama.
- `HybridEnvelopeCryptor.reseal(priv, envelope, context, retainedSignerKeys, recipientPub, newContext, by)`: verifikasi
  dengan key lama, lalu segel ulang untuk revisi berikutnya. Gagal verifikasi menghasilkan `SignatureInvalid` dan tidak
  ada yang ditandatangani. Pindah record/field/scope ditolak dengan `InvalidEnvelopeContext("reseal")`. Revisi yang
  tidak maju (mundur atau **sama**) ditolak dengan `InvalidEnvelopeContext("revision")`, karena pembaca tidak bisa
  membedakan dua envelope sah pada revisi yang sama.
- `KeyPinStore.retainSignKey(userId, pub, signPub)`: menyimpan signing key hanya bila cocok dengan pin (bukan `Changed`).
- `KeyPinStore.pinOwnKeys(userId, pub, signPub)`: memasang pin key sendiri sebagai `Verified` setelah login, dan key
  lama tetap disimpan.
- `KeyPinStore.retainedSignKeys(userId, includeUnverified = false)`: default hanya key `Verified`, karena re-seal
  mengesahkan ulang isinya. Key yang disimpan saat masih `Unverified` naik ke `Verified` lewat `markVerified`.
- `forget()` mula-mula mengganti pin dengan penanda `Forgetting`, lalu menghapus key yang disimpan, lalu penandanya.
  Kalau storage gagal di tengah jalan, user itu langsung tidak lagi `Verified`. Panggilan berikutnya untuk user itu
  menuntaskan penghapusan dulu, sehingga key lama tidak pernah muncul lagi di bawah pin baru.
- Storage key baru `SecureStorageKey.SIGN_KEY_ARCHIVE_PREFIX`, dengan entri `trust:fingerprint:signKey`. Tidak ada
  batas jumlah dan tidak ada eviction: key yang dibuang bisa jadi satu-satunya cara memverifikasi record yang belum
  disegel ulang.
- JS: `resealEnvelope(session, userId, envelopeJson, ctx, retainedSignerKeys[], recipientPub, newCtx)`.

**Test baru:**
- `HybridEnvelopeTest`: 4 test re-seal dan `openWithAnyKey`.
- `KeyIdentityTest`: 7 test key yang disimpan (termasuk trust per key dan tanpa eviction).
- `UangkuCryptoTest` (JS): `resealEnvelope`.

Tidak ada test lama yang diubah.

**Hasil (WSL, JDK 17, 6 Desember 2026):** 0 failure, 0 skipped.
- `core_crypto`: `testAndroidHostTest` 110, `jsNodeTest` 123, `jsBrowserTest` 123.
- `allTests` semua modul hijau, `compileAndroidDeviceTest` OK.
- iOS belum dijalankan (butuh macOS).
## Fase 3: done (terverifikasi 4 Desember 2026)

Kontrak: `Uangku-BE/docs/encryption.md` §4.3. Backend-nya sudah diimplementasikan di branch
`security/zk-hardening` Uangku-BE (juga belum di-commit).

**Perubahan kontrak API library** (pemanggil wajib ikut berubah):
- `EncryptedVault(wrappedPrivateKey, publicKey, wrappedSignPrivateKey, signPublicKey)`.
- `UnlockedSession` membawa `signPrivateKeyDer` + `signPublicKeyBase64`; `signer(userId)` → `EnvelopeSigner`.
- `RegistrationMaterial`, `CredentialChangeMaterial`, `CredentialResetMaterial` membawa field signing.
- `HybridEnvelopeCryptor.seal(recipientPub, context, signer, plaintext)` / `open(priv, envelope, context, signerPub)`.
- `SymmetricCipher.seal/open(…, aad)`.
- `KeyFingerprint.of(publicKey, signPublicKeyDer)`.
- JS: `completeLogin(prep, wrapped, public, wrappedSign, signPublic)`, `sealEnvelope(session, userId, pub, ctx, pt)`,
  `openEnvelope(session, json, ctx, signerPub)`, `envelopeSigner(json)`, `keyFingerprint(pub, signPub)`,
  `EnvelopeContextInput`.

**Error baru:** `SignatureInvalid` / `SIGNATURE_INVALID`, `InvalidEnvelopeContext(part)` / `INVALID_ENVELOPE_CONTEXT`.

**File baru:** `asymmetric/EcdsaSigner.kt`, `envelope/EnvelopeContext.kt`, `kdf/WrapKeys.kt`,
`commonTest/.../envelope/EnvelopeV3VectorTest.kt` (7 test, Set F dari PHP).

**Test yang diubah dan alasannya:**
- `HybridEnvelopeTest`: v2 tidak ada lagi. Round-trip sekarang lewat konteks + signer; tambah kasus envelope
  dipindah record/field, revisi lama, tanda tangan key lain, tamper tiap bagian, v2 ditolak.
- `AccountCryptoFlowTest`, `LocalCacheKeyringTest`, `jsTest/UangkuCryptoTest`: `completeLogin`/`EncryptedVault`
  butuh field signing; tambah kasus `KEY_MISMATCH` untuk sign key.
- `support/KdfVectors.kt`: tambah Set F (di-generate, bukan ditulis tangan).

**Hasil (WSL, JDK 17):** lihat bagian "Hasil akhir" di bawah.

**Belum dijalankan:** `iosSimulatorArm64Test` dan XCTest (butuh macOS), `connectedAndroidDeviceTest` (butuh emulator).

## Hasil akhir (4 Desember 2026)

WSL, JDK 17, semua dijalankan ulang (bukan cache Gradle), 0 skipped, 0 failure:
- `core_crypto`: `jsNodeTest` 108, `jsBrowserTest` 108 (ChromeHeadless via `CHROME_BIN`), `testAndroidHostTest` 96.
- `core_database`, `core_di`, `core_navigation`, `core_network` (`testAndroidHostTest`) dan
  `:androidApp:testDebugUnitTest`: masing-masing 1, hijau.
- Compile OK: `compileAndroidDeviceTest`, `compileTestKotlinIosSimulatorArm64`.
- Backend (`Uangku-BE`, branch `security/zk-hardening`): `php artisan test` 440 passed, Pint bersih.

## Fase 2: done (terverifikasi 3 Desember 2026)

**Perubahan kontrak API library** (pemanggil wajib ikut berubah):
- `EncryptedVault(wrappedPrivateKeyBase64, publicKeyBase64)`.
- `UnlockedSession(unlockKey, privateKeyPem, publicKeyBase64)`.
- Facade JS `completeLogin(prep, wrapped, publicKeyBase64)`.
- `UnlockedSession.publicKeyBase64` diekspor ke TS.

**Error baru** (`CryptoException` dan kode JS):
- `KeyMismatch` / `KEY_MISMATCH`;
- `WeakKdfParameters` / `WEAK_KDF_PARAMETERS`;
- `UntrustedKey` / `UNTRUSTED_KEY`.

**File baru:**
- `identity/KeyFingerprint.kt`, `identity/KeyPinStore.kt`;
- `commonTest/.../identity/KeyIdentityTest.kt` (9 test);
- `karma.config.d/mocha-timeout.js`.

**Test yang diubah dan alasannya:**
- `AccountCryptoFlowTest` dan `LocalCacheKeyringTest`: berjalan di 1000 iterations, jadi floor-nya diturunkan lewat `minimumIterations`. `completeLogin` sekarang butuh public key.
- `jsTest/UangkuCryptoTest`: memakai `crypto.minimumIterations = 1000` dan argumen ketiga `completeLogin`.
- Test baru: KEY_MISMATCH, WEAK_KDF_PARAMETERS (floor default), dan `keyFingerprint`.

**Hasil (WSL, JDK 17):**
- `jsNodeTest` 91/91, `jsBrowserTest` 91/91 (ChromeHeadless Playwright lewat `CHROME_BIN`), `testAndroidHostTest` 80/80.
- `allTests` semua modul hijau; `:androidApp:testDebugUnitTest` hijau.
- `compileAndroidDeviceTest`, `compileKotlinIosSimulatorArm64`, dan `compileTestKotlinIosSimulatorArm64` OK.
- **Belum dijalankan:** `iosSimulatorArm64Test` dan XCTest `CoreCryptoTests` (butuh macOS), serta `connectedAndroidDeviceTest` (butuh emulator).

Catatan: sebelum perubahan ini `jsBrowserTest` tidak pernah lulus di mesin ini. Penyebabnya, `CHROME_BIN` tidak ada dan timeout default Mocha 2 s terlalu pendek untuk keygen RSA-4096. CI hanya menjalankan Node.

## Decisions made

- Cek pasangan key memakai round-trip RSA-OAEP atas 32 byte acak, bukan menurunkan SPKI dari PKCS#8, karena API itu tidak ada di semua provider.
- Fingerprint memakai SPKI **DER**, supaya format PEM (CRLF, newline) tidak mengubah hasil.
- Entri pin yang korup dianggap tidak ada (status `Unverified`), tidak pernah dianggap `Verified`.
- Web tidak punya `KeyPinStore`. Hasil perbandingan fingerprint disimpan oleh app FE.
- Opsi hardening Keystore default off. `unlockedDeviceRequired` memutus akses token di background, jadi app harus memilih sendiri.
- **ECDSA P-256, bukan Ed25519.** Android baru punya Ed25519 di API 33 (`minSdk` 24). P-256 ada di JCA, Apple,
  WebCrypto, dan PHP openssl. Tanda tangan raw `r‖s` (bukan DER) supaya panjangnya tetap 64 byte.
- `EcdsaSigner.verify` mengembalikan `false` untuk input rusak, tidak pernah melempar: envelope jahat tidak bisa
  memilih jalur error yang berbeda.
- Signing key di-wrap dengan key HKDF tersendiri (`uangku-sign-wrap-v1`), bukan `unlockKey` langsung: satu
  key per tujuan.
- Anti-rollback (menyimpan revisi tertinggi per record) adalah tugas app, bukan library: library tidak punya
  storage record.

## Next action

- Jalankan `iosSimulatorArm64Test` dan XCTest `CoreCryptoTests` di macOS.
- Integrasi ke app (mobile + FE web): kirim id record dari klien, simpan `revision` tertinggi per record,
  tangani `409` (ambil ulang, segel ulang), verifikasi fingerprint sebelum grant family key.
- Commit kedua repo (belum, menunggu user).
