# Plan: hardening Zero-Knowledge `core_crypto` (temuan security review)

> **Status: Fase 2, 3, dan 4 selesai** (4 Desember 2026, lihat `handoff.md`). Belum di-commit.
> Tersisa: test iOS (butuh macOS) dan integrasi app.
>
> **Supersede:** plan "`core_crypto` dipakai di web lewat Kotlin/JS" sudah selesai dan di-commit
> (`f6f1b86`); isinya utuh di `git show f6f1b86:plan.md`.

## Context

Review keamanan sistem ZK (backend `Uangku-BE` + library ini) menemukan bahwa server yang dibobol
masih bisa:

1. menukar public key user/member (sehingga mendapat private key family);
2. memalsukan, menukar, atau me-rollback envelope `{v:2,ek,ct}`, karena tidak ada AAD dan tidak
   ada tanda tangan;
3. menurunkan `iterations` PBKDF2 (downgrade).

Di sisi library ditemukan juga bahwa login tidak mengecek pasangan public/private key, dan
Keychain/Keystore memakai default yang longgar.

Keputusan user:
- integritas diperbaiki dengan **AAD + tanda tangan** (envelope v3). Rencananya Ed25519; yang dipakai
  **ECDSA P-256**, karena Android baru punya Ed25519 di API 33 sedangkan `minSdk` 24;
- metadata cukup didokumentasikan;
- proyek **greenfield**, jadi tidak ada jalur kompatibilitas v2.

Kontrak lintas repo ditulis di `Uangku-BE/docs/encryption.md`.

**Gate:** semua test Kotlin, lama dan baru, harus hijau. Tidak ada test yang di-skip atau dihapus.

## Fase 2 — hardening tanpa ubah kontrak (selesai)

1. **Verifikasi pasangan key saat login.**
   - `completeLogin` menerima `EncryptedVault(wrapped, publicKeyBase64)`.
   - Setelah unwrap, dilakukan tantangan acak: encrypt dengan public key, lalu decrypt dengan private key.
   - Kalau gagal → `CryptoException.KeyMismatch`, dan private key di-zeroize.
   - `UnlockedSession.publicKeyBase64` berisi key yang sudah terverifikasi.
2. **Floor iterations.**
   - `KdfParameters.MIN_ITERATIONS = 600_000`; di bawah itu → `WeakKdfParameters`.
   - Berlaku di register, prepareLogin, change, dan reset.
   - `DefaultAccountCrypto(minimumIterations = …)` hanya diturunkan oleh test.
3. **Fingerprint & pin.**
   - `identity/KeyFingerprint`: SHA-512 berdomain atas SPKI DER (+ sign key, untuk Fase 3), safety number 12×5 digit, payload QR.
   - `identity/KeyPinStore`: TOFU di atas `SecureStorage` dengan status `Unverified` / `Verified` / `Changed`, plus `requireVerified`. Didaftarkan di Koin `cryptoModule`.
   - Web: `UangkuCrypto.keyFingerprint()`. Pin store tidak tersedia di web karena tidak ada SecureStorage.
4. **Storage.**
   - iOS Keychain: `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
   - Android Keystore: opsi `preferStrongBox` dan `unlockedDeviceRequired`, keduanya default off supaya tetap kompatibel.
5. **Test JS browser.** `karma.config.d/mocha-timeout.js` menyamakan timeout Mocha dengan Node (120 s).

## Fase 3 — envelope v3 (selesai)

Kontrak: `Uangku-BE/docs/encryption.md` §4.3.

- `asymmetric/EcdsaSigner`: ECDSA P-256/SHA-256, tanda tangan raw `r‖s` 64 byte, public key SPKI DER,
  private key PKCS#8 DER. `verify` tidak pernah melempar; input rusak = `false`.
- `SymmetricCipher.seal/open` mendapat parameter `aad`.
- `envelope/EnvelopeContext`: AAD kanonik `uangku-env-v3|table|record_id|field|scope|revision`, aturan per bagian
  sama dengan PHP (`InvalidEnvelopeContext(part)`).
- `HybridEnvelope` v3 `{v:3,kid,ek,ct,sig}`. `open` memverifikasi tanda tangan **sebelum** dekripsi
  (`SignatureInvalid`); v2 ditolak (`UnsupportedVersion`).
- Keypair signing dibuat di register/reset, di-wrap dengan `HKDF(unlockKey, "uangku-sign-wrap-v1")`
  (`kdf/WrapKeys`), dibuka dan dibuktikan pasangannya saat login (`KeyMismatch`).
- `KeyFingerprint.of(publicKey, signPublicKeyDer)` mencakup sign key.
- JS facade: `sealEnvelope`, `openEnvelope`, `envelopeSigner`, `keyFingerprint(public, signPublic)`.
- Set F dari PHP di `support/KdfVectors.kt`, diuji `envelope/EnvelopeV3VectorTest`.

## Fase 4 — dokumentasi (selesai)

`docs/core_crypto.md` (API v3) dan `encryption.md` root menunjuk ke kontrak backend.
