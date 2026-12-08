# Handoff: kunci family di `core_crypto`

> Handoff sebelumnya (hardening ZK, selesai dan di-merge di PR #6) ada di `git show 406fcc5:handoff.md`.

## Which plan, which step

Plan: **`plan.md`** (kunci family). Branch `feat/family-keys` dari `dev`. Step 1 sampai 5 sudah dikerjakan; hasil test
ada di bawah.

## Done

- `asymmetric/KeyPairCheck.kt`: `AsymmetricCryptor.isKeyPair(pub, privPem)` (internal), dipindah dari
  `DefaultAccountCrypto.assertKeyPair`. Perilaku login tidak berubah.
- `family/FamilyKey.kt`: `FamilyKey` (konstruktor internal), `FamilyMember`, `MemberKey`, `NewFamilyKey`,
  `RotatedFamilyKey`.
- `family/MemberTrust.kt`: `MemberTrust`, `PinnedMemberTrust(KeyPinStore)`, `SafetyNumberTrust(map userId → safety
  number)`, dan `FamilyMember.fingerprint()` (sign key kosong → `DecryptionFailure`).
- `family/FamilyKeyring.kt`: `create`, `grant`, `open`, `rotate`, serta `wrapContext(familyId, memberId, keyVersion)`.
  - `open` memverifikasi tanda tangan pemberi, lalu `isKeyPair(familyPublicKey, priv)`. Kalau tidak cocok →
    `KeyMismatch`.
  - `rotate` mengecek trust semua anggota sebelum generate. Anggota ganda atau berisi diri sendiri →
    `IllegalArgumentException`.
- Koin (`mobileMain/di/cryptoModule.kt`): `FamilyKeyring` dan `MemberTrust` (`PinnedMemberTrust`).
- JS (`web/`):
  - handle `FamilyKey`;
  - input `FamilyMemberInput`;
  - hasil `MemberKeyResult`, `NewFamilyKeyResult`, `RotatedFamilyKeyResult`;
  - method `createFamilyKey`, `openFamilyKey`, `grantFamilyKey`, `rotateFamilyKey`, `openFamilyEnvelope`,
    `resealFamilyEnvelope`.
- Test baru:
  - `commonTest/family/FamilyKeyringTest` (7 test);
  - `jsTest/web/UangkuCryptoTest.family_key_is_created_granted_to_a_verified_member_opened_and_rotated`.
  - Tidak ada test lama yang diubah.
- Docs: `docs/core_crypto.md` (bagian "Family key" dan daftar API web).

## Not done

- iOS test (butuh macOS).
- Integrasi FE (Uangku-FE) dan app mobile.
- Publish snapshot npm terjadi otomatis setelah merge ke `dev`.
- **Data family setelah rotasi** (ditemukan CodeRabbit di PR #8). Data yang disegel ke key lama hanya bisa dibuka
  dengan private key lama, dan server hanya menyimpan wrap untuk `key_version` saat ini. Dokumentasi sekarang
  meminta key lama tetap disimpan. Migrasi (re-seal ke key baru) atau riwayat wrap per `key_version` di server belum
  ada di kontrak BE §9, dan itu perlu diputuskan.

## Decisions made

- Web tidak punya `KeyPinStore`. App menyimpan safety number yang sudah dikonfirmasi per user id, dan lib menghitung
  ulang fingerprint dari key yang ditawarkan server lalu membandingkannya (`SafetyNumberTrust`). Kalau tidak ada →
  `UNTRUSTED_KEY` dengan alasan `unverified`; kalau beda → `changed`.
- Konteks wrap mengikuti `Uangku-BE/docs/encryption.md` §4.3: `(family_member_keys, member id, wrapped_private_key,
  family id, key_version)`.

## State of the tree

Build dan test hijau. **Belum di-commit.**

**Hasil test** (WSL, JDK 17, 8 Desember 2026), semuanya 0 failure dan 0 skipped:
- `core_crypto`: `testAndroidHostTest` 125 (sebelumnya 118), `jsNodeTest` 140 (sebelumnya 132), `jsBrowserTest` 140.
  `jsBrowserTest` butuh `CHROME_BIN`; di sini memakai Chromium Playwright.
- `allTests` semua modul hijau, dan `compileAndroidDeviceTest` OK.
- `jsBrowserProductionLibraryDistribution` OK. `.d.mts` memuat `FamilyKey`, `FamilyMemberInput`, dan keenam method family.
- iOS belum dijalankan karena butuh macOS.

## Next action

Buka PR ke `dev`. Setelah snapshot npm terbit, kerjakan fitur family di Uangku-FE.
