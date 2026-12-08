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
  - `commonTest/family/FamilyKeyringTest` (10 test, termasuk `rekey`);
  - `jsTest/web/UangkuCryptoTest.family_key_is_created_granted_to_a_verified_member_opened_and_rotated`.
  - Tidak ada test lama yang diubah.
- Docs: `docs/core_crypto.md` (bagian "Family key" dan daftar API web).

## Not done

- iOS test (butuh macOS).
- Integrasi FE (Uangku-FE) dan app mobile.
- Publish snapshot npm terjadi otomatis setelah merge ke `dev`.
- **Endpoint rotasi di BE** (`POST /family/{id}/rotation`, `…/records`, `…/commit`, `DELETE …/rotation`) dikerjakan
  di PR Uangku-BE terpisah. Lib sudah menyediakan `rekey` untuk sisi klien.

## Decisions made

- **Rotasi menyegel ulang data family ke key baru** (keputusan user, 8 Desember 2026). Server tidak menyimpan
  riwayat wrap. Rotasi berjalan bertahap dengan kunci tulis (423), dan record yang penulisnya tidak bisa
  diverifikasi memblokir rotasi. Untuk itu ditambahkan `FamilyKeyring.rekey` dan JS `rekeyFamilyEnvelope`, yang
  memanggil `reseal` dari key lama ke key kandidat.

- Web tidak punya `KeyPinStore`. App menyimpan safety number yang sudah dikonfirmasi per user id, dan lib menghitung
  ulang fingerprint dari key yang ditawarkan server lalu membandingkannya (`SafetyNumberTrust`). Kalau tidak ada →
  `UNTRUSTED_KEY` dengan alasan `unverified`; kalau beda → `changed`.
- Konteks wrap mengikuti `Uangku-BE/docs/encryption.md` §4.3: `(family_member_keys, member id, wrapped_private_key,
  family id, key_version)`.

## State of the tree

Build dan test hijau. Sudah di-commit ke PR #8.

**Hasil test** (WSL, JDK 17, 8 Desember 2026), semuanya 0 failure dan 0 skipped:
- `core_crypto`: `testAndroidHostTest` 128 (sebelumnya 118), `jsNodeTest` 143 (sebelumnya 132), `jsBrowserTest` 143.
  `jsBrowserTest` butuh `CHROME_BIN`; di sini memakai Chromium Playwright.
- `allTests` semua modul hijau, dan `compileAndroidDeviceTest` OK.
- `jsBrowserProductionLibraryDistribution` OK. `.d.mts` memuat `FamilyKey`, `FamilyMemberInput`, dan keenam method family.
- iOS belum dijalankan karena butuh macOS.

## Next action

Buka PR ke `dev`. Setelah snapshot npm terbit, kerjakan fitur family di Uangku-FE.
