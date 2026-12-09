# Plan: kunci family di `core_crypto` (common + web)

> **Status: in progress** (8 Desember 2026). Branch `feat/family-keys` dari `dev`.
>
> **Supersede:** plan "hardening Zero-Knowledge `core_crypto`" sudah selesai dan di-merge (PR #6,
> `406fcc5`); isinya utuh di `git show 406fcc5:plan.md`.

## Context

Kontrak family ada di `Uangku-BE/docs/encryption.md` §4.3 (tabel konteks) dan §9. Backend sudah
mengimplementasikannya: `POST /family`, `my-key`, `pending-keys`, `member-key`, `rotate-key` dengan
envelope v3 dan `key_version`.

**Sekarang:** library punya semua primitifnya (`RsaOaepCryptor.generateKeyPair`,
`HybridEnvelopeCryptor.seal/open`, `KeyPinStore.requireVerified`), tapi tidak ada API family.
- Klien mobile harus merangkai sendiri keypair family, wrap per anggota, cek fingerprint, dan cek
  pasangan key. Setiap app bisa salah dengan caranya sendiri.
- Web (`UangkuCrypto`) sama sekali tidak bisa: `openEnvelope` hanya menerima `UnlockedSession`, dan tidak
  ada cara membuat atau membuka key family. Akibatnya fitur family di Uangku-FE terblokir
  (`api-contract.md` §3.4, gap A8).

**Target:** satu `FamilyKeyring` di `commonMain` yang memegang aturan §9, dipakai mobile (Koin) dan web
(facade). Aturannya:
1. **Create:** buat keypair family (`key_version` 1) dan bungkus private key-nya untuk pembuat sendiri.
2. **Grant:** bungkus private key family untuk seorang anggota, **hanya** setelah key anggota itu
   terverifikasi (`MemberTrust`, gagal → `UntrustedKey`).
3. **Open (`my-key`):** verifikasi tanda tangan pemberi (sign key dari pin pembaca), dekripsi, lalu
   **buktikan `public_key` family dari server adalah pasangan private key yang terbuka**
   (`KeyMismatch`). Dengan begitu public key yang dipakai menyegel data family selalu terverifikasi.
4. **Rotate:** keypair baru `key_version + 1`, dibungkus untuk diri sendiri dan setiap anggota yang
   terverifikasi.
5. Buka, segel, dan segel ulang data family memakai `FamilyKey` (private key family), bukan session.

## Steps

1. **`family/` di commonMain** (baru): `FamilyKey` (handle, konstruktor internal supaya hanya bisa
   lahir dari create/open/rotate yang sudah terverifikasi), `FamilyMember`, `MemberTrust` +
   `PinnedMemberTrust` (KeyPinStore) + `SafetyNumberTrust` (safety number yang sudah diverifikasi app),
   `MemberKey`, `NewFamilyKey`, `RotatedFamilyKey`, `FamilyKeyring`.
   - `asymmetric/KeyPairCheck.kt`: tantangan encrypt/decrypt dipindah dari `DefaultAccountCrypto` agar
     dipakai bersama. Perilaku login tidak berubah.
2. **Koin** (`mobileMain/di/cryptoModule.kt`): `single { FamilyKeyring(get(), get()) }`.
3. **JS facade:** handle `FamilyKey`, lalu `createFamilyKey`, `openFamilyKey`, `grantFamilyKey`,
   `rotateFamilyKey`, `openFamilyEnvelope`, dan `resealFamilyEnvelope`. Untuk menyegel ke family cukup
   pakai `sealEnvelope(session, userId, familyKey.publicKeyBase64, …)`. Web tidak punya pin store, jadi
   grant dan rotate menerima safety number yang sudah diverifikasi app, dan lib menghitung ulang serta
   membandingkannya dengan key yang ditawarkan server.
4. **Test:** `commonTest/family/FamilyKeyringTest` (Android host + JS), plus kasus family di
   `jsTest/web/UangkuCryptoTest`. Test lama tidak diubah.
5. **Docs:** `docs/core_crypto.md` (bagian family) dan `handoff.md`.

## Both platforms

- **Android/iOS:** pembuatan RSA-4096 bisa makan beberapa detik (iOS lebih lambat). `RsaOaepCryptor`
  sudah memindahkannya ke `Dispatchers.Default`. Rotate memeriksa trust **semua** anggota sebelum
  membuat keypair, supaya kegagalan trust tidak membuang waktu itu.
- `FamilyKey.privateKeyPem` adalah `SecretBytes`: caller wajib `destroy()` saat logout atau keluar dari
  family. Tidak ada persistensi di lib; mobile menyimpannya dalam bentuk ter-wrap, yaitu yang dari server.
- Tidak ada API platform baru dan tidak ada expect/actual.

## Open questions

- Web: pin disimpan oleh app (mis. IndexedDB), lib hanya mencocokkan safety number. Kalau nanti web
  butuh `KeyPinStore` penuh, diperlukan `SecureStorage` untuk browser, dan itu keputusan terpisah.
- Rotate menolak `members` yang berisi diri sendiri atau user id ganda (`INVALID_ARGUMENT`). Diri
  sendiri selalu ditambahkan dari session.
