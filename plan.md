# Plan: unlock dengan PIN (`PinUnlock`)

> **Supersede:** plan Secret Key `ORATA-` sebelumnya sudah selesai dan di-merge di PR #13.

## Status

Dikerjakan. Kontraknya `docs/encryption.md` §11.1 di Uangku-BE (PR uangkuid/Uangku-BE#260).

## Context

Sesi yang terkunci hanya bisa dibuka dengan password + Secret Key. Backend sekarang bisa menyimpan `secret` 32 byte per
perangkat dan memberikannya hanya untuk PIN yang benar. Library belum punya cara menyegel `unlockKey` dengan PIN +
`secret`, dan API web memang tidak mengekspos `unlockKey`.

## Steps

1. `account/PinUnlock.kt` (`commonMain`): `seal` dan `open`. `open` memakai `AccountCrypto.completeLogin`, jadi bukti pasangan
   kunci sama dengan login. Label HKDF baru di `KdfConstants`. Android dan iOS memakai kode yang sama; daftar di `cryptoModule`.
2. `UangkuCrypto.sealPinUnlock` dan `openPinUnlock` (web).
3. Test: `PinUnlockTest` (commonTest, termasuk known-answer 600k) dan `UangkuCryptoTest` (jsTest).
4. `docs/core_crypto.md`.

## Open questions

- Mobile boleh tetap memakai Keystore/Keychain + biometrik (§13.1). `PinUnlock` tersedia, tapi tidak wajib.
