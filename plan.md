# Plan: unlock dengan passkey (`PasskeyUnlock`)

> **Supersede:** plan unlock dengan PIN sebelumnya sudah selesai dan di-merge di PR #14 dan #15.

## Status

Selesai dikerjakan, menunggu review. Kontraknya `docs/encryption.md` §11.2 di Uangku-BE (sudah di-merge, uangkuid/Uangku-BE#271).

## Context

Backend sudah menerima passkey dan menyimpan kedua private key yang dibungkus turunan output PRF. Library belum bisa
membungkus dan membukanya. Session hasil passkey tidak punya `unlockKey`, padahal `UnlockedSession` mewajibkannya dan
kunci cache lokal diturunkan darinya.

## Steps

1. `account/PasskeyUnlock.kt` (`commonMain`): `seal`, `open`, `prfInput()`. Pembukaan vault dan bukti pasangan kunci pindah
   ke `VaultOpener`, dipakai juga oleh `completeLogin`. Android dan iOS memakai kode yang sama; daftar di `cryptoModule`.
2. `UnlockedSession.unlockKey` menjadi nullable (**breaking** untuk konsumen mobile yang membacanya); `PinUnlock.seal`
   menolak session tanpa `unlockKey`.
3. `LocalCacheKeyring`: wrap key dari private key signing, label `uangku-local-cache-wrap-v2`. Cache lama dibuat ulang.
4. Web: `passkeyPrfInput`, `sealPasskeyUnlock`, `openPasskeyUnlock`, `session.canSealPin`.
5. Test: Set G di `commonTest` dan lewat facade di `jsTest`; `docs/core_crypto.md`.

## Open questions

- Passkey di app mobile (Credential Manager / ASAuthorization) belum dirancang; `PasskeyUnlock` hanya butuh output PRF-nya.
