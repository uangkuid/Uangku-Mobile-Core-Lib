# Handoff: unlock dengan PIN (`PinUnlock`)

> Handoff sebelumnya (Secret Key `ORATA-`, sudah di-merge di PR #13) ada di `git show 2dde741:handoff.md`.

## Which plan, which step

Plan: **`plan.md`**. Branch `feat/pin-unlock` dari `dev`. Step 1-4 selesai.

## Done

- `PinUnlock.seal` / `open` di `commonMain`, terdaftar di `cryptoModule`; `sealPinUnlock` / `openPinUnlock` di API web.
- Test (termasuk known-answer 600k yang dihitung dengan Python) dan `docs/core_crypto.md`.

## Not done

- iOS test (butuh macOS).
- Rilis: merge ke `dev` mempublish snapshot npm, lalu Uangku-FE menaikkan versi `@uangku/core-crypto` dan memakai API-nya.

## Decisions made

- `open` memakai `AccountCrypto.completeLogin`, supaya bukti pasangan kunci hanya ada di satu tempat.
- PIN di-stretch dengan PBKDF2 600k walau `serverSecret` sudah 32 byte: memperlambat tebakan bila blob dan `serverSecret`
  dua-duanya bocor. PIN 6 digit tetap bisa ditebak dalam kondisi itu (batas yang diterima di §11.1).

## State of the tree

`testAndroidHostTest` (165) dan `jsNodeTest` (184) lulus.

## Next action

Merge PR ke `dev`, lalu naikkan versi di Uangku-FE.
