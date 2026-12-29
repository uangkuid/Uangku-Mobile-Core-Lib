# Handoff: unlock dengan passkey (`PasskeyUnlock`)

> Handoff sebelumnya (unlock dengan PIN, sudah di-merge di PR #14 dan #15) ada di `git show 34f4eea:handoff.md`.

## Which plan, which step

Plan: **`plan.md`**. Branch `feat/passkey` dari `dev`. Step 1-5 selesai.

## Done

- `PasskeyUnlock.seal` / `open` / `prfInput()` di `commonMain`, terdaftar di `cryptoModule`. `VaultOpener` kini satu-satunya
  tempat membuka vault dan membuktikan pasangan kunci; `completeLogin` memakainya juga.
- `UnlockedSession.unlockKey` nullable; `PinUnlock.seal` menolak session tanpa `unlockKey`.
- `LocalCacheKeyring` memakai private key signing (`uangku-local-cache-wrap-v2`).
- Web: `passkeyPrfInput`, `sealPasskeyUnlock`, `openPasskeyUnlock`, `session.canSealPin`.
- Test Set G dari Uangku-BE, dan `docs/core_crypto.md`.

## Not done

- Test iOS (butuh macOS, jalan di CI). Kompilasi `iosArm64` sudah lolos di Linux.
- Rilis: merge ke `dev` mempublish snapshot npm, lalu Uangku-FE menaikkan versi `@uangku/core-crypto`.

## Decisions made

- `prfOutput` dinolkan setelah dipakai, dan array yang semuanya nol ditolak: memakai ulang array itu untuk `seal` akan
  membungkus private key dengan kunci yang diketahui siapa pun.
- Di web, `prfOutput` disalin dan dinolkan saat fungsi dipanggil, sebelum promise jalan.
- `sealPinUnlock` pada session passkey memakai kode `INVALID_ARGUMENT` yang sudah ada; app mengecek `canSealPin` dulu.

## State of the tree

`testAndroidHostTest` (177) dan `jsNodeTest` (198) lulus; paket npm ter-build.

## Next action

Review dan merge PR ke `dev`, lalu naikkan versi di Uangku-FE.
