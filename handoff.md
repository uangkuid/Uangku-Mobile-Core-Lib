# Handoff: terima Secret Key `ORATA-` dan `UANGKU-`

> Handoff sebelumnya (test envelope transfer, sudah di-merge di PR #11) ada di `git show 0e1ccd1:handoff.md`.

## Which plan, which step

Plan: **`plan.md`**. Branch `feat/orata-secret-key` dari `dev`. Step 1-3 selesai.

## Done

- `UangkuSecretKey.parse` menerima `ORATA-` dan `UANGKU-`, string disimpan apa adanya.
- `FamilyInvites` menerima Secret Key tersegel dari kedua prefix (panjang beda satu byte).
- Test: parse `ORATA-`, vektor `authKey` `ORATA-` (dihitung PHP backend), undangan family dengan key `ORATA-`.

## Not done

- `generate()` masih membuat `UANGKU-` (disengaja, lihat plan).
- iOS test (butuh macOS).
- Rilis: merge ke `dev` mempublish snapshot npm, lalu Uangku-FE menaikkan versi `@uangku/core-crypto`.

## Decisions made

- Daftar prefix yang diterima dibuat `private`; API publik tidak bertambah.

## State of the tree

Branch `feat/orata-secret-key`, perubahan belum di-commit. `testAndroidHostTest` (159) dan `jsNodeTest` (177) lulus. Paket web hasil build lokal dipakai menjalankan 943 unit test Uangku-FE, semua lulus.

## Next action

Commit dan buka PR ke `dev`. Setelah merge, naikkan versi `@uangku/core-crypto` di Uangku-FE ke snapshot yang baru terbit.
