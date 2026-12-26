# Handoff: Secret Key baru berawalan `ORATA-`

> Handoff sebelumnya (terima kedua prefix, sudah di-merge di PR #12) ada di `git show f8710c0:handoff.md`.

## Which plan, which step

Plan: **`plan.md`**. Branch `feat/orata-generate` dari `dev`. Step 1-2 selesai.

## Done

- `UangkuSecretKey.generate()` membuat `ORATA-`; `parse` menerima `ORATA-` dan `UANGKU-`.
- Test dan KDoc disesuaikan. Vektor KDF `UANGKU-` tidak diubah.

## Not done

- iOS test (butuh macOS).
- Rilis: merge ke `dev` mempublish snapshot npm, lalu Uangku-FE menaikkan versi `@uangku/core-crypto` dan
  menyesuaikan test serta teks yang masih mengharapkan `UANGKU-`.

## Decisions made

- `LEGACY_PREFIX` dibuat `private`; API publik tidak bertambah.

## State of the tree

`testAndroidHostTest` dan `jsNodeTest` dijalankan sebelum commit; hasilnya dicatat di deskripsi PR.

## Next action

Merge PR ke `dev`, lalu naikkan versi di Uangku-FE.
