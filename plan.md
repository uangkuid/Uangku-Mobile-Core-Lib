# Plan: terima Secret Key `ORATA-` dan `UANGKU-`

> **Supersede:** plan sebelumnya (test envelope transfer) selesai dan sudah di-merge di PR #11. Isinya ada di
> `git show 0e1ccd1:plan.md`.

## Status

Selesai, menunggu commit dan PR. Tidak ada yang memblokir.

## Context

Produk berganti nama dari Uangku ke Orata. Key baru nanti berawalan `ORATA-`, key yang sudah terbit tetap `UANGKU-`
selamanya (kontrak: `Uangku-BE/docs/encryption.md` §1). Prefix ikut menjadi input HKDF, jadi key tidak boleh ditulis
ulang.

**Sekarang:** `UangkuSecretKey.parse` menolak selain `UANGKU-`, dan `FamilyInvites` hanya menerima blob tersegel
sepanjang key `UANGKU-`. `ORATA` satu karakter lebih pendek.

**Target:** kedua prefix diterima apa adanya di Android, iOS, dan Web. `generate()` **tetap** membuat `UANGKU-`:
semua klien harus bisa membaca `ORATA-` dulu sebelum ada yang membuatnya.

## Steps

1. `key/UangkuSecretKey.kt`: `parse` menerima kedua prefix; `FORMATTED_LENGTH` menjadi `FORMATTED_LENGTHS`.
2. `family/FamilyInvite.kt`: `isSealedSecret` menerima kedua panjang.
3. Test: parse, vektor `authKey` `ORATA-` dari PHP, dan undangan family dengan Secret Key `ORATA-`.

Android dan iOS: semuanya `commonMain`, tidak ada `expect/actual` yang berubah.

## Open questions

- Kapan `generate()` pindah ke `ORATA-`. Itu rilis terpisah, setelah web (dan mobile) yang bisa membaca sudah terpasang.
