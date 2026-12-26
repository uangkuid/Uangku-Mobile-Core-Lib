# Plan: Secret Key baru berawalan `ORATA-`

> **Supersede:** plan sebelumnya (terima `ORATA-` dan `UANGKU-`) selesai dan sudah di-merge di PR #12. Isinya ada di
> `git show f8710c0:plan.md`.

## Status

Dikerjakan. Tidak ada yang memblokir.

## Context

Produk berganti nama dari Uangku ke Orata. Web sudah memakai `@uangku/core-crypto` `0.0.1-snapshot.7.1` yang membaca
`ORATA-` dan `UANGKU-`, dan aplikasi mobile masih template tanpa login, jadi syarat untuk mulai membuat `ORATA-` sudah
terpenuhi.

**Sekarang:** `UangkuSecretKey.generate()` membuat `UANGKU-`.

**Target:** `generate()` membuat `ORATA-`, untuk Account Secret Key dan Family Secret Key. `parse` tetap menerima
`UANGKU-` selamanya; key lama tidak ditulis ulang karena prefix ikut menjadi input HKDF.

## Steps

1. `key/UangkuSecretKey.kt`: `PREFIX` menjadi `ORATA`, `UANGKU` pindah ke `LEGACY_PREFIX` (private).
2. Test yang memeriksa prefix key baru, dan KDoc di `jsMain`.

Android dan iOS: semuanya `commonMain`, tidak ada `expect/actual` yang berubah.

## Open questions

- Nilai `UangkuSecretKey.PREFIX` (public) berubah. Tidak ada pemakai lain di repo ini; aplikasi mobile belum memakainya.
