# Plan: test envelope untuk transfer antar wallet

> **Supersede:** plan sebelumnya (kunci family) selesai dan sudah di-merge di PR #8. Isinya ada di
> `git show 735b381:plan.md`.

## Status

Selesai. Tidak ada yang memblokir.

## Context

Uangku-BE menambahkan transfer antar wallet (PR Uangku-BE #254). Satu transfer adalah dua transaksi yang berbagi
`transfer_id`: sisi `out` di wallet asal dan sisi `in` di wallet tujuan. Setiap sisi punya id transaksi, revisi, dan
envelope sendiri, disegel ke public key pemilik wallet-nya (user, atau family untuk wallet family).

**Sekarang:** `HybridEnvelopeCryptor` sudah cukup untuk ini. Klien memanggil `seal` sekali per sisi dengan
`EnvelopeContext("transactions", <id transaksi sisi itu>, "amount", <wallet sisi itu>, revisi)`. Belum ada test yang
menjaga pola dua penerima ini.

**Target:** satu test yang membuktikan bahwa nominal yang sama terbuka di kedua sisi, dan bahwa server yang menukar
kedua sisi ditolak. API publik tidak berubah, jadi tidak perlu rilis.

## Steps

1. **Test** di `commonTest/family/FamilyKeyringTest`: transfer dari wallet personal ke wallet family.

## Both platforms

Test ada di `commonTest`, jadi berjalan di Android host, JS, dan iOS. Tidak ada kode platform yang berubah.

## Open questions

- Server tidak bisa memeriksa bahwa nominal kedua sisi sama, dan lib juga tidak: `seal` hanya melihat satu sisi. Klien
  yang wajib menyegel nominal yang sama (`Uangku-BE/docs/encryption.md`, "Transfer antar wallet").
