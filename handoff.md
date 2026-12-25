# Handoff: test envelope untuk transfer antar wallet

> Handoff sebelumnya (kunci family, selesai dan sudah di-merge di PR #8) ada di `git show 735b381:handoff.md`.

## Which plan, which step

Plan: **`plan.md`**. Branch `test/transfer-envelopes` dari `dev`. Step 1 selesai.

## Done

- `commonTest/family/FamilyKeyringTest.both_sides_of_a_transfer_hold_the_amount_and_cannot_be_swapped`: transfer dari
  wallet personal ke wallet family.
  - Nominal yang sama terbuka di kedua sisi, masing-masing dengan kunci dan konteksnya.
  - Sisi yang ditukar ditolak (`SignatureInvalid`), juga oleh pembaca yang memegang kunci untuk mendekripsinya.
  - Konteks yang benar tanpa kunci wallet itu tetap tidak bisa membuka.

## Not done

- iOS test (butuh macOS).
- Integrasi di Uangku-FE dan app mobile.

## Decisions made

- Tidak ada helper "seal transfer" di lib. Klien memanggil `seal` dua kali; helper hanya menambah API publik tanpa
  menambah jaminan.

## State of the tree

Kode library, API publik, dan versi tidak berubah, jadi tidak ada yang perlu dirilis.

**Hasil test** `core_crypto` (WSL, 25 Desember 2026), 0 failure dan 0 error:
- `testAndroidHostTest` 156, `jsNodeTest` 174, `jsBrowserTest` 174 (`CHROME_BIN` memakai Chromium Playwright).
- iOS belum dijalankan karena butuh macOS. Modul lain tidak dijalankan karena tidak berubah.

## Next action

Merge PR branch ini ke `dev`, lalu kerjakan transfer di Uangku-FE (setelah Uangku-BE #254 di-deploy).
