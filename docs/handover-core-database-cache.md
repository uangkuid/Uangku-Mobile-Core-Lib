# Handover: `core_database` sebagai cache terenkripsi lintas platform

Jawaban dari Uangku-Mobile-Core-Lib atas handover Uangku-FE "kebutuhan cache terenkripsi dari
Uangku-FE (web) untuk riset `core-database` KMP".

Status: **usulan desain, belum ada kode yang diubah.** Laporan riset Room 3 yang mendasarinya ada di
`reports/Room 3 untuk web KMP.md` (catatan sumbernya di `research_notes/Room 3 untuk web KMP/`).

## Ringkasan

- Ide "`core_database` sebagai abstraksi, implementasinya per platform" **bisa dan disetujui**, asalkan
  bentuknya **record store terenkripsi**, bukan `BaseDao<T>` generik seperti sekarang.
- Logika (segel/buka record, binding identitas, penjaga revisi, lifecycle kunci) ditulis **sekali** di
  `commonMain`. Penyimpanannya: **Room 3** di Android/iOS, **IndexedDB** di web, plus implementasi
  memori/no-op.
- **Room 3 tidak dipakai di web.** Room 3 memang mendukung JS/wasmJs, tapi butuh worker SQLite rakitan
  sendiri, `'wasm-unsafe-eval'` di CSP, header COOP/COEP (bentrok dengan Google Fonts, host ikon dan API
  di subdomain lain), bundle tambahan sekitar 0,6 MB gzip, dan interop TypeScript yang buruk.
  IndexedDB tidak punya satu pun masalah itu.
- Usulan FE untuk **menyimpan plaintext hasil dekripsi yang disegel `sealCacheChunk`** disetujui.
  Ini tetap zero-knowledge, karena cache key hanya terbuka dengan password + Secret Key, dan jauh lebih
  cepat daripada membuka ulang envelope RSA-OAEP 4096 setiap kali.

## Yang sudah ada di core_crypto

`LocalCacheKeyring` (`libs/core_crypto/src/commonMain/.../cache/LocalCacheKeyring.kt`, sejak
29 November 2026) ada di `commonMain`, jadi Android, iOS dan web memakai skema kunci yang sama:

```
cacheKey = random(32)
wrapKey  = HKDF-SHA256(ikm=unlockKey, salt=null, info="uangku-local-cache-wrap-v1", 32)
wrapped  = SealedData(AES-GCM(wrapKey, cacheKey))
```

Catatan penting dari KDoc-nya: **segel memakai AES-GCM tanpa AAD.** Pemanggil yang menyimpan banyak
chunk wajib mengikat identitas chunk di dalam plaintext dan mengeceknya setelah dibuka. Tanpa itu, chunk
bisa ditukar di disk (misalnya saldo wallet A dipindah ke baris wallet B).

## Desain yang diusulkan

### Lapisan

| Lapisan | Isi | Ditulis di |
|---|---|---|
| Cache inti | segel/buka record, binding `(userId, table, id, revision)`, penjaga revisi (anti-rollback), lifecycle kunci (create/open/rewrap/destroy), wipe per user | `commonMain`, sekali |
| Port penyimpanan | interface tipis, satu jenis baris | `commonMain` |
| Implementasi mobile | Room 3, satu tabel | `mobileMain` (Android + iOS) |
| Implementasi web | IndexedDB, satu object store dengan index | `jsMain` |
| Implementasi cadangan | memori dan no-op (private window tanpa IndexedDB, unit test) | `commonMain` |

Analogi Android: logika dan enkripsi ada di repository bersama, sedangkan DAO-nya berbeda per flavor
dan dipasang lewat Koin. Pakai interface + DI, bukan `expect class`, supaya mudah di-mock.

### Port penyimpanan (sketsa)

```kotlin
data class StoredRecord(
    val userId: String,
    val table: String,
    val id: String,
    val revision: Long,
    val updatedAt: Long,
    val sealed: String,      // hasil seal cache key, base64
)

interface RecordStorage {
    suspend fun put(records: List<StoredRecord>)
    suspend fun get(userId: String, table: String, id: String): StoredRecord?
    suspend fun listByTable(userId: String, table: String): List<StoredRecord>
    suspend fun delete(userId: String, table: String, id: String)
    suspend fun wipeUser(userId: String)
}
```

Anotasi Room (`@Entity`, `@Dao`) hanya boleh ada di `mobileMain`. Kalau ada di `commonMain`, target JS
ikut menarik Room.

### Aturan data

- **Plaintext yang boleh jadi index:** hanya field yang server memang sudah lihat dalam bentuk terang:
  id, revision, timestamp, dan mungkin `wallet_id` di transaksi. Nama, nominal, catatan dan field
  sensitif lain selalu ada di dalam blob tersegel.
- **Isi blob:** `{ userId, table, id, revision, payload }`. Setelah dibuka, keempat identitas dicek
  terhadap baris tempat blob itu dibaca. Kalau tidak cocok, record dibuang dan dianggap cache miss.
  (Alternatif yang lebih rapi: tambah dukungan AAD di `SymmetricCipher`, lalu identitas dijadikan AAD.)
- **Verifikasi envelope** dilakukan sekali saat data datang dari server. Setelah disegel, integritasnya
  dijaga AES-GCM.
- **Revisi tertinggi** yang pernah terlihat disimpan per record dan ditolak kalau server mengirim revisi
  lebih rendah (perlindungan rollback lintas reload).
- **Query** (filter, laporan, pencarian) dijalankan di memori setelah dekripsi. Untuk skala keuangan
  pribadi ini cukup.
- **Cache bukan sumber kebenaran.** Cache boleh hilang kapan saja (eviction, user menghapus data situs,
  private window) tanpa merusak app.

### Lifecycle

| Peristiwa | Tindakan |
|---|---|
| Unlock pertama di perangkat | `createCacheKey`, simpan `wrappedCacheKeyBase64` per user |
| Unlock berikutnya | `openCacheKey`. Gagal = buang cache user itu dan buat ulang |
| Ganti password (`changeCredentials`) | `rewrapCacheKey`, data tidak disegel ulang |
| Lupa password (`resetCredentials`) | kunci lama hilang: wipe cache user, buat kunci baru |
| Ganti akun | wipe cache user lama |
| Logout (termasuk siaran logout dari tab lain) | **rekomendasi:** `destroy()` kunci **dan** hapus data cache user, karena komputer bisa dipakai bersama |
| Reload / status `locked` | kunci tidak dibuka, data tetap tersimpan. Tampilkan setelah unlock (stale-while-revalidate) |

## Jebakan teknis untuk web

1. **Satu bundle JS, bukan dua paket npm.** Dua library Kotlin/JS yang di-build terpisah masing-masing
   membawa kotlin-stdlib dan coroutines sendiri, dan objek `CacheKey` dari bundle `@uangku/core-crypto`
   tidak dikenali sebagai tipe yang sama oleh bundle lain. Untuk web, `core_crypto` dan `core_database`
   dikompilasi bersama menjadi satu artefak dengan satu fasad `@JsExport`. Bisa berupa paket baru yang
   menggantikan `@uangku/core-crypto`, atau `@uangku/core-crypto` diperluas.
2. **Fasad ekspor tetap sempit.** Pakai string, angka dan `Promise`, pola yang sudah dipakai
   `@uangku/core-crypto`. Jangan ekspor `List`, `Long` atau `Flow` mentah: ekspor `suspend`/`Long` masih
   eksperimental di Kotlin, dan `Flow` tidak bisa diekspor.
3. **Kunci tetap di dalam modul.** `CacheKey` tetap berupa handle yang dipegang modul atau variabel modul
   di FE, tidak pernah masuk state Pinia. Byte kunci tidak pernah dikembalikan ke JS.
4. **IndexedDB hanya async, dan kadang tidak tersedia.** `jsMain` harus jatuh ke implementasi memori
   atau no-op kalau `indexedDB` tidak ada atau gagal dibuka.
5. **Multi-tab.** Transaksi IndexedDB sudah atomik per operasi. Koordinasi lintas tab (Web Locks
   `uangku-auth`, BroadcastChannel `login`/`logout`) tetap urusan app FE, seperti sekarang.
6. **CSP.** IndexedDB bawaan browser, jadi tanpa WASM, worker tambahan maupun `eval`. Policy FE tidak
   perlu diubah.

## Jawaban atas pertanyaan terbuka FE

| # | Pertanyaan | Jawaban |
|---|---|---|
| 1 | `core-database` punya storage sendiri? | Ya. `core_crypto` tetap tanpa storage; `core_database` (bergantung pada `core_crypto`) memiliki storage lewat port di atas. |
| 2 | Enkripsi per record atau seluruh database? | Per record lewat cache key. Enkripsi seluruh database (gaya SQLCipher) sulit di web dan tidak perlu. |
| 3 | Granularitas, index dan query? | Per record sebagai default. Index hanya dari field yang server sudah lihat. Query di memori. Segel per halaman baru dipertimbangkan kalau terbukti lambat. |
| 4 | Invalidasi (`updated_at`, ETag, cursor)? | **Belum terjawab dan krusial.** Tanpa salah satunya, revalidasi tetap membaca ulang semua data, dan manfaat cache tinggal tampil-instan. Perlu ditanyakan ke Uangku-BE. |
| 5 | Format sama lintas platform? | Cukup lokal per perangkat, karena tidak pernah dikirim ke server. Karena kodenya sama, formatnya otomatis seragam. |

## Yang terpisah dari keputusan ini

- **Migrasi mobile `core_database` ke Room 3.0.3** tetap jalan sendiri. Ringkasnya: ganti
  `androidx.room` ke `androidx.room3`, sqlite-bundled 2.7.1, `setDriver(BundledSQLiteDriver())` wajib di
  kedua `DatabaseBuilder`, dan **target `iosX64` harus dibuang** karena Room 3 tidak menerbitkannya.
  Detailnya ada di laporan riset.
- `BaseDao<T>`, `BaseRepository`, `SafeDatabaseCall` dan `DatabaseResult` yang sekarang tidak cocok
  untuk peran cache ini. Karena ini produk baru, boleh diganti total (breaking change).

## Urutan yang disarankan

1. Tanyakan ke Uangku-BE soal mekanisme sync atau invalidasi (pertanyaan 4).
2. Migrasi mobile ke Room 3.
3. Tulis `core_database` baru di Core-Lib: inti di `commonMain`, Room di `mobileMain`, IndexedDB di
   `jsMain`, dan artefak JS gabungan dengan `core_crypto`.
4. FE memakainya pertama kali saat transaksi tersambung ke backend (sesuai rekomendasi FE), lewat satu
   lapisan cache di `core/` yang lalu juga dipakai wallet.

## Keputusan produk yang masih terbuka

- Logout: hapus data cache (rekomendasi) atau hanya `destroy()` kunci?
- Apakah web perlu baca offline, atau cukup tampil-instan setelah unlock?
