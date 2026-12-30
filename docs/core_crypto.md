# core_crypto

Toolkit **Zero-Knowledge (2SKD)** untuk Android, iOS, dan web (Kotlin/JS). Menyediakan primitif + facade yang
mengembalikan data class polos — **tanpa HTTP**. App yang memanggil endpoint backend; lib ini hanya
mengurus kripto, supaya reusable ke whitelabel/multiproject.

Kontrak interop = `docs/encryption.md` di repo backend (`Uangku-BE`). Nilai-nilai di sini sudah
diverifikasi byte-identik terhadap test vector backend (`docs/test-vectors/kdf-vectors.json`).

## Engine

`cryptography-kotlin` 0.6.0 (`cryptography-provider-optimal`): resolusi **per-algoritma** —
`AES.GCM`/`HKDF` via CryptoKit di iOS, `PBKDF2`/`RSA.OAEP` fallback ke Apple/CommonCrypto (CryptoKit
tidak punya keduanya). Di Android semuanya JCA, di web semuanya WebCrypto
(`cryptography-provider-webcrypto`, ditarik otomatis oleh `-optimal`). Semua operasi `suspend`, internal
`withContext(Dispatchers.Default)`; `SecureStorage` (disk) pakai `Dispatchers.IO` di Android.

## Kontrak derivasi (2SKD)

```
rawSalt   = base64_decode(salt)                                       // 16B dari /auth/salt
kdfPass   = PBKDF2-HMAC-SHA256(NFC(password), rawSalt, iterations, 32)
kdfSecret = HKDF-SHA256(ikm=secretKey_full_with_dashes, salt=rawSalt, info="uangku-secretkey-v1", 32)
unlockKey = kdfPass XOR kdfSecret
authKey   = base64(HKDF-SHA256(ikm=unlockKey, salt=null, info="uangku-auth-v1", 32))   // 44 char
```

- **NFC wajib di klien.** PHP tidak menormalisasi; tanpa `normalizeNfc()` password non-ASCII gagal
  login permanen. `iterations` = parameter runtime dari `/auth/salt`, bukan konstanta.
- `salt=null` (HKDF authKey) ≡ RFC 5869 `zeros(HashLen)` ≡ PHP `hash_hkdf(salt="")`.

## Paket & API inti

| Paket | Tipe utama | Peran |
|---|---|---|
| `key/` | `SecretBytes`, `UangkuSecretKey` | Wrapper zeroization + `toString()` non-bocor; generate/parse Secret Key |
| `text/` | `String.normalizeNfc()` | expect/actual (Android `java.text.Normalizer`, iOS `precomposedStringWithCanonicalMapping`, JS `String.prototype.normalize("NFC")`) |
| `kdf/` | `KeyDerivationEngine` / `Pbkdf2HkdfKeyDerivationEngine`, `KdfParameters` | 2SKD |
| `cipher/` | `SealedData`, `SymmetricCipher` / `AesGcmCipher` | Container `ver‖iv‖ct‖tag`, AES-256-GCM |
| `asymmetric/` | `AsymmetricCryptor` / `RsaOaepCryptor`, `EcdsaSigner` | RSA-OAEP-SHA256 4096, `maxPlaintextSizeBytes=446`; ECDSA P-256 raw `r‖s` |
| `envelope/` | `HybridEnvelope`, `HybridEnvelopeCodec`, `HybridEnvelopeCryptor`, `EnvelopeContext`, `EnvelopeSigner` | Envelope v3 `{v,kid,ek,ct,sig}` — `ct` pakai ulang `SealedData` |
| `identity/` | `KeyFingerprint`, `KeyPinStore`, `KeyTrust` | Fingerprint key orang lain + pin TOFU |
| `account/` | `AccountCrypto` / `DefaultAccountCrypto` | Facade register/login/change/reset → data class polos |
| `account/` | `PinUnlock` | Unlock dengan PIN di satu perangkat, lihat "Unlock dengan PIN" |
| `account/` | `PasskeyUnlock`, `PasskeyWraps` | Unlock dan login dengan passkey, lihat "Unlock dengan passkey" |
| `cache/` | `LocalCacheKeyring`, `CacheKeyMaterial` | Kunci cache lokal terenkripsi (dibungkus turunan private key signing), lihat "Cache lokal terenkripsi" |
| `storage/` | `SecureStorage` (interface) | Android Keystore / iOS Keychain (web: belum ada) |
| `di/` | `cryptoModule` (val), `secureStorageModule` (expect) | Koin — di source set `mobileMain` (Android + iOS saja) |
| `web/` (`jsMain`) | `UangkuCrypto`, `UnlockedSession`, `LoginPreparation`, `UangkuCryptoError` | Facade TypeScript, lihat "Web (Kotlin/JS)" |

## Container AES-GCM

`base64( ver(0x02) ‖ iv(12B) ‖ ciphertext(N) ‖ tag(16B) )`, min 29 byte. AAD opsional
(`seal/open(key, …, aad)`): envelope v3 memakai konteksnya sebagai AAD, wrap kunci tidak. `SealedData`
memvalidasi versi + panjang; versi ≠ 0x02 → `UnsupportedVersion`, terlalu pendek/base64 rusak →
`InvalidCiphertextFormat`. `AesGcmCipher.open` memetakan kegagalan tag → `IntegrityCheckFailure`
(catatan jujur: kunci salah menghasilkan kegagalan yang sama — bukan bukti tamper eksak).

## Hybrid envelope v3

Kontrak lengkap: `Uangku-BE/docs/encryption.md` §4.3. Ringkasnya:

```
aad = utf8("uangku-env-v3|table|record_id|field|scope|revision")      // EnvelopeContext.canonical
ct  = SealedData(AES-GCM(dataKey, plaintext, aad))
ek  = RSA-OAEP(recipientPublicKey, dataKey)
sig = ECDSA-P256(signPriv, "uangku-sig-v3" ‖ 0x00 ‖ lp(aad) ‖ lp(kid) ‖ lp(ek) ‖ lp(ct))   // raw r‖s
```

- Dipakai untuk **semua** field finansial dan untuk membungkus family private key (RSA langsung mustahil:
  PEM RSA-4096 ~3.2KB ≫ limit 446 byte).
- `HybridEnvelopeCryptor.seal(recipientPub, context, session.signer(userId), plaintext)` dan
  `open(privateKey, envelope, context, signerPublicKey)`. `open` memverifikasi tanda tangan **sebelum**
  dekripsi apa pun; gagal → `SignatureInvalid`.
- `context` selalu dihitung pembaca sendiri (id record, field, scope, revision yang ia harapkan), bukan
  diambil dari respons server. `signerPublicKey` diambil dari pin lokal untuk `kid`, bukan dari respons yang
  sama.
- `EnvelopeContext` menolak bagian yang melanggar aturan (`InvalidEnvelopeContext(part)`), identik dengan
  `EncryptionHelper::envelopeAad()` di PHP.
- Anti-rollback adalah tugas app: simpan `revision` tertinggi per record dan tolak yang lebih rendah.
- v2 `{v,ek,ct}` ditolak (`UnsupportedVersion`).

## Facade (`AccountCrypto`)

- `prepareRegistration(password, secretKey?, iterations)` → `RegistrationMaterial`
  (`secretKey`, `saltBase64`, `authKey`, `publicKeyBase64`, `wrappedPrivateKeyBase64`,
  `signPublicKeyBase64`, `wrappedSignPrivateKeyBase64`, `session`). Signing key di-wrap dengan
  `HKDF(unlockKey, "uangku-sign-wrap-v1")`.
- `prepareLogin(...)` → `LoginPreparation(authKey, …)`; kirim `authKey` ke server; lalu
  `completeLogin(prep, EncryptedVault(wrappedPrivateKey, publicKey, wrappedSignPrivateKey, signPublicKey))`
  → `UnlockedSession` (unlockKey, kedua private key, dan public key yang sudah dicek). Password salah →
  `IntegrityCheckFailure`; `public_key` atau `sign_public_key` dari server bukan pasangan private key-nya →
  `KeyMismatch`.
- `iterations` di bawah `KdfParameters.MIN_ITERATIONS` (600 000) ditolak dengan `WeakKdfParameters`
  (mencegah server menurunkan biaya brute force).
- Key orang lain (mis. member family sebelum family key di-wrap untuknya):
  `KeyFingerprint.of(publicKey, base64Decode(signPublicKey))` → `safetyNumber` / `qrPayload` untuk
  dibandingkan langsung, lalu `KeyPinStore` (TOFU:
  `Unverified` / `Verified` / `Changed`) dan `requireVerified` sebelum wrap. Key berstatus
  `Changed` tidak pernah menggantikan pin diam-diam.
- `changeCredentials(session, …)` — re-wrap kedua private key lama, **data preserved**, fingerprint tetap.
- `resetCredentials(…)` — kedua keypair baru, **data lama tak terbaca** (batasan E2EE jujur); fingerprint
  berubah, jadi pemegang pin lain akan melihat `Changed`.

## Unlock dengan PIN (`PinUnlock`)

Kontrak: `docs/encryption.md` §11.1 di Uangku-BE. Perangkat menyimpan `unlockKey` tersegel; `serverSecret` (32 byte acak per
perangkat) hanya diberikan server untuk PIN yang benar.

```
pinKey = PBKDF2-SHA256(pin, salt = serverSecret, 600k, 32)
key    = HKDF-SHA256(ikm = serverSecret ‖ pinKey, salt = null, info = "uangku-pin-unlock-v1", 32)
sealed = SealedData(AES-GCM(key, unlockKey))                                // disimpan di perangkat
```

- `seal(session, pin, serverSecret)` → blob base64. `open(sealed, pin, serverSecret, EncryptedVault)` → `UnlockedSession`,
  dengan bukti pasangan kunci yang sama seperti `completeLogin`.
- **Jangan simpan `serverSecret`.** Bersama blob, yang tersisa hanya menebak PIN.
- PIN harus 6 digit ASCII dan `serverSecret` 32 byte; selain itu `IllegalArgumentException`.
- PIN sudah dicek server sebelum `open`. Jadi `IntegrityCheckFailure` berarti blob tidak bisa dipakai lagi (rusak, atau
  kredensial sudah diganti): hapus blob dan minta password.
- Mengubah label, urutan, atau iterasi membuat semua blob tersimpan tidak bisa dibuka; dijaga oleh known-answer di
  `PinUnlockTest`.
- Mobile boleh memakai Keystore/Keychain + biometrik (§13.1); `PinUnlock` terdaftar di `cryptoModule` bila dibutuhkan.

## Unlock dengan passkey (`PasskeyUnlock`)

Kontrak: `docs/encryption.md` §11.2 di Uangku-BE. Passkey menghasilkan `prfOutput` (ekstensi PRF WebAuthn) yang tidak
pernah keluar dari perangkat; server menyimpan kedua private key yang dibungkus dengan turunannya.

```
prfInput  = utf8("uangku-passkey-prf-v1")                                    // PasskeyUnlock.prfInput(), sama untuk semua user
wrapKey   = HKDF-SHA256(prfOutput, salt = null, info = "uangku-passkey-wrap-v1", 32)
signKey   = HKDF-SHA256(prfOutput, salt = null, info = "uangku-passkey-sign-wrap-v1", 32)
wrapped_private_key      = SealedData(AES-GCM(wrapKey, RSA private key PEM))
wrapped_sign_private_key = SealedData(AES-GCM(signKey, signing private key DER))
```

- `seal(session, prfOutput)` → `PasskeyWraps` untuk `POST /user/passkeys`. `open(prfOutput, EncryptedVault)` →
  `UnlockedSession`, dengan bukti pasangan kunci yang sama seperti `completeLogin` (`VaultOpener`).
- **`prfOutput` dihabiskan:** array-nya dinolkan begitu fungsi selesai, juga saat gagal. Harus 32 byte dan tidak semuanya
  nol (array bekas pakai); selain itu `IllegalArgumentException`. Jangan simpan, log, atau kirim.
- Session hasil passkey **tidak punya `unlockKey`** (`UnlockedSession.unlockKey == null`), jadi `PinUnlock.seal`
  menolaknya. Selain itu semuanya jalan, termasuk `changeCredentials`, yang menghasilkan session dengan `unlockKey`.
- Wrap tetap terbuka setelah `changeCredentials`; setelah `resetCredentials` → `KeyMismatch`. `prfOutput` dari passkey lain
  → `IntegrityCheckFailure`.
- Library tidak memanggil WebAuthn/Credential Manager; itu tugas app.

## Family key (`family/FamilyKeyring`)

Kontrak: `Uangku-BE/docs/encryption.md` §9. Satu keypair RSA per family per `key_version`. Private key-nya
dibungkus untuk tiap anggota sebagai envelope v3 dengan konteks
`(family_member_keys, user id anggota, wrapped_private_key, id family, key_version)` dan ditandatangani admin
yang memberi.

- `create(familyId, session, userId)` → `NewFamilyKey(key, ownMemberKey)`: dipakai untuk `POST /family`
  (`public_key` dan `wrapped_private_key`), dengan `key_version` 1.
- `grant(key, session, userId, member, trust)` → `MemberKey`: dipakai untuk `member-key`. Key hanya dibungkus
  kalau `MemberTrust` menerima key anggota itu; kalau tidak → `UntrustedKey`.
  - Mobile memakai `PinnedMemberTrust(KeyPinStore)` (ada di Koin sebagai `MemberTrust`).
  - Web memakai `SafetyNumberTrust`, yaitu safety number yang sudah dikonfirmasi app per user id.
- `open(familyId, keyVersion, familyPublicKey, wrap, session, userId, granterSignKeys)` → `FamilyKey`: dipakai
  untuk `my-key`.
  - Tanda tangan pemberi diverifikasi dengan key dari pin pembaca. Kalau gagal → `SignatureInvalid`.
  - Setelah itu dibuktikan bahwa `public_key` family adalah pasangan private key yang terbuka. Kalau bukan →
    `KeyMismatch`. Karena itu data family selalu disegel ke `FamilyKey.publicKeyBase64`, tidak pernah ke key
    yang dibaca ulang dari server.
- `rotate(current, session, userId, members, trust)` → `RotatedFamilyKey`: dipakai untuk commit rotasi.
  - Menghasilkan `key_version + 1`, dengan diri sendiri di urutan pertama, lalu tiap anggota.
  - Trust semua anggota dicek **sebelum** RSA-4096 dibuat.
  - `members` yang berisi user ganda atau diri sendiri → `IllegalArgumentException`.
  - Key hasilnya masih berstatus **kandidat**. Data baru baru boleh disegel ke key itu setelah commit menerima
    `key_version` yang sama persis.
  - **Satu kandidat per `key_version`.** Setiap pasangan key yang wrap-nya sudah terkirim ditandatangani admin
    untuk `key_version` itu. Kalau ada dua pasangan, server bisa memberikan pasangan yang tidak pernah di-commit
    kepada anggota lain, dan tanda tangan maupun `KeyMismatch` sama-sama lolos. Karena itu, untuk satu versi `rotate`
    hanya dipanggil **sekali**. Semua percobaan berikutnya untuk versi itu, termasuk setelah `409`, timeout, abort,
    kedaluwarsa, atau app ditutup, memakai kandidat yang sama.
  - **Simpan kandidat sebelum mengunggah apa pun.** `FamilyKey` hanya ada di memori. Tepat setelah `rotate`, sebelum
    record pertama disegel ulang dan diunggah, app menyimpan kandidat di penyimpanan lokal yang persisten (mobile:
    storage app; web: IndexedDB). Yang disimpan adalah `familyId`, `publicKeyBase64`, `keyVersion`, dan seluruh
    `memberKeys` (`userId`, wrap, dan `recipientPublicKeyBase64` per anggota). Kalau family punya Secret Key, simpan
    juga `secretWrap` (`secretWrappedPrivateKey`, `secretKek`, `secretGeneration`). Tidak ada yang rahasia, karena
    private key kandidat hanya ada di dalam wrap, dan KEK di `secretKek` tersegel ke kandidat itu.
    - Untuk membuka kembali kandidat (setelah app dibuka ulang, login ulang, atau rotasi baru untuk versi yang sama),
      pakai wrap milik admin sendiri (`memberKeys[0]`): `open(familyId, keyVersion, publicKey simpanan, wrap sendiri,
      session, userId, listOf(session.signPublicKeyBase64))` (JS: `openFamilyKey`). Signing key diambil dari sesi
      admin sendiri, bukan dari server. Tanda tangan dan `KeyMismatch` tetap diperiksa, jadi simpanan lokal yang
      diubah orang lain tidak akan terbuka.
    - Commit pertama dan setiap percobaan ulang, termasuk setelah app dibuka ulang, mengirim `public_key`,
      `key_version`, dan `member_keys` simpanan, ditambah `secret_wrapped_private_key`, `secret_kek`, dan
      `secret_generation` dari `secretWrap` simpanan kalau family punya Secret Key. Kalau rotasinya sudah di-abort
      atau kedaluwarsa, mulai rotasi baru untuk versi yang sama, segel ulang semua record ke kandidat yang sama, lalu
      commit dengan isi simpanan yang sama.
    - `409` `secret_generation_changed` (Secret Key diganti setelah kandidat dibuat): ambil ulang
      `GET /family/{id}/secret-wrap`, lalu segel kandidat yang **sama** lewat `resealSecret` (web:
      `resealFamilySecret`) dengan secret terbaru: dari `secret_kek` (`openSecret`) atau Secret Key yang diketik
      (`deriveSecret`). Fungsi ini memeriksa dulu bahwa secret itu membuka wrap yang sekarang ke private key `current`,
      jadi Secret Key lama yang diketik ditolak (`IntegrityCheckFailure`); `sealSecret` tidak memeriksanya, jadi jangan
      dipakai di sini. Ganti `secretWrap` di simpanan dengan hasilnya, lalu commit lagi. Jangan memanggil `rotate` lagi.
      Kandidat dari `rotateWithNewSecret` berbeda: lihat bagiannya di bawah.
    - `409` `rotation_replaced` (saat mengunggah atau commit): `rotation_id` yang dikirim bukan rotasi yang sedang
      berjalan. Hentikan percobaan itu. Jangan mengirim ulang isinya dengan id lain dan jangan abort rotasi yang baru.
    - Simpanan itu **tidak** dihapus saat abort atau kedaluwarsa. Simpanan hanya dihapus setelah versi itu
      di-commit: oleh commit sendiri, atau karena `my-key` menunjukkan versi itu (atau yang lebih baru) sudah
      tersimpan dengan key lain, yang kemudian dibuka.
    - Kalau app sudah mengunggah record tapi kandidatnya tidak ada di simpanan (mis. storage hilang), jangan
      commit. Biarkan rotasi itu kedaluwarsa atau minta admin membatalkannya (lihat **App tidak pernah abort otomatis**
      di **Alur rotasi**), lalu mulai dari awal; staging lama ikut terbuang. Commit di atas staging yang disegel ke kandidat lain akan menyegel sebagian data ke key yang tidak dipegang siapa pun.
  - **`rotateWithNewSecret(current, session, userId, members, trust, currentSecretGeneration)`**: `rotate` yang sekaligus
    mengganti Family Secret Key dalam satu commit (`secret_change: true`, `encryption.md` §9.1 dan §9.2). Dipakai untuk
    menahan anggota yang sudah dikeluarkan, karena ia masih memegang Secret Key lama.
    - Secret Key baru dibuat di dalam lib khusus untuk key itu dan dikembalikan di `RotatedFamilyKey.newSecretKey`. Key
      baru tidak pernah disegel dengan Secret Key lama, dan KEK baru tidak pernah disegel ke family key lama.
    - `currentSecretGeneration` adalah `secret_generation` family sekarang (0 kalau belum punya Secret Key).
      `secretWrap` dibuat untuk generasi itu + 1.
    - `newSecretKey` **rahasia** dan tidak bisa dibaca kembali dari `secretWrap`. Jangan ikut disimpan. Tampilkan di Family
      Kit setelah commit diterima. Simpan bersama kandidat satu penanda bahwa commit-nya memakai `secret_change: true`.
    - `409` `secret_generation_changed`: segel kandidat yang **sama** dengan `sealSecret(kandidat,
      deriveSecret(familyId, newSecretKey, generasi tersimpan + 1), …)`. `resealSecret` tidak dipakai di sini, karena ia
      menuntut Secret Key yang sekarang.
    - `newSecretKey` hilang sebelum commit (app ditutup): buat Secret Key baru, lalu segel ulang kandidat dengan cara yang
      sama. Hilang setelah commit diterima: ganti lewat `PUT /family/{id}/secret`.
    - **Kandidat lama yang commit-nya pernah dikirim** dengan Secret Key lama tidak diubah menjadi `secret_change`. Commit
      dulu kandidat itu apa adanya, lalu segera panggil `rotateWithNewSecret` ke versi berikutnya.
  - **Mengeluarkan anggota: revoke dulu, baru rotasi** (urutan `encryption.md` §9). Kalau family punya Secret Key, rotasi
    terakhir dalam langkah-langkah di bawah memakai `rotateWithNewSecret`. Revoke (dan leave) tidak
    ditolak selama rotasi: server membatalkan rotasi yang sedang berjalan dalam transaksi yang sama, jadi commit
    berikutnya dari rotasi itu mendapat `404`. Kandidat simpanan tetap dipakai sesuai aturan di bawah.
    - Belum ada kandidat yang wrap-nya pernah diunggah: revoke, lalu `rotate` ke versi berikutnya tanpa anggota itu.
    - Sudah ada kandidat simpanan untuk versi N: revoke, lalu commit kandidat N itu (rotasi baru untuk N, segel ulang,
      commit) dengan `member_keys` simpanan **tanpa** anggota yang dikeluarkan, lalu segera `rotate` ke N + 1 tanpa
      mereka. N + 1 menyegel ulang semua data. Jangan membuat kandidat baru untuk N: wrap kandidat N untuk anggota
      itu sudah ditandatangani dan pernah dikirim, jadi server yang dibobol bisa memberikannya. Anggap data yang
      ditulis di bawah N sampai N + 1 di-commit bisa dibaca anggota yang dikeluarkan.
    - Kalau seorang anggota keluar sendiri di antara dua rotasi, server menolak `member_keys` yang masih memuatnya.
      Commit tanpa dia, lalu segera rotasi lagi ke versi + 1: dia mungkin masih memegang wrap kandidat itu.
    - Kalau anggota mengganti key-nya (`409` + `data.user_id`), bungkus ulang kandidat yang sama untuknya dengan
      `grant`. Jangan memanggil `rotate` lagi.
  - **Tidak menerima versi yang lebih lama.** Untuk setiap family, app menyimpan `key_version` **berlaku** tertinggi
    yang pernah ia terima, lalu menolak `my-key` yang versinya lebih rendah. Versi dianggap berlaku kalau dibuka dari
    `my-key`, atau kalau commit milik admin sendiri sudah diterima server. Aturan ini sama dengan anti-rollback revisi
    di `encryption.md` §4.3.
    - Membuka kandidat simpanan yang **belum** di-commit tidak menaikkan watermark ini.
    - Contoh: versi berlaku 1 dan kandidat 2 sudah dibuka, tapi app ditutup sebelum commit. Saat dibuka lagi, app
      harus tetap menerima `my-key` versi 1. Private key itu dibutuhkan `rekey` untuk menyelesaikan rotasi.
    - Tanpa aturan ini, setelah rotasi yang mengeluarkan anggota, server yang dibobol bisa menyajikan pasangan lama
      yang masih sah. Data baru lalu tersegel ke key yang masih dipegang anggota yang sudah dikeluarkan.
  - **Batasan yang diketahui:** perangkat yang belum pernah melihat versi yang lebih baru (perangkat baru, atau
    perangkat yang terus disajikan versi lama) tidak bisa membedakan versi lama yang sah dari versi terbaru. Di sana,
    server yang dibobol masih bisa membuat data baru tersegel ke key yang masih dipegang anggota yang sudah
    dikeluarkan. Lib belum menegakkan aturan-aturan di atas sendiri, karena status rotasi dan versi tertinggi disimpan
    app. Menutup celah ini sepenuhnya butuh bukti tepercaya tentang key yang berlaku, misalnya log transparansi atau
    perbandingan fingerprint family key antar anggota, dan itu pekerjaan terpisah.
- `rekey(from, to, envelope, context, writerSignKeys, newContext, session, userId)` → envelope baru: memindahkan satu
  record data family ke key kandidat. Isinya `reseal` dengan private key `from`, disegel ke `to.publicKeyBase64`
  untuk revisi berikutnya, dan ditandatangani admin yang merotasi.
  - Syarat: `to` harus versi berikutnya dari family yang sama. Kalau tidak → `IllegalArgumentException`.
  - Penulis yang tidak terverifikasi → `SignatureInvalid`, tanpa tanda tangan baru.
  - Record `family_members` ditolak (`IllegalArgumentException`): pakai `rekeyDisplayName` (lihat **Nama anggota**).
- **Alur rotasi** (`Uangku-BE/docs/encryption.md` §9). Selama rotasi berjalan, server menolak penulisan data
  family dengan 423.
  1. `POST /family/{id}/rotation` untuk memulai. Simpan `data.id` bersama kandidat: itulah `rotation_id`, wajib di setiap
     unggahan dan commit (`400` tanpanya). Respons `409` saat memulai ulang tidak memuat id itu.
     - **App tidak pernah abort otomatis.** `DELETE …/rotation` tidak menerima id, jadi yang dibatalkan adalah rotasi mana
       pun yang sedang berjalan. `rotation_id` yang tersimpan tidak membuktikan apa-apa: rotasinya bisa sudah kedaluwarsa
       dan diganti rotasi dari perangkat lain. `data.started_by` juga hanya menunjukkan akunnya, bukan perangkatnya.
     - Percobaan yang tidak bisa dilanjutkan cukup ditinggalkan: berhenti mengunggah dan tunggu `expires_at` lewat. Admin
       boleh membatalkannya lebih cepat, tetapi hanya lewat konfirmasi eksplisit yang menyebut bahwa rotasi di perangkat
       lain bisa ikut batal.
     - Id hilang (mis. respons mulai tidak sampai) dan memulai ulang dijawab `409`: tunggu sampai `data.expires_at`, lalu
       mulai lagi dengan kandidat yang sama. Kalau masih `409` dengan `expires_at` yang baru, rotasi itu memang sedang
       dikerjakan di tempat lain.
  2. `rotate` untuk mendapat key kandidat (atau buka kandidat simpanan untuk versi yang sama), lalu simpan kandidat itu.
  3. Untuk setiap record di `GET …/rotation/records`, panggil `rekey`, atau `rekeyDisplayName` untuk `family_members`. Manifest memuat `families.name`,
     `family_members.display_name` (§9.4), `wallets.name`/`amount`, `transactions.amount`/`note`, dan
     `wallet_snapshots.balance` terbaru, masing-masing dengan konteksnya sendiri.
  4. Unggah hasilnya per batch ke `POST …/rotation/records` dengan `rotation_id`.
  5. Kirim `POST …/rotation/commit` dengan `rotation_id`, `public_key`, `key_version`, dan `member_keys`. Family yang punya Secret Key
     juga mengirim `secret_wrapped_private_key`, `secret_kek`, dan `secret_generation` dari `secretWrap` kandidat,
     ditambah `secret_change: true` kalau kandidatnya dari `rotateWithNewSecret`.
  - Satu record saja yang gagal diverifikasi menghentikan rotasi: jangan commit. Record itu baru bisa disegel ulang
    (§7.3) setelah rotasinya kedaluwarsa atau dibatalkan admin, karena selama itu penulisan masih dijawab 423. Setelah commit, semua data family yang masih hidup sudah tersegel ke key baru, jadi key lama tidak
    diperlukan lagi.
- **Family Secret Key** (`encryption.md` §9.2). Rahasia bersama berformat sama dengan Secret Key akun
  (`UangkuSecretKey.generate()`), ditampilkan di Family Kit. Anggota yang memegangnya membuka family key tanpa admin.
  - `deriveSecret(familyId, secretKey, secretGeneration)` → `FamilySecret`: KEK =
    `HKDF-SHA256(ikm = secretKey.formatted, salt = 16 byte id family, info = "uangku-family-secret-v1")`.
  - `sealSecret(key, secret, session, userId)` → `FamilySecretWrap`: `secret_wrapped_private_key` =
    `0x02‖iv‖AES-GCM(KEK, PKCS#8 DER)‖tag` dengan AAD `uangku-fsk-v1|<family>|<key_version>|<secret_generation>`,
    plus `secret_kek` = KEK sebagai envelope v3 ke family key, konteks
    `(family_keys, id family, secret_kek, id family, secret_generation)`. `key_version` terikat lewat family key tujuan
    segelnya. Dipakai untuk `POST /family` (generasi 1) dan
    `PUT /family/{id}/secret` (Secret Key baru, generasi tersimpan + 1).
  - `selfGrant(familyId, keyVersion, publicKey, secretWrap, secret, session, userId, expectedFamilyKeyFingerprint)` →
    `SelfGrantedFamilyKey`:
    membuka wrap dari `GET secret-wrap`, membuktikan `public_key` (`KeyMismatch`), lalu membungkusnya untuk diri
    sendiri (`POST my-key`). Secret Key, generasi, versi, atau family yang salah → `IntegrityCheckFailure`.
    - `expectedFamilyKeyFingerprint` adalah `qr.familyKeyFingerprint`. Kalau `public_key` dari server bukan key itu →
      `UntrustedKey("family_key")` (web: `UNTRUSTED_KEY`) dan tidak ada yang dibuka. Penyebabnya bisa rotasi baru, atau
      server menyajikan key buatan orang yang memegang Secret Key. Penjoin sudah menjadi anggota, jadi jangan join lagi:
      pindai QR baru hanya untuk sidik jarinya lalu ulangi, atau tunggu `member-key` dari admin.
    - `null` hanya untuk penjoin lewat kode 8 karakter, yang tidak punya sidik jari (risiko yang diterima).
  - `openSecret(key, secretKek, secretGeneration, signerKeys)` → `FamilySecret` dari `secret_kek`
    (`GET /family/{id}/secret-wrap`, hanya untuk admin, satu snapshot dengan `secret_generation`), untuk admin yang
    merotasi tanpa mengetik Secret Key. `rotate(…, secret, currentSecretWrappedPrivateKey)` lalu mengisi
    `RotatedFamilyKey.secretWrap` untuk versi baru (generasi tetap). `secretWrap` ikut disimpan bersama kandidat dan
    dikirim di setiap commit; aturan simpan, coba ulang, dan `409` `secret_generation_changed` ada di bagian `rotate`
    di atas.
  - `rotate` memeriksa dulu bahwa `secret` membuka wrap yang sekarang ke private key `current` sendiri.
    `secret_kek` lama sudah gagal dibuka sebagai generasi yang sekarang (`SignatureInvalid`), karena generasi ada di
    konteksnya. Cek ini pertahanan tambahan, dan juga menolak Secret Key lama yang diketik admin. App menyimpan `secret_generation` tertinggi yang pernah ia lihat per
    family dan menolak yang lebih rendah (sama seperti watermark `key_version`).
  - Web: `sealFamilySecret`, `selfGrantFamilyKey`, `rotateFamilyKeyWithSecret(…, FamilySecretInput)`,
    `rotateFamilyKeyWithNewSecret(…, currentSecretGeneration)`, `resealFamilySecret(…, FamilySecretInput)`.
- **Undangan berbasis waktu** (`family/FamilyInvites`, `encryption.md` §9.3), identik dengan PHP `InviteTotp`.
  - `create(familyName, inviterName, familySecretKey?, familyKey)` → `FamilyInvitation`: id UUID v4, `invite_secret` dan `K_q`
    acak; `totp_seed` / `K_p` = HKDF (`uangku-invite-totp-v1` / `uangku-invite-preview-v1`, salt kosong);
    `sealed_preview` = SealedData(`K_p`, `{"family","inviter"}`, AAD `uangku-invite-v1|preview|<id>`);
    `sealed_secret` = SealedData(`K_q`, Secret Key, AAD `uangku-invite-v1|secret|<id>`). `POST /family/{id}/invite`
    mengirim `id`, `totpSeedBase64`, `unsealKeyBase64`, `sealedPreview`.
  - `code(invitation, epochSeconds)`: 8 karakter Crockford dari HMAC-SHA256(seed, step 8 byte BE), offset
    `last & 0x0f`, step 30 detik. `normalizeCode` (I/L → 1, O → 0, buang spasi dan `-`).
  - `qrFrame(invitation, epochSeconds)` → JSON
    `{"type":"uangku-invite-v1","id","code","preview_key","sealed_secret","family_key"}`
    (`sealed_secret` tidak ada kalau family tanpa Secret Key). `family_key` = base64(SHA-256(SPKI DER `public_key`
    family)) dari family key yang sedang terbuka di perangkat pengundang. Seed dan `K_q` tidak pernah masuk QR.
  - Penjoin: `parseQrFrame` → `openPreview(qr, sealed_preview)` → join `{invitation_id, code}`. `parseQrFrame`
    menolak `sealed_secret` yang strukturnya rusak atau panjangnya bukan satu Secret Key (`InvalidCiphertextFormat`), juga
    `sealed_secret` tanpa `family_key` 32 byte, sebelum join menghabiskan undangan. Setelah join:
    - QR membawa `sealed_secret` (`qr.sealedSecret != null`, web: `hasSecretKey`): `openSecret(qr, unseal_key)` →
      `UangkuSecretKey` → `deriveSecret` + `selfGrant(…, qr.familyKeyFingerprint)`.
    - QR tanpa `sealed_secret`: jangan panggil `openSecret` (`IllegalArgumentException`). Kalau respons join berisi
      `has_secret_key: true`, anggota mengetik Secret Key lalu `deriveSecret` + `selfGrant`. Kalau `false`, anggota
      menunggu admin memberikan family key (`grant`).
  - Web: `createFamilyInvite`, `familyInviteCode`, `familyInviteQrFrame`, `parseFamilyInviteQr`,
    `openFamilyInvitePreview`, `openFamilyInviteSecret`, `normalizeFamilyInviteCode`.
- **Vektor silang §9.2–§9.3**: `support/FamilyVectors.kt` berisi nilai dari referensi PHP (`familySecretKek`,
  `familySecretWrapAad`, wrap RSA-4096 buatan PHP, `InviteTotp` seed/K_p/AAD/kode/normalisasi, preview dan secret
  tersegel). `FamilyVectorTest` mengujinya di Android host dan JS; `FamilyInviteTest` juga memakai vektor SHA-256
  RFC 6238 seperti `FamilyInviteTotpTest` di BE.
- **Nama anggota** (`encryption.md` §9.4): `display_name` adalah envelope v3 yang ditulis anggota itu sendiri ke family
  key, konteks `FamilyKeyring.displayNameContext(familyId, memberId, display_name_revision)` =
  `(family_members, user id anggota, display_name, id family, revision)`. Dikirim lewat `PUT /family/{id}/profile`
  dan disegel ulang oleh rotasi (setelahnya `kid` adalah admin yang merotasi).
  - `openDisplayName(key, memberId, revision, envelope, adminIds, signerKeys)` → `String?`. Nama hanya diterima kalau
    `kid`-nya anggota itu sendiri atau ada di `adminIds` (admin family **saat ini**). Penanda tangan lain, atau teks
    kosong → `null`: tampilkan seperti anggota tanpa nama. Penanda tangan yang berwenang tapi tanda tangannya gagal →
    `SignatureInvalid`.
  - `rekeyDisplayName(from, to, memberId, revision, envelope, adminIds, writerSignKeys, session, userId)` untuk rotasi.
    Nama yang ditolak disegel sebagai teks kosong untuk revisi berikutnya, jadi rotasi tetap jalan. `SignatureInvalid`
    tetap menghentikan rotasi.
  - `adminIds` berasal dari daftar anggota server, jadi cek ini mempersempit celah server yang dibobol, bukan menutupnya.
  - Kalau `kid` nama sendiri bukan diri sendiri dan penanda tangannya masih admin, app menyegel ulang nama itu lewat
    `PUT …/profile`. Kalau sudah bukan admin, app meminta anggota mengisi namanya lagi.
  - Web: segel dengan `sealEnvelope` dan `EnvelopeContextInput("family_members", …)`, buka dengan `openFamilyMemberName`,
    rotasi dengan `rekeyFamilyMemberName`. `openFamilyEnvelope`, `resealFamilyEnvelope`, dan `rekeyFamilyEnvelope`
    menolak `family_members` (`INVALID_ARGUMENT`) supaya cek itu tidak terlewat.
- Data family (nama family, wallet family dan transaksinya) memakai `HybridEnvelopeCryptor`: segel ke
  `FamilyKey.publicKeyBase64` dan buka dengan `FamilyKey.privateKeyPem`. `FamilyKey.destroy()` dipanggil saat
  logout atau keluar dari family.

## DI

```kotlin
startKoin {
    androidContext(app)                 // Android: SecureStorage resolve Context dari graph
    modules(secureStorageModule, cryptoModule)
}
```

Koin (`api`) + `cryptoModule` + `expect val secureStorageModule` tinggal di source set antara
**`mobileMain`** (`androidMain`/`iosMain` → `mobileMain` → `commonMain`, dideklarasikan lewat hierarchy
template). Package & import tidak berubah, dan artefak Android/iOS tetap membawa Koin sebagai `api`.
`commonMain` sendiri **tidak boleh** mengimpor Koin — supaya target JS tidak menarik `koin-compose*`.

## Web (Kotlin/JS)

Target `js(IR)` (ES module + `.d.mts`) dari kode `commonMain` yang **sama** dengan mobile, di atas
WebCrypto browser. Bukan wasmJs: `@JsExport` di wasmJs tidak bisa mengekspor class.

**Build & pasang lokal:**

```bash
./gradlew :libs:core_crypto:jsBrowserProductionLibraryDistribution
# hasil: libs/core_crypto/build/dist/js/productionLibrary/
#        package.json (@uangku/core-crypto, 0.0.1-snapshot.0), uangku-core-crypto.mjs, .d.mts
cd libs/core_crypto/build/dist/js/productionLibrary && npm pack   # → uangku-core-crypto-0.0.1-snapshot.0.tgz
```

Di FE: `npm install /path/ke/uangku-core-crypto-0.0.1-snapshot.0.tgz` (atau `"file:..."` ke folder
`productionLibrary`). Versi npm diturunkan dari `VERSION_NAME` (`-SNAPSHOT` → `-snapshot.0`), atau
di-override dengan `-PNPM_VERSION=<versi>`. Ukuran
setelah di-bundle (webpack production): ±414 KiB min, **±115 KiB min+gzip** — sebagian besar stdlib
Kotlin + kotlinx-serialization + coroutines; kode crypto-nya sendiri kecil.

**Publish ke npmjs** — workflow [`publish-core-crypto.yml`](../.github/workflows/publish-core-crypto.yml),
auth lewat npm Trusted Publishing (OIDC), tanpa token:

| Jenis    | Pemicu                                         | Versi                                  | dist-tag   |
|----------|------------------------------------------------|----------------------------------------|------------|
| Snapshot | push ke `dev` yang menyentuh `libs/core_crypto` | `<VERSION_NAME tanpa -SNAPSHOT>-snapshot.<run>.<attempt>` | `snapshot` |
| Release  | push tag `core-crypto-v<x.y.z>`                 | `x.y.z`                                | `latest`   |

FE memasang snapshot dengan `npm i @uangku/core-crypto@snapshot`, rilis dengan `npm i @uangku/core-crypto`.
Versi yang sudah dipublish tidak bisa dipakai ulang, jadi naikkan versi sebelum membuat tag rilis.

Setup sekali di npmjs.com (Trusted Publisher hanya bisa diatur untuk paket yang sudah ada):

1. Publish pertama manual: `npm login`, build seperti di atas, lalu dari folder `productionLibrary`
   jalankan `npm publish --access public --tag snapshot`.
2. Halaman paket → **Settings** → **Trusted Publisher** → **GitHub Actions**: organization `uangkuid`,
   repository `Uangku-Mobile-Core-Lib`, workflow filename `publish-core-crypto.yml`, centang
   **npm publish** di Allowed actions (default-nya hanya staged publish).
3. Jalankan workflow dalam **2 hari** (konfigurasi kedaluwarsa kalau belum pernah dipakai).
4. Opsional: **Settings → Publishing access** → "Require two-factor authentication and disallow tokens".

`repository.url` di `package.json` harus persis repo GitHub ini, kalau tidak publish OIDC ditolak; nilainya
diambil dari `POM_URL`.

**Pemakaian TypeScript:**

```ts
import { UangkuCrypto, UangkuCryptoError, EnvelopeContextInput } from "@uangku/core-crypto";

const crypto = new UangkuCrypto();

// Register — secretKey null = generate baru; tampilkan reg.secretKey ke user SEKALI
const reg = await crypto.prepareRegistration(password, null, crypto.defaultKdfIterations);
// POST /auth/register { salt: reg.saltBase64, iterations: reg.iterations, auth_key: reg.authKey,
//                       public_key: reg.publicKeyBase64, wrapped_private_key: reg.wrappedPrivateKeyBase64,
//                       sign_public_key: reg.signPublicKeyBase64,
//                       wrapped_sign_private_key: reg.wrappedSignPrivateKeyBase64 }

// Login
const { saltBase64, iterations } = await api.authSalt(email);   // iterations < 600000 → WEAK_KDF_PARAMETERS
const start = await crypto.prepareLogin(password, secretKey, saltBase64, iterations);
const res = await api.login(email, start.authKey);
try {
  // preparation habis-pakai; kedua public key dicek terhadap private key-nya (KEY_MISMATCH kalau ditukar server)
  const session = await crypto.completeLogin(start.preparation,
    res.wrapped_private_key, res.public_key, res.wrapped_sign_private_key, res.sign_public_key);

  // Tulis: id record dibuat klien, revision 1 saat create
  const walletId = globalThis.crypto.randomUUID();   // UUID v4 lowercase
  const ctx = new EnvelopeContextInput("wallets", walletId, "amount", walletId, 1);
  const amountJson = await crypto.sealEnvelope(session, userId, session.publicKeyBase64, ctx, "150000");
  // POST /wallet { id: walletId, name: …, amount: amountJson }

  // Baca: konteks dihitung sendiri, sign key penulis dari pin lokal (bukan dari respons ini)
  const writer = await crypto.envelopeSigner(wallet.amount);
  const amount = await crypto.openEnvelope(session, wallet.amount,
    new EnvelopeContextInput("wallets", wallet.id, "amount", wallet.id, wallet.revision), pinnedSignKey(writer));

  session.destroy();   // logout
} catch (e) {
  if (e instanceof UangkuCryptoError && e.code === "INTEGRITY_CHECK_FAILURE") { /* password/secret key salah */ }
  if (e instanceof UangkuCryptoError && e.code === "SIGNATURE_INVALID") { /* dipalsukan, dipindah, atau revisi salah */ }
}
```

- Semua method → `Promise`. Biner lewat string base64; `SecretBytes`/`ByteArray` tidak diekspor.
- `UnlockedSession` & `LoginPreparation` = **handle opaque** (hanya `destroy()` / `isDestroyed`).
  `completeLogin` selalu menghancurkan `LoginPreparation` (sukses maupun gagal); handle yang sudah
  di-destroy ditolak dengan `code = "SESSION_DESTROYED"`. `changeCredentials` mengembalikan session
  baru — destroy session lama setelah server menerima perubahan.
- Error: reject dengan `UangkuCryptoError` (subclass `Error`) ber-`code`: `INTEGRITY_CHECK_FAILURE`,
  `UNSUPPORTED_VERSION`, `INVALID_CIPHERTEXT_FORMAT`, `INVALID_SECRET_KEY_FORMAT`, `ENCRYPTION_FAILURE`,
  `DECRYPTION_FAILURE`, `KEY_GENERATION_FAILURE`, `KEY_DERIVATION_FAILURE`, `NOT_AVAILABLE`,
  `KEY_MISMATCH`, `WEAK_KDF_PARAMETERS`, `UNTRUSTED_KEY`, `SIGNATURE_INVALID`, `INVALID_ENVELOPE_CONTEXT`,
  `SESSION_DESTROYED`, `INVALID_ARGUMENT`, `UNKNOWN`. Pesan tidak memuat password/kunci/plaintext;
  `cause` sengaja tidak dilampirkan.
- Unlock dengan PIN: `sealPinUnlock(session, pin, secret)` → blob, setelah `POST /auth/pin/devices`;
  `openPinUnlock(blob, pin, secret, wrappedPrivateKey, publicKey, wrappedSignPrivateKey, signPublicKey)` →
  `UnlockedSession`, dengan respons `POST /auth/pin/devices/{id}/unlock`. `INTEGRITY_CHECK_FAILURE` atau
  `INVALID_CIPHERTEXT_FORMAT` → hapus blob, minta password. Blob hanya tersegel dengan PIN dan `secret`; sebelum
  menyimpannya, **app** membungkusnya lagi dengan device key non-extractable miliknya sendiri.
- Passkey: `passkeyPrfInput` (`Uint8Array` untuk `prf.eval.first`); `sealPasskeyUnlock(session, prfOutput)` →
  `{ wrappedPrivateKeyBase64, wrappedSignPrivateKeyBase64 }`; `openPasskeyUnlock(prfOutput, wrappedPrivateKey, publicKey,
  wrappedSignPrivateKey, signPublicKey)` → `UnlockedSession`. `prfOutput` disalin lalu dinolkan saat fungsi dipanggil,
  sebelum promise selesai. `navigator.credentials` dipanggil **app**, bukan library.
- `session.canSealPin`: `false` untuk session hasil passkey (`sealPinUnlock` → `INVALID_ARGUMENT`) dan yang sudah di-destroy.
- `keyFingerprint(publicKeyBase64, signPublicKeyBase64)` → `{ safetyNumber, qrPayload }` untuk verifikasi
  key orang lain. Web tidak punya pin store aman; app menyimpan hasil verifikasinya sendiri.
- Envelope: `sealEnvelope(session, userId, recipientPublicKey, context, plaintext)`,
  `openEnvelope(session, json, context, signerPublicKey)`, `envelopeSigner(json)` → `kid`.
- Family (§ Family key di atas). Handle `FamilyKey` (`familyId`, `keyVersion`, `publicKeyBase64` yang sudah
  terverifikasi, `destroy()`):
  - `createFamilyKey(session, userId, familyId)` → `{ publicKeyBase64, keyVersion, wrappedPrivateKey, familyKey }`,
    dipakai untuk `POST /family`. Nama family disegel lewat `sealEnvelope(session, userId, familyKey.publicKeyBase64, …)`.
  - `openFamilyKey(session, userId, familyId, keyVersion, familyPublicKey, wrappedPrivateKey, granterSignKeys[])`
    → `FamilyKey`, untuk `my-key`. Bisa reject `SIGNATURE_INVALID` atau `KEY_MISMATCH`.
  - `grantFamilyKey(session, userId, familyKey, new FamilyMemberInput(userId, publicKey, signPublicKey,
    verifiedSafetyNumber))` → `{ userId, wrappedPrivateKey, recipientPublicKeyBase64 }`, untuk `member-key`.
    Safety number yang tidak ada atau tidak cocok → `UNTRUSTED_KEY`.
  - `rotateFamilyKey(session, userId, current, members[])` → `{ publicKeyBase64, keyVersion, memberKeys[], familyKey }`,
    untuk commit rotasi. `members` adalah anggota lain, tanpa diri sendiri.
  - `rekeyFamilyEnvelope(session, userId, from, to, json, context, writerSignKeys[], newContext)` memindahkan satu
    record ke key kandidat saat rotasi; `rekeyFamilyMemberName` untuk record `family_members`.
  - `openFamilyEnvelope(familyKey, json, context, signerPublicKey)` dan
    `resealFamilyEnvelope(session, userId, familyKey, json, context, retainedKeys[], newContext)` untuk data family.
- Facade membangun graf sendiri (tanpa Koin): `DefaultAccountCrypto(...)` + `HybridEnvelopeCryptor(rsa, aes)`
  (signer default `EcdsaSigner()`) + `FamilyKeyring(rsa, envelope)`.

**Batasan zeroization (jujur).** `destroy()` menolkan `ByteArray` Kotlin (unlockKey, PEM private key).
Yang **tidak** bisa dijamin terhapus: string password & Secret Key (immutable, dikelola GC — baik milik
pemanggil maupun salinan internal), buffer yang dibuat WebCrypto saat import key, dan string Secret
Key di `RegistrationResult`. Tab browser adalah wadah kunci yang lebih lemah dari Keystore/Keychain;
pendekkan umur session.

**Session web (Phase 1, ala 1Password).** `SecureStorage` web belum ada, dan `secureStorageModule`
tidak tersedia di JS. Private key **tidak pernah** disimpan di browser, dan `unlockKey` hanya disimpan
tersegel oleh `sealPinUnlock` (PIN + `secret` server), yang lalu dibungkus lagi oleh FE dengan device key
non-extractable miliknya; library tidak mengelola device key itu. FE menyimpan **Secret Key** (opsi
"ingat di perangkat ini"; mode perangkat publik = tidak disimpan), lalu meminta password, atau PIN bila
perangkat terdaftar, setiap reload. Ini sesuai tujuan 2SKD: Secret Key melindungi dari kebocoran
server, bukan dari perangkat yang disusupi. Persistensi session ala Proton (`ClientKey` di server)
ditunda ke phase berikutnya.

### Cache lokal terenkripsi

Untuk pencarian transaksi tanpa membuka ulang envelope setiap kali. Hanya dipakai di perangkat dan
**bukan kontrak backend**. Container `SealedData` yang sudah ada dipakai ulang, tanpa format baru.

```
cacheKey = random(32)                                                       // per akun per perangkat
wrapKey  = HKDF-SHA256(ikm=signPrivateKeyDer, salt=null, info="uangku-local-cache-wrap-v2", 32)
wrapped  = SealedData(AES-GCM(wrapKey, cacheKey))                           // disimpan (IndexedDB)
chunk    = SealedData(AES-GCM(cacheKey, utf8(json)))                        // disimpan per potongan
```

- **Kenapa dari private key signing:** nilainya sama untuk session password, PIN, maupun passkey (session passkey tidak
  punya `unlockKey`). `v1` memakai `unlockKey`; cache dari versi itu gagal dengan `INTEGRITY_CHECK_FAILURE`: hapus, lalu
  isi ulang dari server.
- **Kenapa perlu:** di Node 24, `openEnvelope` ≈ **4 ms per field** (RSA-OAEP-4096 + import PEM
  setiap kali), sedangkan `openCacheChunk` untuk 500 baris (≈45 KiB JSON) ≈ **2,3 ms**. Contoh
  10.000 transaksi × 3 field terenkripsi: ≈ 2 menit lewat envelope, ≈ 0,05 detik lewat cache.
  Angka ini diukur sekali di mesin dev, bukan benchmark resmi.
- **Facade:** `createCacheKey(session)` → `{ wrappedCacheKeyBase64, cacheKey }`,
  `openCacheKey(session, wrapped)`, `rewrapCacheKey(cacheKey, newSession)`,
  `sealCacheChunk(cacheKey, json)` / `openCacheChunk(cacheKey, sealed)`. `CacheKey` adalah handle
  opaque. Akun atau session yang salah, maupun chunk yang diubah, menghasilkan
  `INTEGRITY_CHECK_FAILURE`. Handle yang sudah di-destroy menghasilkan `SESSION_DESTROYED`.
- **Siklus hidup:**
  - `changeCredentials`: tidak perlu apa-apa, wrapped lama tetap terbuka. `rewrapCacheKey` masih ada, tapi opsional.
  - `resetCredentials`: hapus seluruh cache.
  - "Kunci": destroy handle, cache tetap disimpan.
  - "Keluar dari perangkat ini": hapus Secret Key + cache, lalu destroy handle.
- **Tanpa AAD:** taruh `chunkId` + `userId` di dalam JSON chunk dan cocokkan setelah dibuka, supaya
  chunk tidak bisa ditukar di disk.
- **Pencarian** dilakukan di memori setelah chunk dibuka. Jangan pernah menyimpan indeks plaintext
  di disk. Minta `navigator.storage.persist()`; kalaupun browser tetap menghapus cache, isinya bisa
  diisi ulang dari server.
- **Mobile:** `LocalCacheKeyring` ada di `commonMain` supaya Android/iOS bisa memakai derivasi yang
  sama untuk kunci SQLCipher (raw key 32 byte, bukan passphrase). Saat ini belum dipakai mobile dan
  tidak terdaftar di `cryptoModule`.

**Catatan build:** `cryptography-kotlin` 0.6.0 dibuild dengan Kotlin 2.3.20 dan menaikkan
`kotlin-stdlib` JS ke 2.3.20, sedangkan compiler repo 2.3.0 — linker JS IR crash (`List is empty`).
`build.gradle.kts` mem-pin stdlib/dom-api-compat/kotlin-test di konfigurasi `js*` ke versi compiler.
Hapus pin itu begitu `kotlin` di catalog ≥ 2.3.20. Target JS juga menambah publikasi Maven
`core-crypto-js` pada publish berikutnya.

## Test & verifikasi

`commonTest` jalan di Android host, iOS simulator, DAN Node (`runTest`, bukan `runBlocking`).

```bash
./gradlew :libs:core_crypto:testAndroidHostTest       # JCA
./gradlew :libs:core_crypto:iosSimulatorArm64Test     # CryptoKit + CommonCrypto (butuh iOS runtime)
./gradlew :libs:core_crypto:jsNodeTest                # WebCrypto (Node ≥ 20), + test facade di jsTest
./gradlew :libs:core_crypto:allTests
```

`jsBrowserTest` butuh Chrome (Karma, `CHROME_BIN`); opsional.

Fixture `KdfVectors.kt` (di-generate dari `php artisan uangku:kdf-vectors`) mengunci byte-identity Set A–G:
`unlockKey`/`authKey` @600k, konvergensi NFC/NFD, `salt=null`==`salt=""`, buka container/PEM/envelope
buatan PHP. Gate ini = penutup kelas bug "Blocker #1" (derivasi klien ≠ server).

Set F (`EnvelopeV3VectorTest`): AAD kanonik dan konteks yang ditolak sama dengan PHP, layout pesan yang
ditandatangani, tanda tangan PHP lolos verifikasi di sini (dan sebaliknya), `wrapped_sign_private_key` PHP
terbuka dengan HKDF yang sama, dan tujuh envelope rusak (revisi mundur, record/field lain, `kid` lain, bit
`ct`/`ek`/`sig` dibalik) ditolak. `ek` Set F hanya byte pengisi (PHP tak punya OAEP-SHA256), jadi langkah RSA
diuji round-trip di `HybridEnvelopeTest` saja.

Set G (`PasskeyUnlockTest`, dan lewat facade di `UangkuCryptoTest`): `prfInput`, kedua wrap key, dan kedua wrap buatan PHP
terbuka menjadi private key yang sama.

> **Status iOS:** kode compile+link di Kotlin/Native; eksekusi test iOS-simulator menunggu iOS runtime
> terinstall. `KeychainSecureStorage` memanggil Keychain asli (bukan lagi HashMap) tapi perilaku
> on-device belum diverifikasi runtime — lihat `vector-report.md`.
