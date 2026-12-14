# Dokumentasi Teknis Sistem
**ZISWAF Digital Amanah — Sistem Informasi Manajemen ZISWAF Berbasis Privacy-First**

---

## 1. Gambaran Arsitektur & Batas Kepercayaan (Trust Boundary)

Sistem dibagi ke dalam tiga lapisan terpisah sesuai `NFR-12`:

1. **Lapisan Klien / Peramban (`public/`):**
   - Menangani antarmuka pengguna 4 peran dan 15 dialog interaktif.
   - Menjalankan operasi kriptografi melalui **Web Crypto API (`window.crypto.subtle`)**.
   - Menyimpan pasangan kunci perangkat `RSA-OAEP-2048` di penyimpanan lokal peramban; *private key* diimpor sebagai objek `CryptoKey` dengan `extractable: false` di memori runtime dan **tidak pernah dikirim melalui jaringan**.
2. **Lapisan Aplikasi / Backend REST API (`server/`):**
   - Menangani autentikasi sesi (`scrypt` + *timing-safe verification*), middleware otorisasi **RBAC**, validasi transaksi ZISWAF, *Consent Manager*, *Relay Ciphertext*, serta pencatatan audit metadata.
   - Menolak setiap payload yang mengirimkan *private key* (`NFR-02`) atau *plaintext* atribut identitas pada endpoint profil/persetujuan (`TC-08`).
   - Memasang header keamanan HTTP (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`) untuk mitigasi XSS.
3. **Lapisan Basis Data (`database/schema.sql` — PostgreSQL 16 di Docker):**
   - Memisahkan penyimpanan akun (`users`), identitas terenkripsi (`personal_info`), dan transaksi ZISWAF (`transactions`) menggunakan UUID internal dan `account_code` pseudonim (`MZ-024`).

---

## 2. Spesifikasi Kriptografi Zero-Knowledge

| Komponen | Algoritma / Parameter | Keterangan Implementasi |
| :--- | :--- | :--- |
| **Enkripsi Payload Identitas** | `AES-256-GCM` | Kunci sesi acak 256-bit per operasi simpan/persetujuan. |
| **Nonce / IV** | 96-bit (12 byte) `crypto.getRandomValues` | Unik untuk setiap operasi enkripsi `AES-GCM`. |
| **Authentication Tag** | 128-bit (16 byte) | Memastikan integritas & keaslian *ciphertext* saat dekripsi. |
| **Pembungkus Kunci Sesi** | `RSA-OAEP` (2048-bit, `SHA-256`) | Membungkus (*wrap*) kunci sesi `AES-256` untuk kunci publik pemilik atau kunci publik Admin Verifikasi. |
| **Password Hashing** | `scrypt` + 16-byte *random salt* | Diverifikasi dengan `crypto.timingSafeEqual` (`NFR-04`). |

---

## 3. Skema Basis Data PostgreSQL (`database/schema.sql`)

| No | Nama Tabel | Primary Key | Fungsi & Strategi Privasi |
| :--- | :--- | :--- | :--- |
| 1 | `roles` | `role_id` | Definisi 4 peran RBAC (`MUZAKKI`, `ADMIN_KEUANGAN`, `ADMIN_VERIFIKASI`, `AUDITOR_SYARIAH`). |
| 2 | `users` | `user_id` (UUID) | Kredensial akun (`password_hash`), `account_code` pseudonim, `masked_email`, dan `public_key` RSA-OAEP. |
| 3 | `personal_info` | `info_id` (UUID) | Menyimpan `encrypted_payload`, `nonce`, `auth_tag`, `encrypted_session_key`, `key_version`. Tanpa *plaintext*. |
| 4 | `transactions` | `trx_id` (UUID) | Catatan ZISWAF (`Zakat`, `Infak`, `Sedekah`, `Wakaf`) bereferensi `user_id` & `account_code`. Tanpa nama/telepon/NIK. |
| 5 | `access_requests` | `request_id` (UUID) | Permintaan akses atribut spesifik oleh Admin Verifikasi beserta kolom *relay ciphertext* sementara dan `expires_at`. |
| 6 | `data_consent` | `consent_id` (UUID) | Bukti keputusan persetujuan eksplisit Muzakki, cakupan atribut, waktu pemberian (`granted_at`), dan pencabutan (`revoked_at`). |
| 7 | `access_logs` | `log_id` (UUID) | Log audit metadata (`event_code`, `actor_role`, `object_ref`, `action`, `decision`, `result_code`). Dijaga oleh filter anti-PII. |
| 8 | `data_requests` | `data_request_id` (UUID) | Permintaan ekspor (`EXPORT`) dan penghapusan (`DELETE`) beserta catatan kebijakan siklus retensi backup (`retention_note`). |
| 9 | `sessions` | `token` | Token sesi aktif berbasis Bearer dengan waktu kedaluwarsa (`expires_at`). |

---

## 4. Referensi Endpoint REST API

Seluruh endpoint terlindungi memeriksa header `Authorization: Bearer <token>` dan divalidasi oleh middleware RBAC (`server/middleware/rbac.js`).

| Method | Endpoint | Peran yang Diizinkan | Deskripsi & Kode FR |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/register` | Publik (Muzakki) | Registrasi akun Muzakki baru beserta kunci publik & paket profil terenkripsi (`FR-01`). |
| `POST` | `/api/auth/login` | Publik | Validasi kredensial surel/sandi atau login akun demo peran (`FR-01`, `FR-02`). |
| `POST` | `/api/auth/logout` | Terautentikasi | Menghapus sesi aktif dari tabel `sessions`. |
| `GET` | `/api/auth/me` | Terautentikasi | Mengambil metadata sesi dan peran pengguna aktif (`FR-03`). |
| `PUT` | `/api/users/public-key` | `MUZAKKI`, `ADMIN_VERIFIKASI` | Mendaftarkan *public key* `RSA-OAEP` perangkat klien (menolak *private key*, `NFR-02`). |
| `GET` | `/api/users/verifier-public-key` | `MUZAKKI` | Mengambil *public key* Admin Verifikasi untuk re-enkripsi atribut saat menyetujui akses. |
| `GET` | `/api/profile/encrypted` | `MUZAKKI` | Mengambil paket *ciphertext* `personal_info` milik Muzakki sendiri (`FR-05`, `FR-10`). |
| `PUT` | `/api/profile/encrypted` | `MUZAKKI` | Memperbarui paket *ciphertext* profil (menolak field *plaintext*, `FR-11`, `FR-12`, `TC-08`). |
| `GET` | `/api/transactions` | `MUZAKKI`, `ADMIN_KEUANGAN` | Muzakki: daftar transaksi sendiri. Admin Keuangan: daftar pseudonim & agregat (`FR-08`, `FR-09`, `FR-19`, `FR-23`). |
| `POST` | `/api/transactions` | `ADMIN_KEUANGAN` | Mencatat transaksi ZISWAF baru dengan validasi kategori & nominal positif (`FR-06`, `FR-07`, `TC-12`). |
| `PATCH` | `/api/transactions/:code` | `ADMIN_KEUANGAN` | Memperbarui nominal/kategori atau menandai transaksi *Perlu ditinjau*. |
| `GET` | `/api/muzakki/masked` | `ADMIN_VERIFIKASI` | Mengambil daftar kode akun Muzakki tersamarkan (`m••••••@contoh.id`). |
| `GET` | `/api/access-requests` | `MUZAKKI`, `ADMIN_VERIFIKASI`, `AUDITOR_SYARIAH` | Mengambil daftar permintaan akses & status masa berlakunya. |
| `POST` | `/api/access-requests` | `ADMIN_VERIFIKASI` | Mengajukan permintaan akses 1 atribut spesifik dengan tujuan wajib & batas waktu (`FR-13`, `TC-04`). |
| `POST` | `/api/access-requests/:code/decide` | `MUZAKKI` | Menyetujui (melampirkan *relayed ciphertext*) atau menolak permintaan akses (`FR-14`, `TC-05`, `TC-06`). |
| `POST` | `/api/access-requests/:code/revoke` | `MUZAKKI` | Mencabut izin aktif dan menghapus *relayed ciphertext* (`FR-15`, `TC-07`). |
| `GET` | `/api/access-requests/:code/attribute` | `ADMIN_VERIFIKASI` | Meneruskan *relayed ciphertext* hanya jika izin berstatus `Disetujui` & belum kedaluwarsa (`FR-16`, `TC-06`, `TC-07`). |
| `GET` | `/api/privacy/status` | `MUZAKKI` | Mengambil status permintaan ekspor & penghapusan data pribadi. |
| `POST` | `/api/privacy/export` | `MUZAKKI` | Menyiapkan paket ekspor terenkripsi milik pemohon sendiri & mencatat audit (`FR-20`, `TC-10`). |
| `POST` | `/api/privacy/delete-request` | `MUZAKKI` | Mengajukan penghapusan data, mencabut izin aktif, & mencatat siklus retensi backup 30 hari (`FR-21`, `FR-22`, `TC-11`). |
| `GET` | `/api/audit/overview` | `AUDITOR_SYARIAH` | Mengambil ringkasan audit, log metadata `access_logs`, riwayat akses, dan 3 indikator kepatuhan (`FR-17`, `FR-18`, `TC-09`). |
| `GET` | `/api/crypto/inspect` | Publik (Demo) | Menampilkan status engine PostgreSQL & pratinjau *ciphertext* untuk Panel Inspeksi Kriptografi. |
| `POST` | `/api/demo/reset` | Publik (Demo) | Mengembalikan seluruh tabel simulasi ke kondisi awal. |

---

## 5. Cakupan Pengujian Otomatis (`npm test` — `tests/acceptance.test.js`)

Jalankan `npm test` untuk mengeksekusi ke-12 skenario pengujian penerimaan secara otomatis:

- **`TC-01`**: Validasi login berhasil & penolakan kredensial tidak valid tanpa kebocoran informasi sensitif.
- **`TC-02`**: Penolakan akses endpoint lintas peran (`403 Forbidden`) & pencatatan otomatis pada `access_logs`.
- **`TC-03`**: Pemeriksaan laporan Admin Keuangan (`Rp 125.500.000`) bebas dari *plaintext* nama, surel, dan nomor telepon Muzakki.
- **`TC-04`**: Validasi kewajiban pengisian tujuan & atribut spesifik pada permintaan Admin Verifikasi.
- **`TC-05`**: Penolakan permintaan akses oleh Muzakki mengunci atribut dari Admin Verifikasi.
- **`TC-06`**: Persetujuan terbatas meneruskan *relayed ciphertext* hanya untuk atribut yang disetujui.
- **`TC-07`**: Pencabutan persetujuan (`Dicabut`) maupun izin `Kedaluwarsa` (`AKS-019`) menolak permintaan buka atribut berikutnya.
- **`TC-08`**: Penolakan penyimpanan atribut *plaintext* pada `/api/profile/encrypted` dan verifikasi penyimpanan *ciphertext*.
- **`TC-09`**: Verifikasi `access_logs` memuat metadata lengkap dan bebas dari *plaintext* identitas pribadi.
- **`TC-10`**: Pembatasan fitur ekspor data hanya untuk pemilik akun Muzakki yang terautentikasi.
- **`TC-11`**: Pengajuan penghapusan data menonaktifkan izin akses aktif dan menampilkan catatan retensi backup secara jujur.
- **`TC-12`**: Validasi penolakan nominal transaksi negatif/nol dan kategori ZISWAF kosong.

### Pengujian Regresi Keamanan & Kepatuhan QA (`QA-SEC-01` s.d. `QA-CFG-01`)

Selain 12 skenario proposal, `npm test` juga memverifikasi seluruh 12 perbaikan hasil audit QA:
- **`QA-SEC-01`**: Endpoint `/api/demo/reset` wajib mode pengembangan (`ENABLE_DEMO_MODE=true`) + sesi autentikasi petugas berwenang (`401`/`403` jika tidak berhak) + dicatat ke `access_logs`.
- **`QA-SEC-02`**: Endpoint `/api/crypto/inspect` wajib autentikasi RBAC (`MUZAKKI` cakupan akun sendiri & `AUDITOR_SYARIAH`; menolak anonim `401` dan peran lain `403`).
- **`QA-AUTH-01`**: Login mode demo tanpa kata sandi (`demoRole`) dinonaktifkan secara bawaan (`403 Forbidden`).
- **`QA-AUTH-02`**: Pemeriksaan `account_status === 'ACTIVE'` saat login maupun validasi setiap sesi berjalan, disertai endpoint administratif `PATCH /api/users/:code/status` (`FR-25`).
- **`QA-AUTH-03`**: Pembatasan percobaan login gagal berulang (*brute-force rate limiting*) per IP & akun dengan respons `429 Too Many Requests` dan header `Retry-After`.
- **`QA-SEC-03`**: Penyimpanan kunci privat RSA-OAEP menggunakan objek `CryptoKey` *non-extractable* (`extractable: false`) langsung di **IndexedDB** (tanpa `localStorage` dan tanpa ekspor JWK kunci privat).
- **`QA-AUD-01`**: Penghapusan bypass `silentBootstrap` dari sisi klien sehingga pencatatan audit dikendalikan 100% oleh server.
- **`QA-AUD-02`**: Pemindai DLP rekursif pada `auditService.js` (whitelist properti, normalisasi variasi nama kolom PII, serta deteksi regex alamat surel, nomor telepon, NIK/rekening 12–16 digit, dan token/hash rahasia).
- **`QA-DB-01`**: Batasan `UNIQUE (request_id)` pada tabel `data_consent` untuk menjamin relasi 1:1 antara permintaan akses dan persetujuan.
- **`QA-DB-02`**: Eksekusi transaksi database atomik (`BEGIN` / `COMMIT` / `ROLLBACK`) pada seluruh proses multi-tabel (keputusan, pencabutan, kedaluwarsa, penghapusan, dan registrasi).
- **`QA-DB-03`**: Sinkronisasi otomatis status tabel `data_consent` pada proses kedaluwarsa izin maupun pencabutan akses massal saat penghapusan data.
- **`QA-CFG-01`**: Penghapusan seluruh nilai bawaan password database dari kode sumber (`server/config.js` & `docker-compose.yml`), mewajibkan konfigurasi rahasia melalui `.env`.
- **`QA-DB-04`**: Pemisahan akun pemilik skema (`POSTGRES_USER`) dan akun runtime aplikasi terbatas (`APP_DB_USER=ziswaf_app` dengan `NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`, tanpa hak DDL `CREATE ON SCHEMA public`), disertai pemeriksaan `pg_roles` saat *runtime* yang menolak koneksi apabila `rolsuper` atau `rolbypassrls` bernilai `true`.
