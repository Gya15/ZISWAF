# ZISWAF Digital Amanah — Sistem Informasi Manajemen ZISWAF Berbasis Privacy-First

Purwarupa **Sistem Informasi Manajemen Zakat, Infak, Sedekah, dan Wakaf (ZISWAF)** yang menerapkan pendekatan **Privacy by Design**, **Zero-Knowledge Client-Side Cryptography**, **Role-Based Access Control (RBAC)**, **PostgreSQL (Docker)**, dan **Prinsip Digital Amanah**.

Disusun berdasarkan dokumen proposal **Milestone 1 — Proyek Tugas Besar ICT dan Islam (Kelas D, Kelompok 2, Tahun Akademik 2026/2027)** serta rancangan antarmuka Figma **ZISWAF Digital Amanah**.

---

## 1. Landasan Syariat & Prinsip Etika Digital

- **QS. An-Nisa [4]: 58 (Prinsip Amanah):** Data pribadi Muzakki diperlakukan sebagai amanah yang hanya boleh dikelola sesuai tujuan sah, kewenangan peran, persetujuan eksplisit, dan jejak audit yang dapat dipertanggungjawabkan.
- **QS. Al-Hujurat [49]: 12 (Larangan *Tajassus*):** Mencegah pengumpulan atau pengaksesan atribut pribadi tanpa alasan sah. Admin Keuangan hanya bekerja menggunakan kode akun pseudonim (`MZ-024`), sedangkan Admin Verifikasi wajib mengajukan tujuan spesifik per atribut dengan masa berlaku maksimal 7 hari.
- **Maqashid Syariah:**
  - *Hifz al-Nafs* (menjaga rasa aman dari penyalahgunaan data),
  - *Hifz al-’Irdh* (menjaga kehormatan & privasi kontributor),
  - *Hifz al-Mal* (menjaga akuntabilitas pencatatan dana ZISWAF).

---

## 2. Arsitektur Teknis & Basis Data PostgreSQL (Docker)

1. **PostgreSQL 16 di Docker (`docker-compose.yml` & `database/schema.sql`):**
   - Menjalankan container `ziswaf-amanah-postgres` (`postgres:16-alpine`) dengan *persistent volume* `ziswaf_pgdata` dan *healthcheck* otomatis.
   - Skema relasional terpisah: `roles`, `users`, `personal_info` (khusus ciphertext), `transactions` (tanpa identitas pribadi), `access_requests`, `data_consent`, `access_logs` (metadata saja), `data_requests`, dan `sessions`.
   - Backend (`server/db/postgres.js` & `server/db/repository.js`) menjalankan *auto-migration* skema dan *auto-seeding* dataset simulasi awal saat terhubung ke PostgreSQL.
2. **Enkripsi Sisi Klien (Web Crypto API — `public/js/crypto.js`):**
   - Atribut identitas sensitif Muzakki dienkripsi di perangkat menggunakan **`AES-256-GCM`** (nonce unik 96-bit + authentication tag 128-bit).
   - Session key AES dibungkus menggunakan kunci publik **`RSA-OAEP-2048` (`SHA-256`)**.
   - **Private key tetap berada di perangkat pengguna** dan tidak pernah dikirim ke PostgreSQL maupun server backend (`NFR-02`).
3. **Kontrol Akses Berbasis Peran (RBAC 4 Aktor — `server/middleware/rbac.js`):**
   - **Muzakki (`muzakki@contoh.id`):** Mengelola profil terenkripsi, melihat ringkasan & riwayat kontribusi sendiri, menyetujui/menolak/mencabut permintaan akses atribut, mengekspor data pribadi, dan mengajukan penghapusan data.
   - **Admin Keuangan (`keuangan@amanah.id`):** Mencatat, menyaring, dan memperbarui transaksi ZISWAF serta melihat laporan agregat (`Rp 125.500.000` · `184 transaksi`) tanpa akses identitas pribadi.
   - **Admin Verifikasi (`verifikasi@amanah.id`):** Melihat akun tersamarkan (`m••••••@contoh.id`), mengajukan permintaan akses atribut granular (`AKS-025`), dan mendekripsi atribut secara lokal hanya apabila izin berstatus **Disetujui** dan belum kedaluwarsa.
   - **Auditor Syariah (`auditor@amanah.id`):** Mode baca-saja untuk memeriksa log aktivitas berbasis metadata (`EVT-108` s.d. `EVT-105`), riwayat keputusan akses, dan laporan kepatuhan tanpa pernah membaca plaintext identitas.

---

## 3. Struktur Direktori

```text
.
├── database/
│   └── schema.sql               # Skema DDL PostgreSQL (otomatis dimuat oleh Docker & backend)
├── public/
│   ├── assets/icons/            # Aset ikon SVG asli dari desain Figma
│   ├── js/
│   │   ├── api.js               # Klien HTTP REST API & manajemen token sesi
│   │   ├── app.js               # Antarmuka seluruh layar, 4 peran, & 15 dialog Figma
│   │   └── crypto.js            # Modul Web Crypto API (AES-256-GCM + RSA-OAEP-2048)
│   ├── index.html               # Halaman utama aplikasi + Panel Inspeksi Kriptografi
│   └── styles.css               # Sistem desain & token warna/tipografi Figma
├── server/
│   ├── db/
│   │   ├── postgres.js          # Koneksi Pool pg, migrasi skema, & seeding PostgreSQL
│   │   ├── repository.js        # Lapisan akses data SQL PostgreSQL (+ fallback otomatis)
│   │   ├── seed-cli.js          # Skrip CLI reset & seed PostgreSQL
│   │   ├── seedData.js          # Dataset simulasi awal sesuai Figma & Proposal
│   │   └── store.js             # Penyimpanan fallback saat pengujian tanpa Docker
│   ├── middleware/rbac.js       # Pemeriksaan sesi autentikasi & otorisasi RBAC
│   ├── routes/api.js            # Endpoint REST API (Auth, Transaksi, Consent, Privasi, Audit)
│   ├── security/password.js     # Password hashing scrypt & header keamanan CSP
│   ├── services/auditService.js # Pencatat audit metadata anti-tajassus
│   ├── config.js                # Konfigurasi environment (.env)
│   └── index.js                 # Server HTTP Node.js
├── tests/
│   └── acceptance.test.js       # Pengujian otomatis TC-01 s.d. TC-12 (Bab 11 Proposal)
├── docker-compose.yml           # Konfigurasi container PostgreSQL 16 Alpine
├── .env.example
└── package.json
```

---

## 4. Cara Menjalankan PostgreSQL di Docker & Aplikasi Web

Prasyarat: **Docker Desktop** (aktif) dan **Node.js >= 18**.

```powershell
# 1. Jalankan container PostgreSQL di Docker
npm run db:up

# (Opsional) Muat ulang / reset data simulasi awal ke PostgreSQL
npm run db:seed

# 2. Jalankan pengujian penerimaan otomatis (TC-01 s.d. TC-12 terhadap PostgreSQL)
npm test

# 3. Jalankan server aplikasi web
npm start
```

Buka **`http://127.0.0.1:3000`** di peramban:
- Masuk sebagai **Muzakki**: `muzakki@contoh.id` | Kata sandi: `amanah2026`
- Atau gunakan tombol **Akun Demo** di halaman masuk untuk **Admin Keuangan**, **Admin Verifikasi**, dan **Auditor Syariah**.
- Klik **"Inspeksi Privacy-First & Kriptografi"** di kanan atas untuk memastikan `Status DB: PostgreSQL 16 (Docker)` aktif dan melihat bukti *ciphertext* `personal_info` secara langsung.

### Perintah Bantuan Docker PostgreSQL

```powershell
# Melihat log PostgreSQL
npm run db:logs

# Membuka shell SQL langsung di dalam container PostgreSQL untuk memeriksa isi tabel
docker exec -it ziswaf-amanah-postgres psql -U ziswaf_admin -d ziswaf_amanah

# Contoh query verifikasi Zero-Knowledge di dalam psql:
# SELECT user_id, key_version, nonce, auth_tag, LEFT(encrypted_payload, 40) FROM personal_info;
# SELECT reference_code, account_code, category, amount, status FROM transactions;
# SELECT event_code, actor_role, object_ref, action, decision FROM access_logs;

# Menghentikan container PostgreSQL
npm run db:down
```
