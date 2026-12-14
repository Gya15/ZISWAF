# ZISWAF Digital Amanah
**Sistem Informasi Manajemen ZISWAF Berbasis Privacy-First dan Prinsip Digital Amanah**

> **Proyek Tugas Besar — Mata Kuliah ICT dan Islam (Kelas D, Kelompok 2)**  
> Program Studi Teknik Informatika • Tahun Akademik 2026/2027

Aplikasi web manajemen **Zakat, Infak, Sedekah, dan Wakaf (ZISWAF)** yang mengintegrasikan **enkripsi sisi klien (Web Crypto API: `AES-256-GCM` + `RSA-OAEP-2048`)**, **pemisahan data identitas dari transaksi**, **Role-Based Access Control (RBAC 4 peran)**, **persetujuan eksplisit per atribut (Anti-*Tajassus*)**, **audit log berbasis metadata**, serta **basis data PostgreSQL 16 di Docker**.

---

## Daftar Dokumentasi Lengkap

- **[README.md](./README.md)** *(halaman ini)* — Panduan instalasi dari awal, cara menyalakan Docker & NPM, akun demo, dan *troubleshooting*.
- **[docs/PANDUAN_PENGGUNAAN.md](./docs/PANDUAN_PENGGUNAAN.md)** — Langkah demi langkah cara menggunakan setiap fitur pada ke-4 peran (Muzakki, Admin Keuangan, Admin Verifikasi, Auditor Syariah) beserta skenario demo tugas besar.
- **[docs/DOKUMENTASI_TEKNIS.md](./docs/DOKUMENTASI_TEKNIS.md)** — Dokumentasi arsitektur *Zero-Knowledge*, kamus data 9 tabel PostgreSQL, daftar lengkap endpoint REST API, pemetaan `FR-01`–`FR-25`, dan skenario uji `TC-01`–`TC-12`.

---

## 1. Prasyarat (Software yang Harus Terpasang)

Sebelum menjalankan aplikasi di laptop/komputer, pastikan sudah menginstal:

1. **Node.js & NPM** (versi **18** ke atas, disarankan Node.js LTS / v20 / v24)
   - Cek di terminal: `node -v` dan `npm -v`
2. **Docker Desktop** (untuk menjalankan database PostgreSQL 16)
   - Cek di terminal: `docker --version` dan `docker compose version`
3. **Git** (untuk mengunduh/*clone* repositori)
4. **Browser Modern** (Chrome, Edge, atau Firefox — diperlukan untuk mendukung **Web Crypto API**)

---

## 2. Langkah-Langkah Instalasi & Menjalankan Aplikasi (Step-by-Step)

Ikuti urutan langkah berikut setiap kali baru mengunduh proyek dari GitHub:

### Langkah 1 — Clone Repositori & Masuk ke Folder Proyek
Buka terminal (**PowerShell**, **Command Prompt**, atau **Git Bash**), lalu jalankan:

```powershell
git clone https://github.com/Gya15/ZISWAF.git
cd ZISWAF
```

### Langkah 2 — Instal Paket NPM (`npm install`)
Unduh *dependency* proyek (driver PostgreSQL `pg`) menggunakan NPM:

```powershell
npm install
```

### Langkah 3 — Siapkan File Konfigurasi `.env` & Isi Password Database
Salin file template `.env.example` menjadi `.env`:

- **Di Windows (PowerShell):**
  ```powershell
  Copy-Item .env.example .env
  ```
- **Di macOS / Linux / Git Bash:**
  ```bash
  cp .env.example .env
  ```

Lalu buka file **`.env`** dan isi dua password terpisah (sesuai standar keamanan `CFG-01` & *Least Privilege Database Role*):
1. `POSTGRES_PASSWORD` — password khusus pemilik skema (*owner*) untuk inisialisasi container/migrasi DDL.
2. `APP_DB_PASSWORD` & `DATABASE_URL` — password khusus akun aplikasi terbatas **`ziswaf_app`** (`NOSUPERUSER`, `NOBYPASSRLS`, `NOCREATEDB`, `NOCREATEROLE`) yang dipakai oleh aplikasi web saat *runtime*.

### Langkah 4 — Nyalakan Docker Desktop & Database PostgreSQL
1. Buka aplikasi **Docker Desktop** di komputer Anda dan tunggu hingga indikator di kiri bawah bertuliskan **Engine running** (hijau).
2. Di terminal folder proyek, jalankan perintah NPM berikut untuk menyalakan container PostgreSQL:

```powershell
npm run db:up
```

3. Cek apakah container `ziswaf-amanah-postgres` sudah berstatus **Up (healthy)**:

```powershell
docker ps
```

*(Opsional)* Jika ingin mengisi ulang / me-reset data awal simulasi ke PostgreSQL secara manual:
```powershell
npm run db:seed
```

### Langkah 5 — Nyalakan Server Website dengan NPM (`npm start`)
Setelah database PostgreSQL berjalan, nyalakan server backend & frontend:

```powershell
npm start
```

Atau jika sedang mengembangkan kode dan ingin server otomatis *restart* saat file diubah:
```powershell
npm run dev
```

Terminal akan menampilkan pesan:
```text
[ZISWAF Digital Amanah] Server berjalan di http://127.0.0.1:3000
[ZISWAF Digital Amanah] Basis data aktif: PostgreSQL 16.x (Docker)
```

### Langkah 6 — Buka Website di Browser
Buka browser dan kunjungi alamat:

```text
http://127.0.0.1:3000
```

> **Catatan:** Biarkan jendela terminal yang menjalankan `npm start` tetap terbuka selama Anda menggunakan website. Untuk mematikan server website, tekan **`Ctrl + C`** pada terminal tersebut.

---

## 3. Akun Login Demo (4 Peran RBAC)

Demi keamanan autentikasi (`AUTH-01`), seluruh peran wajib masuk menggunakan verifikasi kata sandi (`scrypt`). Tombol pilihan peran di halaman masuk membantu mengisi alamat surel peran terkait, lalu masukkan kata sandi akun awal **`amanah2026`**:

| Peran (Role) | Alamat Surel | Kata Sandi | Kode Akun | Fokus Kewenangan |
| :--- | :--- | :--- | :--- | :--- |
| **Muzakki** | `muzakki@contoh.id` | `amanah2026` | `MZ-024` | Melihat kontribusi sendiri, edit profil terenkripsi, setujui/tolak/cabut izin akses data, ekspor & ajukan hapus data. |
| **Admin Keuangan** | `keuangan@amanah.id` | `amanah2026` | `ADM-KEU-01` | Mencatat, mencari, memfilter, dan mengedit transaksi ZISWAF serta melihat laporan agregat **tanpa identitas pribadi**. |
| **Admin Verifikasi** | `verifikasi@amanah.id` | `amanah2026` | `ADM-VER-01` | Melihat akun tersamarkan (`m••••••@contoh.id`), meminta akses 1 atribut spesifik + tujuan, dan membuka atribut hanya saat izin aktif. |
| **Auditor Syariah** | `auditor@amanah.id` | `amanah2026` | `AUD-SYA-01` | Mode baca-saja (*read-only*): memeriksa log aktivitas metadata, riwayat keputusan akses, dan laporan kepatuhan. |

---

## 4. Ringkasan Seluruh Perintah NPM

| Perintah | Fungsi |
| :--- | :--- |
| `npm install` | Menginstal *dependency* proyek (`pg`). Dijalankan sekali saat pertama *clone*. |
| `npm run db:up` | Menyalakan container PostgreSQL 16 di Docker (`docker compose up -d`). |
| `npm run db:migrate` | Menjalankan migrasi skema & memastikan role aplikasi `ziswaf_app` berstatus `NOSUPERUSER` dan `NOBYPASSRLS`. |
| `npm run db:down` | Mematikan container PostgreSQL (`docker compose down`). |
| `npm run db:seed` | Memuat ulang skema tabel & me-reset data simulasi awal ke PostgreSQL. |
| `npm run db:reset` | Menghapus volume lama PostgreSQL dan membuat ulang container bersih dari awal. |
| `npm run db:logs` | Menampilkan log aktivitas container PostgreSQL secara *real-time*. |
| `npm start` | Menjalankan server website di `http://127.0.0.1:3000`. |
| `npm run dev` | Menjalankan server website dalam mode *auto-reload* (`node --watch`). |
| `npm test` | Menjalankan 12 pengujian otomatis (`TC-01` s.d. `TC-12`) sesuai Bab 11 Proposal. |

---

## 5. Cara Memeriksa Isi Tabel Langsung di PostgreSQL Docker

Saat presentasi atau pengujian, Anda dapat membuktikan bahwa data identitas di database benar-benar tersimpan sebagai *ciphertext* (bukan *plaintext*) dengan masuk ke `psql` di dalam container:

```powershell
docker exec -it ziswaf-amanah-postgres psql -U ziswaf_admin -d ziswaf_amanah
```

Lalu jalankan perintah SQL berikut:

```sql
-- 1. Lihat daftar seluruh tabel (9 tabel)
\dt

-- 2. Bukti Least-Privilege DB Role: akun aplikasi ziswaf_app memiliki rolsuper = f & rolbypassrls = f
SELECT rolname, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole
FROM pg_roles
WHERE rolname = 'ziswaf_app';

-- 3. Bukti Zero-Knowledge: tabel personal_info hanya menyimpan ciphertext, nonce, & auth_tag (TC-08)
SELECT user_id, key_version, nonce, auth_tag, LEFT(encrypted_payload, 36) AS cipher_preview
FROM personal_info;

-- 3. Bukti Pemisahan Data: tabel transactions hanya memuat kode akun pseudonim MZ-xxx (TC-03)
SELECT reference_code, account_code, category, amount, status
FROM transactions;

-- 4. Bukti Anti-Tajassus: tabel access_logs hanya mencatat metadata tanpa nama/telepon/email (TC-09)
SELECT event_code, actor_role, object_ref, action, decision, result_code
FROM access_logs
ORDER BY timestamp DESC
LIMIT 10;

-- Keluar dari psql
\q
```

---

## 6. Troubleshooting (Solusi Kendala Umum)

1. **Error `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified` saat `npm run db:up`**
   - **Penyebab:** Aplikasi **Docker Desktop** belum dibuka atau masih proses *starting*.
   - **Solusi:** Buka aplikasi Docker Desktop dari Start Menu Windows, tunggu sampai statusnya *Engine running*, lalu ulangi `npm run db:up`.

2. **Port `5432` bentrok (`Bind for 0.0.0.0:5432 failed: port is already allocated`)**
   - **Penyebab:** Di komputer Anda sudah ada layanan PostgreSQL lokal lain yang memakai port `5432`.
   - **Solusi:** Buka file `.env`, ubah `POSTGRES_PORT=5433` dan ubah port pada `DATABASE_URL` menjadi `...127.0.0.1:5433/ziswaf_amanah`, lalu jalankan `npm run db:up` dan `npm start`.

3. **Port `3000` bentrok (`EADDRINUSE: address already in use 127.0.0.1:3000`)**
   - **Penyebab:** Sudah ada terminal lain yang masih menjalankan `npm start`.
   - **Solusi:** Tutup/matikan terminal lama dengan `Ctrl + C`, atau ubah nilai `PORT=3001` di dalam file `.env`.

4. **Status DB di Panel Inspeksi tertulis `In-Memory Fallback (Menunggu Docker PostgreSQL)`**
   - **Penyebab:** Server website dinyalakan sebelum container PostgreSQL Docker menyala.
   - **Solusi:** Jalankan `npm run db:up`. Backend akan otomatis mendeteksi PostgreSQL yang baru menyala dan beralih ke `PostgreSQL 16 (Docker)` pada permintaan berikutnya (atau klik tombol **Reset Simulasi** di kanan atas halaman).

---

## 7. Struktur Direktori Proyek

```text
ZISWAF/
├── database/
│   └── schema.sql                 # Skema DDL PostgreSQL (9 tabel & indeks)
├── docs/
│   ├── DOKUMENTASI_TEKNIS.md      # Arsitektur kriptografi, kamus data, & referensi REST API
│   └── PANDUAN_PENGGUNAAN.md      # Panduan pemakaian aplikasi & skenario demo 4 peran
├── public/
│   ├── assets/icons/              # Aset ikon SVG asli dari desain Figma
│   ├── js/
│   │   ├── api.js                 # Klien HTTP REST API & manajemen sesi
│   │   ├── app.js                 # Antarmuka seluruh layar, 4 peran, & 15 dialog Figma
│   │   └── crypto.js              # Modul Web Crypto API (AES-256-GCM + RSA-OAEP-2048)
│   ├── index.html                 # Shell aplikasi utama + Panel Inspeksi Kriptografi
│   └── styles.css                 # Sistem desain & token warna/tipografi Figma
├── server/
│   ├── db/
│   │   ├── postgres.js            # Pool koneksi pg, auto-migration, & seeding PostgreSQL
│   │   ├── repository.js          # Lapisan query SQL PostgreSQL (+ fallback otomatis)
│   │   ├── seed-cli.js            # CLI untuk perintah npm run db:seed
│   │   ├── seedData.js            # Ekspor dataset awal
│   │   └── store.js               # Dataset awal sesuai Figma & Proposal
│   ├── middleware/rbac.js         # Middleware otorisasi RBAC & pencatatan pelanggaran
│   ├── routes/api.js              # Seluruh endpoint REST API
│   ├── security/password.js       # Password hashing scrypt & header keamanan CSP
│   ├── services/auditService.js   # Filter anti-PII & pencatat audit metadata
│   ├── config.js                  # Pembaca konfigurasi .env
│   └── index.js                   # Entry point server HTTP Node.js
├── tests/
│   └── acceptance.test.js         # Suite pengujian otomatis TC-01 s.d. TC-12
├── .env.example                   # Template variabel lingkungan
├── .gitattributes                 # Normalisasi line-ending LF untuk Docker
├── .gitignore                     # Pengecualian node_modules & .env
├── docker-compose.yml             # Definisi layanan PostgreSQL 16 Alpine
├── package.json                   # Daftar skrip NPM & dependency
└── README.md                      # Panduan utama proyek
```
