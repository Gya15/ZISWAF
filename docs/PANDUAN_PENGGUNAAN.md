# Panduan Penggunaan & Skenario Demo Aplikasi
**ZISWAF Digital Amanah — Sistem Informasi Manajemen ZISWAF Privacy-First**

Dokumen ini menjelaskan langkah-langkah penggunaan seluruh fitur aplikasi dari sudut pandang keempat aktor (**Muzakki**, **Admin Keuangan**, **Admin Verifikasi**, dan **Auditor Syariah**), termasuk panduan skenario demonstrasi untuk **Milestone 2** dan **Video Demo Milestone 3**.

---

## Persiapan Sebelum Menggunakan Aplikasi

Pastikan ketiga perintah ini sudah dijalankan secara berurutan di terminal:
1. Pastikan **Docker Desktop** sudah menyala (*Engine running*).
2. Jalankan database: `npm run db:up`
3. Jalankan aplikasi: `npm start`
4. Buka browser ke: **`http://127.0.0.1:3000`**

---

## Bagian A — Tombol Bantu di Pojok Kanan Atas (Tampilan Desktop, Terproteksi RBAC)

Sesuai standar keamanan `SEC-01` dan `SEC-02`, tombol bantu di pojok kanan atas **tidak ditampilkan sebelum pengguna login**, dan hanya muncul sesuai kewenangan peran yang sedang aktif:
1. **`Inspeksi Privacy-First & Kriptografi`** *(hanya tampil untuk **Auditor Syariah** dan **Muzakki**)*: Membuka panel samping yang menampilkan secara *real-time*:
   - Status koneksi mesin database (`PostgreSQL 16 (Docker)`).
   - Mekanisme penyimpanan kunci aman di **IndexedDB (`extractable: false`)** tanpa `localStorage` (`SEC-03`).
   - *Fingerprint* kunci publik perangkat lokal (`RSA-OAEP 2048`).
   - Pratinjau *ciphertext* `AES-256-GCM`, `nonce` (96-bit), `auth_tag` (128-bit), dan `wrapped AES key` yang tersimpan di tabel `personal_info`.
   - Status *relay ciphertext* kasus `AKS-025` dan entri terbaru `access_logs`.
2. **`Reset Simulasi`** *(hanya tampil pada `ENABLE_DEMO_MODE=true` untuk petugas terautentikasi **Admin Keuangan**, **Admin Verifikasi**, atau **Auditor Syariah**)*: Mengembalikan seluruh isi tabel PostgreSQL dan kunci kriptografi lokal ke kondisi awal simulasi serta mencatat tindakan reset ke `access_logs`.

---

## Bagian B — Panduan Fitur Per Peran

### 1. Portal Akun (Halaman Masuk & Pendaftaran)
1. **Masuk sebagai Muzakki:**
   - Pastikan surel terisi `muzakki@contoh.id` dan kata sandi `amanah2026`, lalu klik **`Masuk`**.
2. **Uji Gagal Masuk (`TC-01`):**
   - Klik **`Simulasikan gagal masuk`** (atau masukkan kata sandi yang salah lalu klik `Masuk`).
   - Sistem menolak login tanpa membocorkan detail sensitif, menampilkan pesan *Gagal masuk*, dan mencatat kegagalan autentikasi ke `access_logs`.
3. **Daftar Akun Mandiri Muzakki (`FR-01`):**
   - Klik **`Belum punya akun? Daftar`**.
   - Isi *Nama lengkap*, *Alamat surel*, dan *Kata sandi*, lalu klik **`Buat akun contoh`**.
   - Browser mengenkripsi profil menggunakan Web Crypto API sebelum dikirim ke server, lalu menampilkan layar *Akun terdaftar*.
4. **Masuk Cepat Petugas:**
   - Klik **`Admin Keuangan`**, **`Admin Verifikasi`**, atau **`Auditor Syariah`** pada bagian *Akun Demo dengan Peran yang Sudah Ditetapkan*.

---

### 2. Peran Muzakki (`muzakki@contoh.id` — Akun `MZ-024`)
Memiliki 5 menu pada navigasi bawah:

1. **Tab `Ringkasan`:**
   - Menampilkan total kontribusi bulan ini (`Rp 1.250.000`), komposisi dana Zakat/Infak/Sedekah/Wakaf, serta kartu pemberitahuan.
   - Klik **`Buka Akses Data`** untuk langsung meninjau permintaan akses `AKS-025`.
   - Klik **`Lihat detail kontribusi`** untuk membuka popup *Detail kontribusi* (`TRX-0042`).
2. **Tab `Transaksi`:**
   - Menampilkan riwayat kontribusi milik Muzakki sendiri.
   - Gunakan tombol filter chip (**`Semua`**, **`Zakat`**, **`Infak`**, **`Sedekah`**, **`Wakaf`**) untuk menyaring transaksi (`FR-09`).
   - Klik salah satu kartu transaksi untuk melihat rincian referensi, nominal, waktu, status, dan metode pembayaran.
3. **Tab `Akses Data`:**
   - Menampilkan permintaan akses dari Admin Verifikasi (contoh: `AKS-025` untuk atribut `Nomor telepon` dengan tujuan *Verifikasi bukti kontribusi*).
   - Klik **`Tinjau permintaan`** -> pilih **`Setujui akses`** atau **`Tolak permintaan`**.
   - Saat klik **`Setujui akses`**, perangkat Muzakki mendekripsi **hanya** `Nomor telepon` lalu mengenkripsinya kembali menggunakan *public key* `RSA-OAEP` milik Admin Verifikasi.
4. **Tab `Privasi` (Dasbor Kedaulatan Data):**
   - **Persetujuan akses:** Klik **`Tinjau / cabut persetujuan`** -> klik **`Konfirmasi pencabutan`** untuk menghentikan izin `Disetujui` kapan saja (`FR-15`).
   - **Ekspor data pribadi:** Klik **`Tinjau ekspor`** -> klik **`Siapkan ekspor contoh`** untuk menyiapkan paket data milik sendiri yang didekripsi secara lokal (`FR-20`, `TC-10`).
   - **Penghapusan data:** Klik **`Ajukan penghapusan`** -> klik **`Kirim permintaan`**. Sistem menonaktifkan seluruh izin akses aktif dan menampilkan status antrean siklus retensi backup 30 hari secara transparan (`FR-21`, `FR-22`, `TC-11`).
5. **Tab `Profil`:**
   - Menampilkan *Nama lengkap*, *Kode akun* (`MZ-024`), *Alamat surel*, *Nomor telepon*, dan *Kota domisili* hasil dekripsi lokal di perangkat Muzakki.
   - Klik **`Edit profil`** -> ubah data atau klik **`Gunakan nomor contoh baru`** -> klik **`Simpan perubahan`**. Data dienkripsi ulang dengan `AES-256-GCM` sebelum disimpan ke PostgreSQL.

---

### 3. Peran Admin Keuangan (`keuangan@amanah.id`)
Memiliki 3 menu pada navigasi bawah (prinsip minimisasi data: **tidak dapat melihat nama/telepon/email Muzakki**):

1. **Tab `Ringkasan`:**
   - Menampilkan total dana tercatat (`Rp 125.500.000`), jumlah transaksi periode (`184`), dan indikator **`Akses identitas: Dibatasi`**.
2. **Tab `Transaksi` & Pencarian:**
   - Setiap kartu transaksi hanya memuat referensi (`TRX-0042`) dan kode akun pseudonim (`MZ-024`).
   - **Cari transaksi:** Ketik kode referensi/akun pada kotak *Cari referensi* lalu klik **`Cari transaksi contoh`**. Klik **`Tampilkan semua transaksi`** untuk kembali.
   - **Tambah transaksi (`FR-06`, `TC-12`):** Klik **`+ Tambah transaksi`** -> pilih chip kategori (*Zakat/Infak/Sedekah/Wakaf*), isi kode akun (`MZ-024`), nominal, dan tanggal -> klik **`Simpan transaksi`**. (Atau klik **`Simulasikan gagal simpan`** untuk menguji dialog *Transaksi gagal disimpan*).
   - **Kelola & Edit transaksi:** Klik salah satu kartu transaksi -> pilih **`Edit transaksi`** (mis. klik *Gunakan nominal Rp 875.000* lalu *Simpan perubahan*) atau klik **`Tandai perlu ditinjau`**.
3. **Tab `Laporan` (`TC-03`):**
   - Menampilkan ringkasan dana agregat per kategori (*Zakat*, *Infak*, *Sedekah*, *Wakaf*) yang otomatis ikut bertambah saat transaksi baru dicatat.

---

### 4. Peran Admin Verifikasi (`verifikasi@amanah.id`)
Memiliki 3 menu pada navigasi bawah (prinsip *Anti-Tajassus*):

1. **Tab `Ringkasan`:**
   - Menampilkan kasus aktif `AKS-025`, status izin saat ini, dan batas masa akses maksimum (`7 hari`).
   - Klik kartu **`AKS-025`** untuk membuka dialog *Detail permintaan*, lalu klik **`Buka atribut dengan izin`**:
     - Jika status masih **`Menunggu`**, **`Ditolak`**, **`Dicabut`**, atau **`Kedaluwarsa`**, sistem menolak akses dan menampilkan popup **`Atribut tetap terkunci`** (`TC-05`, `TC-07`).
     - Jika status **`Disetujui`**, sistem meneruskan *ciphertext* atribut dan mendekripsinya secara lokal di browser Admin Verifikasi sehingga menampilkan popup **`Atribut dengan izin aktif`** (`0812 3456 7024`) (`TC-06`).
2. **Tab `Pilih Muzakki`:**
   - Menampilkan daftar akun Muzakki dalam bentuk tersamarkan (`MZ-024` · `m••••••@contoh.id` · `Aktif · Data pribadi terkunci`).
   - Klik **`Pilih akun MZ-024`** untuk membuka formulir *Buat permintaan akses*, pilih **1 atribut** yang diperlukan beserta **Tujuan**, lalu klik **`Ajukan permintaan`** (`TC-04`).
3. **Tab `Riwayat`:**
   - Memantau seluruh permintaan akses aktif maupun yang sudah **`Kedaluwarsa`** (`AKS-019`).

---

### 5. Peran Auditor Syariah (`auditor@amanah.id`)
Memiliki 4 menu pada navigasi bawah dalam **Mode Audit • Hanya Baca**:

1. **Tab `Ringkasan`:** Ikhtisar status kasus `AKS-025`, total log aktivitas tercatat, dan aktivitas terbaru.
2. **Tab `Log Aktivitas` (`TC-09`):** Daftar lengkap peristiwa sistem (`EVT-xxx`) yang hanya menampilkan tindakan, kode referensi objek, peran aktor, dan waktu WIB **tanpa satu pun nilai identitas pribadi**.
3. **Tab `Riwayat Akses`:** Jejak seluruh permintaan akses beserta pemohon, jenis atribut yang diminta, keputusan, dan masa berlaku izin (tanpa isi nilai atributnya).
4. **Tab `Kepatuhan`:** Pemantauan 3 kontrol prosedur privasi (*Persetujuan sebelum akses*, *Kedaluwarsa izin*, dan *Penghapusan atas permintaan*) selaras dengan prinsip **QS. An-Nisa: 58** dan **QS. Al-Hujurat: 12**.

---

## Bagian C — Urutan Demo Terbaik (5 Menit untuk Presentasi Dosen)

1. Buka **`Inspeksi Privacy-First & Kriptografi`** di kanan atas untuk menunjukkan `PostgreSQL 16 (Docker)` aktif dan tabel `personal_info` berisi *ciphertext*.
2. Masuk sebagai **Admin Verifikasi** -> klik kartu `AKS-025` -> klik **`Buka atribut dengan izin`** -> tunjukkan bahwa sistem menolak akses (**`Atribut tetap terkunci`**) karena belum disetujui Muzakki.
3. Pindah ke **Muzakki** -> buka tab **`Akses Data`** -> klik **`Tinjau permintaan`** -> klik **`Setujui akses`** (tunjukkan di Panel Inspeksi bahwa *Relay Ciphertext* kini terisi).
4. Pindah kembali ke **Admin Verifikasi** -> klik `AKS-025` -> klik **`Buka atribut dengan izin`** -> kini atribut `0812 3456 7024` terbuka hasil dekripsi lokal!
5. Pindah ke **Muzakki** -> buka tab **`Privasi`** -> klik **`Tinjau / cabut persetujuan`** -> klik **`Konfirmasi pencabutan`**.
6. Cek lagi di **Admin Verifikasi** -> akses kembali terkunci! Lalu pindah ke **Auditor Syariah** -> buka **`Log Aktivitas`** untuk menunjukkan seluruh jejak persetujuan, akses, dan pencabutan tercatat rapi sebagai metadata tanpa membocorkan nomor telepon maupun nama Muzakki.
