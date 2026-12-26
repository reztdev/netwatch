# NetWatch --- Roadmap Pengembangan

**Versi saat ini:** 0.7.0\
**Tujuan dokumen:** Menjadi panduan implementasi bertahap menuju
NetWatch 1.0.

## Latar belakang proyek

NetWatch berawal dari keinginan untuk mengisi waktu luang sekaligus
merekonstruksi sebuah proyek yang dibuat sekitar tujuh tahun lalu dan
masih menggunakan Python 2.

Rekonstruksi ini menjadi kesempatan untuk membawa proyek lama tersebut
ke ekosistem Python modern, merapikan arsitektur, memperkuat kualitas
implementasi, dan mengembangkan identitas NetWatch sebagai toolkit
jaringan yang berguna.

## Prinsip pengembangan

1.  **Utamakan kualitas daripada jumlah fitur.** Stabilitas, keamanan,
    dan kejelasan perilaku lebih penting daripada menambah banyak modul.
2.  **Pertahankan modularitas.** Fitur baru sebaiknya mengikuti pola
    arsitektur yang konsisten.
3.  **Aman secara default.** Fitur yang membuka akses jaringan atau
    menjalankan perintah harus dibatasi dan dinonaktifkan secara default
    jika berisiko.
4.  **Uji di lingkungan nyata.** Test otomatis perlu dilengkapi
    pengujian pada sistem operasi, perangkat, dan jaringan yang berbeda.
5.  **Dokumentasikan perilaku dan batasan.** Jangan menjanjikan
    kemampuan yang belum benar-benar diukur atau diuji.

------------------------------------------------------------------------

## NetWatch 0.7 --- Stabilitas dan keamanan

**Fokus:** Memperkuat fondasi sebelum menambah kemampuan besar.

### Prioritas implementasi

-   [x] Perbaiki potensi XSS pada dashboard topology.
    -   Hindari memasukkan data eksternal langsung melalui `innerHTML`.
    -   Gunakan `textContent` atau sanitasi/escaping yang sesuai.
    -   Perlakukan hostname, reverse DNS, mDNS, dan data jaringan lain
        sebagai input yang tidak tepercaya.
-   [x] Amankan dashboard topology.
    -   Ubah bind address default menjadi `127.0.0.1`.
    -   Jadikan akses LAN sebagai pilihan eksplisit.
    -   Tambahkan autentikasi jika dashboard dapat diakses dari
        jaringan.
-   [ ] Audit validasi input dan penanganan error seluruh tools.
-   [ ] Pastikan timeout diterapkan pada operasi jaringan.
-   [ ] Rapikan penghentian thread, listener, server, dan proses saat
    aplikasi ditutup.
-   [ ] Tambahkan pengujian lintas platform: Linux, Windows, dan macOS
    sejauh didukung.
-   [ ] Perbarui dokumentasi instalasi, konfigurasi, batasan, dan
    keamanan.

### Kriteria selesai

-   Dashboard tidak terekspos ke seluruh interface secara default.
-   Data jaringan tidak dimasukkan ke DOM sebagai HTML mentah.
-   Fitur lab berisiko tidak aktif tanpa tindakan konfigurasi yang
    disengaja.
-   Test suite lulus dan skenario error utama sudah diuji.

------------------------------------------------------------------------

## NetWatch 0.8 --- Monitoring lebih dalam

**Fokus:** Mengubah hasil discovery menjadi informasi yang berguna dari
waktu ke waktu.

### Prioritas implementasi

-   [ ] Catat perubahan perangkat yang terdeteksi.
-   [ ] Berikan notifikasi ketika perangkat baru muncul.
-   [ ] Simpan histori perangkat dan hasil monitoring menggunakan
    SQLite.
-   [ ] Catat waktu first seen dan last seen secara konsisten.
-   [ ] Pantau konektivitas gateway.
-   [ ] Tambahkan histori status online/offline.
-   [ ] Tentukan kebijakan retensi data agar database tidak tumbuh tanpa
    batas.
-   [ ] Sediakan opsi untuk menghapus atau mengekspor data monitoring.

### Kriteria selesai

-   Data perangkat tetap tersedia setelah aplikasi dimulai ulang.
-   Perubahan status perangkat dapat ditelusuri.
-   Penyimpanan memiliki skema dan kebijakan retensi yang
    terdokumentasi.

------------------------------------------------------------------------

## NetWatch 0.9 --- Dashboard intelligence

**Fokus:** Membuat data monitoring lebih mudah dipahami dan dilaporkan.

### Prioritas implementasi

-   [ ] Tambahkan statistik ringkas kondisi jaringan.
-   [ ] Tambahkan grafik histori latensi.
-   [ ] Tampilkan histori port dan service yang ditemukan.
-   [ ] Kembangkan deteksi anomali berbasis aturan yang jelas dan dapat
    dijelaskan.
-   [ ] Hindari menyebut suatu kejadian sebagai anomali jika belum ada
    dasar pengukuran yang memadai.
-   [ ] Tambahkan export laporan CSV.
-   [ ] Tambahkan export laporan PDF.
-   [ ] Sertakan waktu pengambilan data, ruang lingkup pemindaian, dan
    batasan hasil pada laporan.

### Kriteria selesai

-   Pengguna dapat memahami kondisi jaringan tanpa membaca seluruh
    output CLI.
-   Grafik dan indikator berasal dari data yang benar-benar dikumpulkan.
-   Laporan dapat dibagikan dan menjelaskan ruang lingkup
    pemeriksaannya.

------------------------------------------------------------------------

## NetWatch 1.0 --- Release

**Fokus:** Menyiapkan NetWatch agar dapat dipasang, digunakan, dan
dipelihara oleh pengguna lain.

### Prioritas implementasi

-   [ ] Lengkapi dokumentasi pengguna dan dokumentasi pengembang.
-   [ ] Sediakan proses instalasi yang sederhana dan dapat diulang.
-   [ ] Konsistenkan format command, opsi, output, dan pesan error.
-   [ ] Jalankan pengujian lintas platform pada lingkungan yang
    didukung.
-   [ ] Tetapkan versi dependensi dan prosedur pembaruan.
-   [ ] Siapkan packaging dan release artifact.
-   [ ] Buat changelog dan catatan migrasi konfigurasi jika diperlukan.
-   [ ] Jelaskan izin, batasan, dan penggunaan yang diperbolehkan.
-   [ ] Lakukan pemeriksaan keamanan sebelum rilis.
-   [ ] Tandai fitur eksperimental dengan jelas.

### Kriteria selesai

-   Pengguna baru dapat memasang dan menjalankan NetWatch mengikuti
    dokumentasi.
-   Fitur yang dinyatakan didukung telah diuji pada lingkungan yang
    disebutkan.
-   Risiko dan batasan penggunaan dijelaskan secara terbuka.
-   Release 1.0 memiliki changelog dan prosedur pelaporan bug.

------------------------------------------------------------------------

## Urutan prioritas yang disarankan

1.  Selesaikan risiko keamanan dan stabilitas pada 0.7.
2.  Pastikan kualitas data dan penyimpanan sebelum membangun histori
    pada 0.8.
3.  Bangun visualisasi dan laporan dari data yang sudah tervalidasi pada
    0.9.
4.  Fokus pada instalasi, dokumentasi, kompatibilitas, dan pemeriksaan
    akhir untuk 1.0.

## Catatan implementasi

-   Pecah setiap checklist menjadi issue atau task kecil.
-   Catat hasil pengujian dan lingkungan tempat pengujian dilakukan.
-   Jangan menganggap test otomatis sebagai bukti bahwa semua perilaku
    jaringan sudah benar di dunia nyata.
-   Untuk setiap fitur baru, dokumentasikan tujuan, input, output, izin
    yang dibutuhkan, risiko, dan cara mengujinya.
-   Pertahankan versi yang stabil agar perubahan besar dapat ditelusuri
    dan dibatalkan jika diperlukan.

**Arah jangka panjang:** Kembangkan NetWatch sebagai toolkit diagnostic
dan monitoring jaringan yang modular, dapat dipercaya, aman secara
default, dan praktis digunakan.
