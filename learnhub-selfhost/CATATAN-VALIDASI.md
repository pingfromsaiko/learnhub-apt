# Learnhub Kisvoca — cara pasang catatan validasi di web self-host

Perubahan ini menambahkan kartu **"Catatan validasi server"** di halaman
**Validasi** web LearnHub self-host, tepat di atas kartu "Hubungkan server".
Isinya: syarat validasi, langkah install `learnhub-agent` di VM siswa, langkah pairing `LH-XXXX` sampai klik
**Validasi Sekarang**, cara membaca hasil biner 1/0, troubleshooting
(kode tidak ditemukan, server Offline, salah menghubungkan VM), dan
peringatan jangan membagikan kode pairing.

Yang diubah hanya tampilan halaman Validasi di `server/app.py`.
Tidak ada perubahan database, akun, SMTP, agen, atau data siswa.

## Cara pasang di VM server LearnHub

1. Unduh file `app.py` yang menyertai catatan ini, lalu salin ke VM server
   (misalnya lewat SCP atau upload), taruh dulu di `/tmp/app.py`.
2. Backup file lama, lalu ganti:

   ```bash
   cd /opt/learnhub/learnhub-selfhost
   cp server/app.py server/app.py.bak
   cp /tmp/app.py server/app.py
   ```

3. Build ulang dan jalankan:

   ```bash
   docker compose up -d --build
   docker compose logs --tail=20 learnhub
   ```

   Log harus menunjukkan LearnHub jalan dan `SMTP: teratur`.

4. Buka web LearnHub, masuk sebagai siswa, buka menu **Validasi**.
   Kartu "Catatan validasi server" harus tampil di atas kartu
   "Hubungkan server". Kalau belum tampil, refresh paksa browser
   (Ctrl+F5).

## Kalau mau kembali ke tampilan lama

```bash
cd /opt/learnhub/learnhub-selfhost
cp server/app.py.bak server/app.py
docker compose up -d --build
```

## Windows Server

Web ini juga mendukung validasi Windows Server: 8 lab Windows Server (Cek Agen, Hostname + IP Statis, AD DS + DNS, DHCP Server, IIS, User & Grup, File Sharing, Remote Desktop + Firewall). Siswa install agen Windows dari folder `windows-agent/` di repo ini (lihat `windows-agent/README.md`), lalu pairing `LH-XXXX` dan validasi dari web seperti Linux.
