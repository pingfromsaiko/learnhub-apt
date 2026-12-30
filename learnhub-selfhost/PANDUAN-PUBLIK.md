# Learnhub Kisvoca untuk Publik (IP Public + Domain + HTTPS)

Web bisa dibuka publik dari server lab yang sama, asal ada IP public dan domain.
Agen siswa (Linux/Windows) menyambung keluar ke domain, jadi VM siswa di rumah
pun bisa pairing dan validasi tanpa membuka port.

## Syarat
1. IP public (statis lebih baik; bila dinamis, pakai DDNS).
2. Domain/subdomain, misalnya `learnhub.smkislamkrembung.sch.id`.
3. Router bisa port-forward TCP 80 dan 443 ke IP server lab (mis. 192.168.178.7).
   JANGAN forward port 8080, SSH, atau port lain yang tidak perlu.
4. Akun guru pertama sudah dibuat lewat env `LEARNHUB_ADMIN_*` di `.env`,
   lalu env admin dihapus dari `.env` sesudahnya. Pendaftaran publik hanya
   membuat akun siswa.

## Langkah
1. Di DNS domain, buat record A: `learnhub` -> IP public kamu (subdomain, domain utama smkislamkrembung.sch.id tetap untuk web sekolah dan tidak diganggu).
   Tunggu propagasi, cek: `nslookup learnhub.smkislamkrembung.sch.id`
2. Di router, forward TCP 80 -> 192.168.178.7:80 dan TCP 443 -> 192.168.178.7:443
   (sesuaikan IP server lab). Bila ada firewall di server, izinkan 80/443.
3. Di server lab:
   ```bash
   cd /opt/learnhub/learnhub-selfhost
   # ambil Caddyfile + docker-compose.public.yml dari repo ini ke folder ini
   nano Caddyfile   # ganti learnhub.smkislamkrembung.sch.id dengan domainmu
   docker compose -f docker-compose.yml -f docker-compose.public.yml up -d --build
   docker compose -f docker-compose.yml -f docker-compose.public.yml logs -f caddy
   ```
   Caddy mengambil sertifikat HTTPS Let's Encrypt otomatis. Syaratnya DNS sudah
   menunjuk ke IP public dan port 80/443 sampai ke server.
4. Buka `https://learnhub.smkislamkrembung.sch.id` dari jaringan luar (mis. data seluler).
   Di jaringan lab, alamat lama `http://192.168.178.7:8080` tetap bisa dipakai
   dari server itu sendiri; siswa lab sebaiknya tetap memakai domain agar
   konfigurasi agennya sama di mana pun.
5. Konfigurasi agen siswa memakai domain:
   - Linux: `{"serverUrl":"https://learnhub.smkislamkrembung.sch.id"}`
   - Windows: `-ServerUrl https://learnhub.smkislamkrembung.sch.id`

## Keamanan & operasional
- `.env` tetap rahasia (`chmod 600`), tidak pernah di-commit. Pastikan
  `LEARNHUB_DEV_SHOW_CODE=0`.
- SMTP Gmail biasa terbatas sekitar 500 email/hari. Untuk publik yang ramai,
  pertimbangkan layanan SMTP transaksional.
- Backup database berkala, contoh harian:
  ```bash
  docker compose exec learnhub python3 -c "import sqlite3; s=sqlite3.connect('/data/learnhub.db'); d=sqlite3.connect('/data/backup.db'); s.backup(d); d.close(); s.close()"
  docker compose cp learnhub:/data/backup.db ./backup-$(date +%F).db
  ```
  Simpan salinan backup di tempat lain, bukan hanya di server yang sama.
- Perbarui server dan Docker secara berkala; pantau `docker compose logs`.
- Lab IP Statis tetap memakai jaringan lab 192.168.178.0/24 untuk siswa di
  sekolah. Siswa publik di rumah mengikuti jaringan rumahnya; sesuaikan
  instruksi bila lab itu dikerjakan di luar lab.
