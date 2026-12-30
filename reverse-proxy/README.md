# Pintu depan bersama (reverse proxy)

VM kecil khusus Caddy supaya web sekolah tetap jalan walaupun VM Learnhub dimatikan.
Satu IP public, port 80 dan 443 diteruskan MikroTik ke VM ini, lalu Caddy membagi
berdasarkan nama domain:

- learnhub.smkislamkrembung.sch.id -> VM Learnhub 192.168.178.7:8080
- smkislamkrembung.sch.id dan www -> VM web sekolah 192.168.77.80:80

## Pasang

1. Buat VM atau LXC Debian kecil di Proxmox (1 core, RAM 512 MB, disk 4 GB cukup),
   beri IP statis, misalnya 192.168.77.81.
2. Install Docker di VM itu, lalu salin folder ini ke sana.
3. Jalankan: docker compose up -d
4. Di MikroTik, ubah rule dstnat port 80 dan 443 yang sekarang menuju VM Learnhub
   menjadi menuju IP VM pintu depan ini.
5. Di VM Learnhub, jalankan Learnhub tanpa overlay publik supaya port 8080 bisa
   dijangkau dari jaringan lokal:
   docker compose -f docker-compose.yml up -d --build --force-recreate
   (container caddy di VM Learnhub boleh dimatikan)
6. Tes dari data seluler: web sekolah dan Learnhub dua duanya harus terbuka.
   Matikan VM Learnhub untuk membuktikan web sekolah tetap jalan.
