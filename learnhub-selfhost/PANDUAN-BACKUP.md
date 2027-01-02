# Panduan Backup Database Learnhub Kisvoca

Backup memakai SQLite backup API, jadi aman dijalankan saat web dipakai siswa.
Hasil backup ada di folder `backups` di VM Learnhub, bentuknya
`learnhub-YYYYMMDD-HHMMSS.db.gz` plus file `.sha256` untuk cek keutuhan.
Backup lebih tua dari 14 hari dibersihkan otomatis.

Penting: folder `backups` masih di VM yang sama. Salin berkala ke luar VM
(Google Drive, komputer guru, atau server lain), misalnya seminggu sekali,
supaya kalau VM rusak backup tetap ada. File `.env` tidak ikut ter-backup
karena berisi rahasia, simpan salinannya terpisah secara offline dan aman.

## Pasang (di VM Learnhub)

```bash
cd /opt/learnhub/learnhub-selfhost
mkdir -p backup backups
wget -O backup/backup.py https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/learnhub-selfhost/backup/backup.py
wget -O docker-compose.backup.yml https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/learnhub-selfhost/docker-compose.backup.yml
```

## Uji backup sekali jalan (di VM Learnhub)

```bash
docker compose -f docker-compose.yml -f docker-compose.public.yml -f docker-compose.backup.yml run --rm backup
ls -lh backups
```

Berhasil kalau muncul tulisan `backup selesai` dan ada file `.db.gz` baru.

## Jadwalkan tiap hari jam 02.15 (di VM Learnhub)

```bash
crontab -e
```

Tambahkan satu baris ini, lalu simpan:

```cron
15 2 * * * cd /opt/learnhub/learnhub-selfhost && docker compose -f docker-compose.yml -f docker-compose.public.yml -f docker-compose.backup.yml run --rm backup >> backups/backup.log 2>&1
```

Cek jadwal terpasang dengan `crontab -l`.

## Uji restore tanpa mengganggu situs (di VM Learnhub)

Uji ini hanya membaca file backup, tidak menimpa database yang jalan:

```bash
cd /opt/learnhub/learnhub-selfhost
BERKAS=$(ls -t backups/learnhub-*.db.gz | head -1)
(cd backups && sha256sum -c "$(basename "$BERKAS").sha256")
gzip -dc "$BERKAS" > /tmp/uji-restore.db
python3 -c "import sqlite3; c=sqlite3.connect('/tmp/uji-restore.db'); print(c.execute('PRAGMA integrity_check').fetchone()[0]); print('pengguna:', c.execute('SELECT COUNT(*) FROM users').fetchone()[0])"
rm /tmp/uji-restore.db
```

Berhasil kalau integrity `ok` dan jumlah pengguna masuk akal.
Kalau `python3` tidak ada di VM, jalankan pemeriksaan yang sama dari
komputer lain yang punya Python, setelah file backup disalin ke sana.

## Restore sungguhan (hanya saat database rusak atau hilang)

1. Matikan aplikasi: `docker compose stop learnhub`
2. Salin file backup terpilih ke volume data sebagai `learnhub.db`
   (ekstrak dulu dari `.gz`), misalnya lewat container sementara.
3. Nyalakan lagi: `docker compose up -d learnhub`
4. Buka web, login sebagai guru, cek daftar siswa dan nilai.

Jangan restore menimpa database yang masih sehat tanpa salinan
database saat ini terlebih dahulu.
