#!/usr/bin/env python3
"""Backup database Learnhub Kisvoca yang aman saat aplikasi jalan.

Memakai SQLite backup API, jadi hasilnya konsisten walaupun ada siswa
yang sedang memakai web. Hasil: file .db.gz + .sha256 di folder tujuan,
backup lama dibersihkan sesuai retensi.
"""
import gzip
import hashlib
import os
import shutil
import sqlite3
import sys
import tempfile
from datetime import datetime

DB_PATH = os.environ.get("DB_PATH", "/data/learnhub.db")
BACKUP_DIR = os.environ.get("BACKUP_DIR", "/backups")
RETENSI_HARI = int(os.environ.get("BACKUP_RETENSI_HARI", "14"))


def main():
    if not os.path.exists(DB_PATH):
        print(f"database tidak ditemukan: {DB_PATH}", file=sys.stderr)
        return 1
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    nama = f"learnhub-{stamp}.db"
    tujuan_gz = os.path.join(BACKUP_DIR, nama + ".gz")

    with tempfile.TemporaryDirectory() as tmp:
        salinan = os.path.join(tmp, nama)
        sumber = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=30)
        try:
            target = sqlite3.connect(salinan)
            try:
                sumber.backup(target)
                hasil = target.execute("PRAGMA integrity_check").fetchone()[0]
            finally:
                target.close()
        finally:
            sumber.close()
        if hasil != "ok":
            print(f"integrity_check gagal: {hasil}", file=sys.stderr)
            return 1
        with open(salinan, "rb") as masuk, gzip.open(tujuan_gz, "wb") as keluar:
            shutil.copyfileobj(masuk, keluar)

    digest = hashlib.sha256()
    with open(tujuan_gz, "rb") as f:
        for blok in iter(lambda: f.read(65536), b""):
            digest.update(blok)
    with open(tujuan_gz + ".sha256", "w") as f:
        f.write(f"{digest.hexdigest()}  {os.path.basename(tujuan_gz)}\n")

    # Bersihkan backup yang lebih tua dari retensi.
    batas = datetime.now().timestamp() - RETENSI_HARI * 86400
    for berkas in os.listdir(BACKUP_DIR):
        if berkas.startswith("learnhub-") and (
            berkas.endswith(".db.gz") or berkas.endswith(".db.gz.sha256")
        ):
            jalur = os.path.join(BACKUP_DIR, berkas)
            if os.path.getmtime(jalur) < batas:
                os.remove(jalur)

    ukuran = os.path.getsize(tujuan_gz)
    print(f"backup selesai: {tujuan_gz} ({ukuran} byte, integrity ok)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
