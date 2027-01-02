#!/usr/bin/env python3
"""Smoke test Learnhub Kisvoca: aksi tulis utama di database sementara.

Menjalankan server/app.py di port bebas dengan DATA_DIR sementara,
lalu mencoba alur nyata lewat HTTP dengan batas waktu tiap permintaan,
supaya permintaan yang menggantung langsung ketahuan sebagai gagal.
Tidak menyentuh database atau situs yang sedang jalan.
"""
import http.cookiejar
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

BATAS = 10  # detik per permintaan


def port_bebas():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Klien:
    def __init__(self, basis):
        self.basis = basis
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def minta(self, jalur, data=None):
        req = urllib.request.Request(
            self.basis + jalur,
            data=json.dumps(data).encode() if data is not None else None,
            headers={"Content-Type": "application/json", "X-LearnHub": "1"},
            method="POST" if data is not None else "GET")
        try:
            with self.opener.open(req, timeout=BATAS) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")


def cek(nama, kondisi, detail=""):
    print(("OK   " if kondisi else "GAGAL") + " " + nama +
          ("" if kondisi or not detail else " | " + str(detail)[:200]))
    if not kondisi:
        raise AssertionError(nama)


def main():
    akar = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    app = os.path.join(akar, "server", "app.py")
    port = port_bebas()
    basis = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, PORT=str(port), DATA_DIR=tmp,
                   LEARNHUB_DEV_SHOW_CODE="1",
                   LEARNHUB_ADMIN_EMAIL="guru@smoke.local",
                   LEARNHUB_ADMIN_PASSWORD="GuruSmoke123",
                   LEARNHUB_ADMIN_NAME="Guru Smoke",
                   SMTP_HOST="", SMTP_USER="", SMTP_PASS="", SMTP_FROM="")
        proses = subprocess.Popen([sys.executable, app], env=env,
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True)
        try:
            guru, siswa = Klien(basis), Klien(basis)
            for _ in range(50):
                try:
                    status, isi = guru.minta("/healthz")
                    break
                except Exception:
                    time.sleep(0.2)
            cek("healthz menjawab", status == 200 and isi.get("ok"), isi)

            status, isi = siswa.minta("/api/auth/register", {
                "name": "Siswa Smoke", "className": "XI TKJ",
                "email": "siswa@smoke.local", "password": "SiswaSmoke123"})
            cek("daftar siswa", status in (200, 201) and isi.get("devCode"), isi)
            status, isi = siswa.minta("/api/auth/verify", {
                "email": "siswa@smoke.local", "code": isi["devCode"]})
            cek("verifikasi email", status == 200 and isi.get("ok"), isi)
            status, isi = siswa.minta("/api/auth/login", {
                "email": "siswa@smoke.local", "password": "SiswaSmoke123"})
            cek("login siswa", status == 200 and isi["user"]["role"] == "siswa", isi)

            status, isi = guru.minta("/api/auth/login", {
                "email": "guru@smoke.local", "password": "GuruSmoke123"})
            cek("login guru", status == 200 and isi["user"]["role"] == "guru", isi)

            # Aksi yang pernah membuat situs macet, diuji dua arah dan diulang.
            for aksi, nama in [("promote", "jadikan guru"),
                               ("demote", "turunkan jadi siswa"),
                               ("promote", "jadikan guru lagi")]:
                status, isi = guru.minta("/api/teacher/action", {
                    "action": aksi, "email": "siswa@smoke.local"})
                cek(nama, status == 200 and isi.get("ok"), isi)
                status, isi = guru.minta("/api/teacher/students")
                cek("dashboard guru tetap menjawab sesudah " + nama,
                    status == 200 and isi.get("ok"), isi)
            cek("siswa tampil sebagai guru",
                any(t["email"] == "siswa@smoke.local" for t in isi["teachers"]), isi)

            # Sesi siswa terhapus saat diturunkan, masuk lagi dulu.
            status, isi = siswa.minta("/api/auth/login", {
                "email": "siswa@smoke.local", "password": "SiswaSmoke123"})
            cek("login lagi sesudah promosi", status == 200, isi)

            # Pairing agen dan validasi lab, agen ditiru di sini.
            agen = Klien(basis)
            status, isi = agen.minta("/agent/register", {
                "code": "LH-SMOK", "hostname": "srv1",
                "os": "Debian GNU/Linux 12", "agentVersion": "1.2.0"})
            cek("agen mendaftar", status == 200 and not isi.get("paired"), isi)
            status, isi = siswa.minta("/api/pair", {"code": "LH-SMOK"})
            cek("pairing server siswa", status == 200 and isi.get("ok"), isi)
            server_id = isi["server"]["id"]
            status, isi = agen.minta("/agent/register", {
                "code": "LH-SMOK", "hostname": "srv1",
                "os": "Debian GNU/Linux 12", "agentVersion": "1.2.0"})
            cek("agen menerima token", status == 200 and isi.get("paired"), isi)
            token = isi["token"]

            hasil = {}

            def validasi():
                hasil["r"] = siswa.minta("/api/validate", {
                    "serverId": server_id, "lab": "basic-config"})

            utas = threading.Thread(target=validasi)
            utas.start()
            status, perintah = agen.minta("/agent/poll", {
                "serverId": server_id, "token": token,
                "hostname": "srv1", "os": "Debian GNU/Linux 12",
                "agentVersion": "1.2.0"})
            cek("agen menerima perintah validasi",
                perintah.get("type") == "validate", perintah)
            checks = [{"id": "hostname-srv1", "label": "Hostname srv1",
                       "value": 1, "detail": "srv1"}]
            status, isi = agen.minta("/agent/result", {
                "serverId": server_id, "token": token,
                "requestId": perintah["requestId"],
                "result": {"ok": True, "lab": "basic-config",
                           "binary": "1", "checks": checks,
                           "hostname": "srv1", "os": "Debian GNU/Linux 12",
                           "paired": True}})
            cek("agen mengirim hasil", status == 200 and isi.get("ok"), isi)
            utas.join(BATAS + 5)
            status, isi = hasil["r"]
            cek("validasi lab tersimpan",
                status == 200 and isi["result"]["binary"] == "1", isi)

            status, isi = guru.minta("/api/teacher/students")
            cek("dashboard guru membaca hasil",
                status == 200 and isi.get("ok"), isi)
            print("\nSemua smoke test lulus.")
            return 0
        finally:
            proses.terminate()
            try:
                proses.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proses.kill()


if __name__ == "__main__":
    sys.exit(main())
