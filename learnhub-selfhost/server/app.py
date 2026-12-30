#!/usr/bin/env python3
"""Server LearnHub self-host tahap 2 (Python 3 stdlib + SQLite).

Tahap 2 menambah akun siswa/guru di atas MVP tahap 1 yang sudah terbukti:
daftar nama+kelas+email+password, verifikasi kode email 6 digit, login
sesi cookie, server pairing terikat ke akun siswa, riwayat per siswa,
dashboard guru satu daftar semua siswa (kelas hanya kolom data, tanpa
pengelompokan per kelas) + ekspor CSV satu file semua siswa.

Agen tetap menyambung KELUAR (long-polling), read-only, pairing kode
LH-XXXX dari console VM. Browser tidak pernah menghubungi agen.
Database tahap 1 dimigrasi otomatis dan aman: server lama atas nama
bebas (owner_id NULL) tetap terbaca guru dan tidak hilang.
"""
import csv
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import smtplib
import sqlite3
import ssl
import threading
import time
from email.message import EmailMessage
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("PORT", "8080"))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "learnhub.db")
ONLINE_WINDOW = 15
PENDING_WINDOW = 90
VALIDATE_TIMEOUT = 30
SESSION_TTL = int(os.environ.get("SESSION_TTL_HOURS", "12")) * 3600
CODE_TTL = int(os.environ.get("EMAIL_CODE_TTL_MINUTES", "15")) * 60
CODE_MAX_ATTEMPTS = 5
CODE_RESEND_COOLDOWN = 60
DEV_SHOW_CODE = os.environ.get("LEARNHUB_DEV_SHOW_CODE", "") == "1"

SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587") or "587")
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASS = os.environ.get("SMTP_PASS", "")
SMTP_FROM = os.environ.get("SMTP_FROM", "").strip() or SMTP_USER
SMTP_TLS = os.environ.get("SMTP_TLS", "1") != "0"      # STARTTLS (Gmail 587)
SMTP_SSL = os.environ.get("SMTP_SSL", "0") == "1"      # SMTPS (port 465)

LABS = [
    ("cek-agen", "[Linux Debian] Cek Agen (pembuka)"),
    ("hostname-timezone", "[Linux Debian] Hostname + Timezone"),
    ("ip-statis", "[Linux Debian] IP Statis"),
    ("user-permission", "[Linux Debian] User, Grup & Permission"),
    ("ssh-aman", "[Linux Debian] SSH Aman"),
    ("nginx-index", "[Linux Debian] Nginx Index"),
    ("docker-container", "[Linux Debian] Docker Container"),
    ("win-cek-agen", "[Windows Server] Cek Agen"),
    ("win-hostname-ip", "[Windows Server] Hostname + IP Statis"),
    ("win-adds-dns", "[Windows Server] AD DS + DNS"),
    ("win-dhcp", "[Windows Server] DHCP Server"),
    ("win-iis", "[Windows Server] IIS Web Server"),
    ("win-user-grup", "[Windows Server] User & Grup"),
    ("win-file-sharing", "[Windows Server] File Sharing"),
    ("win-rdp-firewall", "[Windows Server] Remote Desktop + Firewall"),
]
TOPICS = [
    ("cek-agen", "[Linux Debian] Pengenalan & Cek Agen"),
    ("hostname-timezone", "[Linux Debian] Hostname + Timezone"),
    ("ip-statis", "[Linux Debian] IP Statis"),
    ("user-permission", "[Linux Debian] User, Grup & Permission"),
    ("ssh-aman", "[Linux Debian] SSH Aman"),
    ("nginx-index", "[Linux Debian] Nginx Index"),
    ("docker-container", "[Linux Debian] Docker Container"),
    ("win-cek-agen", "[Windows Server] Pengenalan & Cek Agen"),
    ("win-hostname-ip", "[Windows Server] Hostname + IP Statis"),
    ("win-adds-dns", "[Windows Server] AD DS + DNS"),
    ("win-dhcp", "[Windows Server] DHCP Server"),
    ("win-iis", "[Windows Server] IIS Web Server"),
    ("win-user-grup", "[Windows Server] User & Grup"),
    ("win-file-sharing", "[Windows Server] File Sharing"),
    ("win-rdp-firewall", "[Windows Server] Remote Desktop + Firewall"),
]
# Catatan materi + contoh konfigurasi per lab/topik (id sama dengan LABS/TOPICS).
# Contoh Linux mengikuti target bawaan agen; bila guru memberi target lain,
# sesuaikan contohnya dengan instruksi guru.
NOTES = {
    "cek-agen": {
        "tujuan": "Memasang agen Learnhub Kisvoca di VM Debian dan menghubungkannya ke akunmu, supaya konfigurasi lab bisa divalidasi otomatis dari web.",
        "contoh": r'''cd /tmp
wget pingfromsaiko.github.io/learnhub-apt/b.deb
sudo apt install ./b.deb
printf '%s' '{"serverUrl":"http://192.168.178.7:8080"}' | sudo tee /etc/learnhub-agent/config.json
sudo systemctl restart learnhub-agent
learnhub-agent-code''',
        "catatan": "Ganti 192.168.178.7 dengan IP server Learnhub Kisvoca yang diberikan guru. Kode LH-XXXX dari perintah terakhir dimasukkan di halaman Validasi, lalu klik Hubungkan Server sampai statusnya Online. Install cukup sekali per VM.",
    },
    "hostname-timezone": {
        "tujuan": "Mengatur nama komputer (hostname) menjadi debian-latihan dan zona waktu menjadi Asia/Jakarta, termasuk file konfigurasi permanennya.",
        "contoh": r'''sudo hostnamectl set-hostname debian-latihan
echo "debian-latihan" | sudo tee /etc/hostname
echo "127.0.1.1 debian-latihan" | sudo tee -a /etc/hosts
sudo timedatectl set-timezone Asia/Jakarta
echo "Asia/Jakarta" | sudo tee /etc/timezone
hostnamectl
timedatectl''',
        "catatan": "Pastikan entri debian-latihan di /etc/hosts hanya satu baris yang benar; bila hostname lama masih ada, ubah barisnya, jangan ditumpuk. Sebagian prompt terminal baru berubah setelah login ulang.",
    },
    "ip-statis": {
        "tujuan": "Mengatur IP statis di jaringan lab 192.168.178.0/24 pada interface ens18 lewat /etc/network/interfaces. Contoh memakai 192.168.178.50, tetapi alamat host berapa pun di 192.168.178.0/24 dianggap benar oleh validasi (asal tidak bentrok dengan perangkat lain).",
        "contoh": r'''# Cek nama interface dulu:
ip a

# Isi /etc/network/interfaces:
auto lo
iface lo inet loopback

auto ens18
iface ens18 inet static
    address 192.168.178.50
    netmask 255.255.255.0
    gateway 192.168.178.1
    dns-nameservers 8.8.8.8

# Terapkan:
sudo ifdown ens18 && sudo ifup ens18
# atau: sudo systemctl restart networking
ip a
ping -c 3 192.168.178.1''',
        "catatan": "Sesuaikan nama interface dengan hasil ip a (belum tentu ens18). Hati-hati: mengubah IP bisa memutus koneksi SSH/remote yang sedang dipakai; kerjakan dari console VM bila ragu, dan pastikan IP tidak bentrok dengan perangkat lain.",
    },
    "user-permission": {
        "tujuan": "Membuat user belajar dengan home directory berpermission 750 dan file catatan.txt berisi persis Halo Linux.",
        "contoh": r'''sudo useradd -m -s /bin/bash belajar
sudo passwd belajar
sudo chmod 750 /home/belajar
echo "Halo Linux" | sudo tee /home/belajar/catatan.txt
sudo chown belajar:belajar /home/belajar/catatan.txt
ls -ld /home/belajar
cat /home/belajar/catatan.txt''',
        "catatan": "Isi catatan.txt harus persis Halo Linux (satu baris). Permission 750 artinya pemilik bebas, grup hanya baca+masuk, pengguna lain tidak punya akses.",
    },
    "ssh-aman": {
        "tujuan": "Mengamankan SSH: pindah ke port 2222, matikan login root langsung, dan matikan login password (hanya kunci SSH).",
        "contoh": r'''# Potongan /etc/ssh/sshd_config:
Port 2222
PermitRootLogin no
PasswordAuthentication no

# Uji konfigurasi, lalu restart:
sudo sshd -t
sudo systemctl restart ssh
sudo ss -tlnp | grep 2222''',
        "catatan": "PERINGATAN: sebelum PasswordAuthentication dimatikan, pastikan login dengan kunci SSH sebagai user biasa sudah berhasil dari terminal lain. Kalau belum, kamu bisa terkunci di luar VM. Jangan tutup sesi SSH yang sedang terbuka sebelum sesi baru terbukti bisa masuk.",
    },
    "nginx-index": {
        "tujuan": "Memasang web server Nginx dan membuat halaman index berisi Halo dari Debian yang bisa diakses lewat port 80.",
        "contoh": r'''sudo apt update
sudo apt install -y nginx
echo "Halo dari Debian" | sudo tee /var/www/html/index.html
sudo systemctl enable --now nginx
curl http://localhost''',
        "catatan": "Hasil curl harus menampilkan Halo dari Debian. Bila port 80 sudah dipakai layanan lain, Nginx gagal start; cek dengan systemctl status nginx dan ss -tlnp.",
    },
    "docker-container": {
        "tujuan": "Menjalankan container bernama n8n dari image n8nio/n8n dan memastikan container itu berjalan.",
        "contoh": r'''# Install Docker + Compose (ringkas):
sudo apt update
sudo apt install -y docker.io docker-compose
sudo systemctl enable --now docker

# Jalankan container target:
sudo docker run -d --name n8n -p 5678:5678 n8nio/n8n
sudo docker ps''',
        "catatan": "Nama container harus persis n8n dan image-nya n8nio/n8n. Unduhan image pertama bisa lama; tunggu sampai docker ps menunjukkan container n8n berstatus Up sebelum validasi.",
    },
    "win-cek-agen": {
        "tujuan": "Memasang agen Learnhub Kisvoca di VM Windows Server dan menghubungkannya ke akunmu, supaya lab Windows Server bisa divalidasi otomatis dari web.",
        "contoh": r'''# PowerShell sebagai Administrator:
Invoke-WebRequest https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/windows-agent/install.ps1 -OutFile $env:TEMP\install-learnhub.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\install-learnhub.ps1 -ServerUrl http://192.168.178.7:8080

# Melihat kode pairing lagi:
powershell -ExecutionPolicy Bypass -File C:\ProgramData\LearnhubKisvoca\learnhub-agent.ps1 -ShowCode''',
        "catatan": "Ganti 192.168.178.7 dengan IP server Learnhub Kisvoca yang diberikan guru. Kode LH-XXXX dimasukkan di halaman Validasi, lalu klik Hubungkan Server sampai statusnya Online. Install cukup sekali per VM.",
    },
    "win-hostname-ip": {
        "tujuan": "Mengatur hostname Windows Server dan IP statis (bukan DHCP), lengkap dengan gateway dan DNS.",
        "contoh": r'''# PowerShell sebagai Administrator:
Rename-Computer -NewName "WIN-LATIHAN" -Force

# Cek nama interface:
Get-NetAdapter
Get-NetIPConfiguration

# Contoh IP statis (sesuaikan interface, IP, gateway):
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 192.168.178.60 -PrefixLength 24 -DefaultGateway 192.168.178.1
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 8.8.8.8
Get-NetIPConfiguration''',
        "catatan": "Hostname baru berlaku penuh setelah restart. Sesuaikan IP dengan jaringan lab dan pastikan tidak bentrok. Mengubah IP bisa memutus koneksi Remote Desktop yang sedang dipakai.",
    },
    "win-adds-dns": {
        "tujuan": "Memasang role Active Directory Domain Services dan DNS, lalu mempromosikan server menjadi domain controller untuk domain contoh kisvoca.local.",
        "contoh": r'''# PowerShell sebagai Administrator:
Install-WindowsFeature AD-Domain-Services,DNS -IncludeManagementTools
Install-ADDSForest -DomainName "kisvoca.local" -InstallDns

# Setelah restart, cek:
Get-ADDomain
Get-Service NTDS,DNS''',
        "catatan": "Atur IP statis dulu sebelum promote menjadi domain controller, dan arahkan DNS server ke IP-nya sendiri. Proses Install-ADDSForest meminta password DSRM dan akan me-restart server; simpan pekerjaanmu dulu.",
    },
    "win-dhcp": {
        "tujuan": "Memasang role DHCP Server dan membuat scope IPv4 aktif yang membagikan alamat IP beserta gateway dan DNS ke client.",
        "contoh": r'''# PowerShell sebagai Administrator:
Install-WindowsFeature DHCP -IncludeManagementTools

Add-DhcpServerv4Scope -Name "Lab Kisvoca" -StartRange 192.168.178.100 -EndRange 192.168.178.200 -SubnetMask 255.255.255.0 -State Active
Set-DhcpServerv4OptionValue -Router 192.168.178.1 -DnsServer 192.168.178.60
Get-DhcpServerv4Scope''',
        "catatan": "Sesuaikan rentang IP dengan jaringan lab dan jangan tumpang tindih dengan IP statis server/perangkat lain. Di domain, DHCP Server mungkin perlu diauthorize dulu agar mau membagikan alamat.",
    },
    "win-iis": {
        "tujuan": "Memasang web server IIS dan membuat halaman index berisi Halo dari Windows Server yang bisa diakses lewat port 80.",
        "contoh": r'''# PowerShell sebagai Administrator:
Install-WindowsFeature Web-Server -IncludeManagementTools
Set-Content -Path C:\inetpub\wwwroot\index.html -Value "Halo dari Windows Server"
Get-Service W3SVC
Invoke-WebRequest http://localhost''',
        "catatan": "Hasil Invoke-WebRequest harus sukses (StatusCode 200) dan menampilkan Halo dari Windows Server. Bila port 80 dipakai layanan lain, website IIS gagal start.",
    },
    "win-user-grup": {
        "tujuan": "Membuat user dan grup, lalu memasukkan user ke grup tersebut, sebagai dasar pengelolaan akun di Windows Server.",
        "contoh": r'''# PowerShell sebagai Administrator (server belum domain controller):
$pw = ConvertTo-SecureString "Belajar123!" -AsPlainText -Force
New-LocalUser -Name "belajar" -Password $pw -FullName "Siswa Belajar"
New-LocalGroup -Name "GrupBelajar" -Description "Grup latihan"
Add-LocalGroupMember -Group "GrupBelajar" -Member "belajar"
Get-LocalUser
Get-LocalGroupMember -Group "GrupBelajar"''',
        "catatan": "Bila server sudah menjadi domain controller, user/grup lokal tidak dipakai; gunakan user dan grup domain, misalnya New-ADUser dan New-ADGroup dari modul ActiveDirectory. Ganti contoh password dengan yang sesuai kebijakan lab.",
    },
    "win-file-sharing": {
        "tujuan": "Membuat folder bersama (SMB share) dengan permission yang jelas, supaya file bisa diakses dari komputer lain di jaringan lab.",
        "contoh": r'''# PowerShell sebagai Administrator:
New-Item -ItemType Directory -Path C:\Share\Belajar -Force
New-SmbShare -Name "Belajar" -Path C:\Share\Belajar -ChangeAccess "Everyone"
Get-SmbShare
Get-SmbShareAccess -Name "Belajar"''',
        "catatan": "Sesuaikan permission dengan instruksi guru; contoh Everyone hanya untuk latihan di lab tertutup. SMBv1 harus tetap nonaktif karena sudah usang dan tidak aman.",
    },
    "win-rdp-firewall": {
        "tujuan": "Mengaktifkan Remote Desktop dan membuka aturan firewall-nya, supaya server bisa diakses jarak jauh dengan aman di jaringan lab.",
        "contoh": r'''# PowerShell sebagai Administrator:
Set-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name fDenyTSConnections -Value 0
Enable-NetFirewallRule -DisplayGroup "Remote Desktop"
Get-Service TermService
Get-NetTCPConnection -LocalPort 3389 -State Listen''',
        "catatan": "Remote Desktop juga bisa diaktifkan lewat GUI Server Manager > Local Server > Remote Desktop. Pastikan hanya user yang berhak yang boleh login RDP, dan jangan expose port 3389 ke internet.",
    },
}
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_db_lock = threading.Lock()
_cond = threading.Condition()
_commands = {}
_waiters = {}
_rate = {}          # kunci -> [timestamps]
_rate_lock = threading.Lock()


def db():
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _add_column(conn, table, column, decl):
    cols = [r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)]
    if column not in cols:
        conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, column, decl))


def init_db():
    with _db_lock, db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS servers (
                id TEXT PRIMARY KEY,
                student_name TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL DEFAULT '',
                os TEXT NOT NULL DEFAULT '',
                agent_version TEXT NOT NULL DEFAULT '',
                token_hash TEXT NOT NULL,
                paired_at REAL NOT NULL,
                last_seen REAL NOT NULL,
                revoked_at REAL
            );
            CREATE TABLE IF NOT EXISTS pending (
                code TEXT PRIMARY KEY,
                hostname TEXT NOT NULL DEFAULT '',
                os TEXT NOT NULL DEFAULT '',
                agent_version TEXT NOT NULL DEFAULT '',
                last_seen REAL NOT NULL,
                claimed_server_id TEXT,
                token_once TEXT
            );
            CREATE TABLE IF NOT EXISTS results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server_id TEXT NOT NULL,
                lab TEXT NOT NULL,
                binary TEXT NOT NULL,
                checks_json TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                role TEXT NOT NULL DEFAULT 'siswa',
                name TEXT NOT NULL,
                class_name TEXT NOT NULL DEFAULT '',
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                verified_at REAL,
                disabled_at REAL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS email_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                purpose TEXT NOT NULL,
                code_hash TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                used_at REAL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_user_id INTEGER,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                detail TEXT NOT NULL DEFAULT '',
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS material_progress (
                user_id INTEGER NOT NULL,
                topic TEXT NOT NULL,
                read_at REAL NOT NULL,
                PRIMARY KEY (user_id, topic)
            );
            """
        )
        # Migrasi tahap 1 -> 2: kolom baru, data lama tidak disentuh.
        _add_column(conn, "servers", "owner_id", "INTEGER")
        _add_column(conn, "results", "user_id", "INTEGER")
        _add_column(conn, "results", "score", "INTEGER")
        conn.execute(
            "UPDATE results SET score = LENGTH(binary) - LENGTH(REPLACE(binary,'1',''))"
            " WHERE score IS NULL"
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_servers_owner ON servers(owner_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_results_user ON results(user_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_results_server ON results(server_id, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)")
    bootstrap_admin()


def hash_password(password):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 260000)
    return "pbkdf2_sha256$260000$%s$%s" % (salt.hex(), dk.hex())


def check_password(password, stored):
    try:
        _algo, iters, salt_hex, hash_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), int(iters))
        return hmac.compare_digest(dk.hex(), hash_hex)
    except Exception:
        return False


def bootstrap_admin():
    email = os.environ.get("LEARNHUB_ADMIN_EMAIL", "").strip().lower()
    password = os.environ.get("LEARNHUB_ADMIN_PASSWORD", "")
    name = os.environ.get("LEARNHUB_ADMIN_NAME", "Guru").strip() or "Guru"
    if not email or not password:
        return
    now = time.time()
    with _db_lock, db() as conn:
        row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if row:
            # Akun sudah ada: pastikan peran guru + terverifikasi, password
            # TIDAK ditimpa. Hapus env sesudah guru pertama dibuat.
            conn.execute(
                "UPDATE users SET role='guru', verified_at=COALESCE(verified_at,?),"
                " disabled_at=NULL WHERE id=?", (now, row["id"]))
        else:
            conn.execute(
                "INSERT INTO users (role,name,class_name,email,password_hash,"
                "verified_at,created_at) VALUES ('guru',?,'',?,?,?,?)",
                (name, email, hash_password(password), now, now))
            print("Akun guru pertama dibuat: " + email, flush=True)


def normalize_code(code):
    c = str(code or "").strip().upper().replace(" ", "")
    if c.startswith("LH-"):
        c = c[3:]
    elif c.startswith("LH"):
        c = c[2:]
    return "LH-" + c if c else ""


def token_hash(token):
    return hashlib.sha256(str(token).encode()).hexdigest()


def rate_limited(key, limit, window):
    now = time.time()
    with _rate_lock:
        hits = [t for t in _rate.get(key, []) if now - t < window]
        _rate[key] = hits
        return len(hits) >= limit


def rate_record(key):
    with _rate_lock:
        _rate.setdefault(key, []).append(time.time())


def audit(actor_id, action, target="", detail=""):
    with _db_lock, db() as conn:
        conn.execute(
            "INSERT INTO audit_log (actor_user_id,action,target,detail,created_at)"
            " VALUES (?,?,?,?,?)",
            (actor_id, action, str(target)[:200], str(detail)[:500], time.time()))


def smtp_configured():
    if not SMTP_HOST or not SMTP_FROM:
        return False
    if SMTP_HOST == "smtp.gmail.com" and not (SMTP_USER and SMTP_PASS):
        return False
    return True


def send_email(to_addr, subject, body):
    if not smtp_configured():
        return False, "smtp-belum-diatur"
    msg = EmailMessage()
    msg["From"] = SMTP_FROM
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        if SMTP_SSL or SMTP_PORT == 465:
            ctx = ssl.create_default_context()
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20, context=ctx) as s:
                if SMTP_USER:
                    s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=20) as s:
                if SMTP_TLS:
                    s.starttls(context=ssl.create_default_context())
                if SMTP_USER:
                    s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        return True, ""
    except Exception as e:  # jangan bocorkan detail SMTP ke siswa
        print("Kirim email gagal: %r" % (e,), flush=True)
        return False, "kirim-gagal"


def code_hash(user_id, purpose, code):
    return hashlib.sha256(("%s:%s:%s" % (user_id, purpose, code)).encode()).hexdigest()


def issue_email_code(user, purpose):
    """Buat + kirim kode 6 digit. Balik (status, dev_code).

    status: 'sent' | 'cooldown' | 'smtp-belum-diatur' | 'kirim-gagal'
    """
    now = time.time()
    with _db_lock, db() as conn:
        last = conn.execute(
            "SELECT created_at FROM email_codes WHERE user_id=? AND purpose=?"
            " ORDER BY id DESC LIMIT 1", (user["id"], purpose)).fetchone()
        recent = conn.execute(
            "SELECT COUNT(*) c FROM email_codes WHERE user_id=? AND purpose=?"
            " AND created_at > ?", (user["id"], purpose, now - 3600)).fetchone()["c"]
    if last and now - last["created_at"] < CODE_RESEND_COOLDOWN:
        return "cooldown", ""
    if recent >= 5:
        return "cooldown", ""
    code = "%06d" % secrets.randbelow(1000000)
    with _db_lock, db() as conn:
        conn.execute(
            "UPDATE email_codes SET used_at=? WHERE user_id=? AND purpose=?"
            " AND used_at IS NULL", (now, user["id"], purpose))
        conn.execute(
            "INSERT INTO email_codes (user_id,purpose,code_hash,created_at,expires_at)"
            " VALUES (?,?,?,?,?)",
            (user["id"], purpose, code_hash(user["id"], purpose, code), now, now + CODE_TTL))
    if purpose == "verify":
        subject = "Kode verifikasi Learnhub Kisvoca: " + code
        body = ("Halo %s,\n\nKode verifikasi akun Learnhub Kisvoca kamu: %s\n"
                "Kode berlaku %d menit. Jangan bagikan kode ini ke siapa pun.\n"
                % (user["name"], code, CODE_TTL // 60))
    else:
        subject = "Kode reset password Learnhub Kisvoca: " + code
        body = ("Halo %s,\n\nKode reset password Learnhub Kisvoca kamu: %s\n"
                "Kode berlaku %d menit. Bila kamu tidak meminta reset, abaikan email ini.\n"
                % (user["name"], code, CODE_TTL // 60))
    sent, err = send_email(user["email"], subject, body)
    dev = code if DEV_SHOW_CODE else ""
    if sent:
        return "sent", dev
    return err, dev


def verify_email_code(user, purpose, code):
    code = str(code or "").strip()
    now = time.time()
    with _db_lock, db() as conn:
        row = conn.execute(
            "SELECT * FROM email_codes WHERE user_id=? AND purpose=? AND used_at IS NULL"
            " ORDER BY id DESC LIMIT 1", (user["id"], purpose)).fetchone()
        if not row:
            return False, "Kode tidak ditemukan. Minta kode baru."
        if now > row["expires_at"]:
            conn.execute("UPDATE email_codes SET used_at=? WHERE id=?", (now, row["id"]))
            return False, "Kode sudah kedaluwarsa. Minta kode baru."
        if row["attempts"] >= CODE_MAX_ATTEMPTS:
            conn.execute("UPDATE email_codes SET used_at=? WHERE id=?", (now, row["id"]))
            return False, "Terlalu banyak percobaan. Minta kode baru."
        if not hmac.compare_digest(code_hash(user["id"], purpose, code), row["code_hash"]):
            conn.execute("UPDATE email_codes SET attempts=attempts+1 WHERE id=?", (row["id"],))
            return False, "Kode salah. Periksa lagi email kamu."
        conn.execute("UPDATE email_codes SET used_at=? WHERE id=?", (now, row["id"]))
    return True, ""


def queue_command(server_id, command):
    with _cond:
        _commands.setdefault(server_id, []).append(command)
        _cond.notify_all()


def server_row(server_id):
    with _db_lock, db() as conn:
        return conn.execute("SELECT * FROM servers WHERE id=?", (server_id,)).fetchone()


def auth_agent(server_id, token):
    row = server_row(server_id)
    if not row or row["revoked_at"]:
        return None
    if not hmac.compare_digest(token_hash(token), row["token_hash"]):
        return None
    return row


def user_public(u):
    return {"id": u["id"], "role": u["role"], "name": u["name"],
            "className": u["class_name"], "email": u["email"],
            "verified": bool(u["verified_at"]), "disabled": bool(u["disabled_at"])}



PAGE = r"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Learnhub Kisvoca — Belajar Linux Debian &amp; Windows Server</title>
<meta name="description" content="Learnhub Kisvoca adalah web belajar Linux Debian dan Windows Server untuk siswa: baca materi, kerjakan lab di VM, lalu validasi konfigurasi dengan hasil biner 1 benar dan 0 salah.">
<meta name="theme-color" content="#0e5f56">
<meta name="robots" content="__ROBOTS__">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Learnhub Kisvoca">
<meta property="og:title" content="Learnhub Kisvoca — Belajar Linux Debian &amp; Windows Server">
<meta property="og:description" content="Materi teks, lab di VM, dan validasi konfigurasi biner untuk siswa.">
<meta property="og:locale" content="id_ID">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='12' fill='%230e5f56'/%3E%3Ctext x='32' y='42' font-family='monospace' font-size='28' font-weight='700' fill='white' text-anchor='middle'%3E1/0%3C/text%3E%3C/svg%3E">
<style>
:root{
  --bg:#f5f3ee; --surface:#fffdf9; --surface-2:#efece4;
  --ink:#1d2622; --muted:#5d6a64; --line:#ddd7ca;
  --teal:#0e5f56; --teal-dark:#0a4a43; --teal-soft:#e2efec;
  --ok:#177245; --ok-bg:#e6f4ea; --bad:#b3261e; --bad-bg:#fbeae8;
  --radius:10px;
  --shadow:0 1px 2px rgba(29,38,34,.05),0 8px 24px -18px rgba(29,38,34,.35);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;background:var(--bg);color:var(--ink);
  font-family:system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  font-size:16px;line-height:1.6;-webkit-font-smoothing:antialiased;
}
a{color:var(--teal);text-underline-offset:3px}
a:hover{color:var(--teal-dark)}
button,input,select{font:inherit}
:focus-visible{outline:3px solid rgba(14,95,86,.45);outline-offset:2px;border-radius:4px}
.hidden{display:none!important}
.wrap{max-width:1080px;margin:0 auto;padding:0 20px}

/* ---------- header ---------- */
header.site{
  background:var(--surface);border-bottom:1px solid var(--line);
  position:sticky;top:0;z-index:20;
}
.header-in{display:flex;align-items:center;gap:16px;min-height:64px;padding-top:8px;padding-bottom:8px}
.brand{display:flex;align-items:center;gap:12px;text-decoration:none;color:var(--ink);flex:none}
.brand-mark{
  width:40px;height:40px;border-radius:9px;background:var(--teal);color:#fff;
  display:grid;place-items:center;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-weight:700;font-size:15px;letter-spacing:.5px;
}
.brand-name{font-size:20px;font-weight:700;letter-spacing:-.01em;line-height:1.15}
.brand-sub{font-size:12.5px;color:var(--muted);line-height:1.3}
.header-user{margin-left:auto;display:flex;align-items:center;gap:12px;min-width:0}
.whoami{font-size:14px;color:var(--muted);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:34vw}
.whoami b{color:var(--ink);font-weight:600}

/* ---------- nav ---------- */
nav.main{
  display:flex;gap:4px;overflow-x:auto;padding:10px 0 0;
  scrollbar-width:none;-webkit-overflow-scrolling:touch;
}
nav.main::-webkit-scrollbar{display:none}
nav.main button{
  flex:none;min-height:44px;padding:9px 16px;border:1px solid transparent;border-bottom:none;
  border-radius:9px 9px 0 0;background:transparent;color:var(--muted);
  font-weight:600;font-size:15px;cursor:pointer;
}
nav.main button:hover{color:var(--ink);background:var(--surface-2)}
nav.main button.active{
  color:var(--teal-dark);background:var(--bg);
  border-color:var(--line);box-shadow:inset 0 -2px 0 var(--bg);
  position:relative;top:1px;
}

main{padding:28px 0 72px}
h1{font-size:28px;line-height:1.25;letter-spacing:-.015em;margin:0 0 8px}
h2{font-size:20px;line-height:1.35;letter-spacing:-.01em;margin:0 0 6px}
h3{font-size:16.5px;margin:22px 0 6px}
.lede{color:var(--muted);max-width:62ch;margin:0 0 22px}
.eyebrow{
  font-size:12px;font-weight:700;letter-spacing:.09em;text-transform:uppercase;
  color:var(--teal);margin:0 0 6px;
}
.card{
  background:var(--surface);border:1px solid var(--line);border-radius:var(--radius);
  box-shadow:var(--shadow);padding:24px;margin:0 0 18px;
}
.card > p{margin-top:0}
.muted{color:var(--muted)} small{font-size:13.5px;color:var(--muted)}

/* ---------- form ---------- */
label.field{display:block;margin:16px 0 6px;font-size:14.5px;font-weight:600}
label.field:first-of-type{margin-top:4px}
input[type=text],input[type=email],input[type=password],input[type=search],select{
  width:100%;min-height:48px;padding:11px 14px;border:1px solid #c9c2b2;border-radius:8px;
  background:#fff;color:var(--ink);font-size:16px;
}
input::placeholder{color:#8a938e}
input:focus,select:focus{border-color:var(--teal);outline:3px solid rgba(14,95,86,.22);outline-offset:0}
input.code-input{
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:22px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;text-align:center;
  padding:14px;
}
input.pin-input{
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:24px;font-weight:700;letter-spacing:.35em;text-align:center;
}
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:8px;
  min-height:48px;padding:11px 22px;margin-top:18px;border:1px solid var(--teal);
  border-radius:8px;background:var(--teal);color:#fff;font-weight:600;font-size:15.5px;
  cursor:pointer;text-decoration:none;
}
.btn:hover{background:var(--teal-dark);border-color:var(--teal-dark);color:#fff}
.btn:disabled{background:#9db5b0;border-color:#9db5b0;cursor:wait}
.btn.ghost{background:transparent;color:var(--teal-dark);border-color:#b9cdc8}
.btn.ghost:hover{background:var(--teal-soft)}
.btn.small{min-height:44px;padding:8px 14px;margin:2px 4px 2px 0;font-size:14px}
.btn.block{width:100%}
.msg{margin-top:14px;font-size:14.5px;white-space:pre-wrap;min-height:0}
.msg:empty{margin-top:0}
.msg.err{color:var(--bad)} .msg.ok{color:var(--ok)}
.msg.err:not(:empty),.msg.ok:not(:empty){
  padding:11px 14px;border-radius:8px;border:1px solid;
}
.msg.err:not(:empty){background:var(--bad-bg);border-color:#efc4c0}
.msg.ok:not(:empty){background:var(--ok-bg);border-color:#bfe0cc}

/* ---------- auth ---------- */
.auth-grid{display:grid;grid-template-columns:1.05fr .95fr;gap:36px;align-items:start;margin-top:12px}
.auth-intro h1{font-size:34px}
.steps{list-style:none;margin:26px 0 0;padding:0;counter-reset:step}
.steps li{
  counter-increment:step;position:relative;padding:0 0 20px 52px;max-width:48ch;
}
.steps li::before{
  content:counter(step);position:absolute;left:0;top:1px;width:34px;height:34px;
  border-radius:50%;background:var(--teal-soft);color:var(--teal-dark);
  display:grid;place-items:center;font-weight:700;font-size:15px;
  border:1px solid #c4dbd6;
}
.steps b{display:block;font-size:16.5px}
.steps span{color:var(--muted);font-size:15px}
.binary-note{
  margin-top:6px;padding:16px 18px;background:var(--surface);border:1px solid var(--line);
  border-left:4px solid var(--teal);border-radius:8px;max-width:52ch;font-size:15px;
}
.binary-note code{font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:700}
.tabs{display:flex;gap:0;border:1px solid var(--line);border-radius:9px;overflow:hidden;margin-bottom:20px}
.tabs button{
  flex:1;min-height:48px;border:0;background:var(--surface-2);color:var(--muted);
  font-weight:600;font-size:15.5px;cursor:pointer;
}
.tabs button.active{background:var(--teal);color:#fff}
.auth-card h2{font-size:22px}
.auth-alt{margin:16px 0 0;font-size:14.5px}

/* ---------- dashboard / lists ---------- */
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-top:16px}
.stat{
  background:var(--bg);border:1px solid var(--line);border-radius:9px;padding:16px 18px;
}
.stat .num{font-size:26px;font-weight:700;line-height:1.2;letter-spacing:-.01em}
.stat .lbl{font-size:13px;font-weight:600;letter-spacing:.05em;text-transform:uppercase;color:var(--muted);margin-top:2px}
.stat .sub{font-size:14px;color:var(--muted);margin-top:4px}
.row-item{
  display:flex;align-items:center;gap:14px;flex-wrap:wrap;
  padding:14px 2px;border-top:1px solid var(--line);
}
.row-item:first-of-type{border-top:0}
.row-item .grow{flex:1;min-width:200px}
.row-item .title{font-weight:600}
.note{flex:1 1 100%}
.note summary{cursor:pointer;color:var(--teal);font-weight:600;padding:2px 0}
.note-body{margin-top:6px}
.note-body p{margin:6px 0;color:var(--muted)}
.note-code{
  background:var(--surface-2);border:1px solid var(--line);border-radius:8px;
  padding:12px 14px;overflow-x:auto;max-width:100%;
  font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;line-height:1.55;
}
.note-warn{border-left:3px solid var(--teal);padding-left:10px}
.chip{
  display:inline-flex;align-items:center;gap:7px;padding:3px 11px;border-radius:999px;
  font-size:13px;font-weight:600;border:1px solid var(--line);background:var(--surface-2);color:var(--muted);
}
.chip.on{background:var(--ok-bg);border-color:#bfe0cc;color:var(--ok)}
.chip.done{background:var(--teal-soft);border-color:#c4dbd6;color:var(--teal-dark)}
.dot{width:9px;height:9px;border-radius:50%;background:#a8a294;flex:none}
.dot.on{background:var(--ok)}
.progress{height:8px;border-radius:99px;background:var(--surface-2);overflow:hidden;margin-top:10px}
.progress i{display:block;height:100%;background:var(--teal);border-radius:99px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:700;letter-spacing:.08em}

/* ---------- validasi ---------- */
.pair-grid{display:grid;grid-template-columns:1fr auto;gap:14px;align-items:end}
.pair-grid .btn{margin-top:0;min-height:56px;padding-left:28px;padding-right:28px}
.server-pick{display:flex;align-items:center;gap:12px;flex-wrap:wrap;padding:14px 2px;border-top:1px solid var(--line)}
.server-pick:first-of-type{border-top:0}
.server-pick label{display:flex;align-items:center;gap:10px;font-weight:600;cursor:pointer;min-height:44px}
.server-pick input[type=radio]{width:20px;height:20px;accent-color:var(--teal);flex:none}
.validate-bar{display:grid;grid-template-columns:1fr auto;gap:14px;align-items:end;margin-top:18px;padding-top:18px;border-top:1px solid var(--line)}
.validate-bar .btn{margin-top:0;min-height:52px}
.binary{
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  font-size:clamp(44px,11vw,72px);font-weight:700;letter-spacing:.16em;
  text-align:center;line-height:1.15;margin:22px 0 6px;
}
.binary .b1{color:var(--ok)} .binary .b0{color:var(--bad)}
.score-line{text-align:center;color:var(--muted);margin:0 0 14px;font-size:15px}
.check{
  display:flex;gap:14px;align-items:flex-start;
  padding:13px 2px;border-top:1px solid var(--line);font-size:15px;
}
.check .bit{
  flex:none;width:30px;height:30px;border-radius:8px;display:grid;place-items:center;
  font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:700;font-size:16px;margin-top:1px;
}
.check .bit.b1{background:var(--ok-bg);color:var(--ok);border:1px solid #bfe0cc}
.check .bit.b0{background:var(--bad-bg);color:var(--bad);border:1px solid #efc4c0}
.check .detail{color:var(--muted);font-size:14px}
.empty{
  padding:22px;border:1px dashed #c9c2b2;border-radius:9px;color:var(--muted);
  text-align:center;font-size:15px;background:var(--bg);
}

/* ---------- guru ---------- */
.guru-tools{display:grid;grid-template-columns:1.4fr 1fr auto auto;gap:14px;align-items:end;margin-bottom:8px}
.guru-tools .btn{margin-top:0}
.table-wrap{overflow-x:auto;margin:0 -24px;padding:0 24px}
table{width:100%;border-collapse:collapse;font-size:14.5px;min-width:820px}
th{
  text-align:left;font-size:12px;font-weight:700;letter-spacing:.07em;text-transform:uppercase;
  color:var(--muted);padding:10px 10px 8px;border-bottom:2px solid var(--line);white-space:nowrap;
}
td{padding:12px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr:hover{background:#faf8f2}
td .sub{display:block;color:var(--muted);font-size:13px}
td .binary-cell{font-family:ui-monospace,Menlo,Consolas,monospace;font-weight:700;letter-spacing:.1em;font-size:16px}
td .actions{display:flex;flex-wrap:wrap;gap:2px}
td .actions .btn{margin:2px 2px 2px 0}

footer.site{border-top:1px solid var(--line);padding:22px 0 34px;color:var(--muted);font-size:14px}
footer.site .wrap{display:flex;gap:10px;flex-wrap:wrap;justify-content:space-between}

/* ---------- responsif ---------- */
@media (max-width:860px){
  .auth-grid{grid-template-columns:1fr;gap:8px}
  .auth-intro h1{font-size:28px}
  .steps{display:none}
  .guru-tools{grid-template-columns:1fr 1fr}
}
@media (max-width:640px){
  .wrap{padding:0 16px}
  main{padding-top:20px}
  .brand-sub{display:none}
  .whoami{max-width:26vw}
  .card{padding:20px 18px}
  .stats{grid-template-columns:1fr}
  .pair-grid,.validate-bar{grid-template-columns:1fr}
  .pair-grid .btn,.validate-bar .btn{width:100%}
  .guru-tools{grid-template-columns:1fr}
  .guru-tools .btn{width:100%}
  /* tabel guru jadi kartu bertumpuk */
  .table-wrap{overflow:visible;margin:0;padding:0}
  table{min-width:0}
  thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
  tbody tr{
    display:block;border:1px solid var(--line);border-radius:9px;
    padding:12px 16px;margin:0 0 12px;background:#fff;
  }
  tbody tr:hover{background:#fff}
  td{display:flex;justify-content:space-between;gap:18px;padding:7px 0;border-bottom:1px solid #eee9dc;text-align:right}
  td:last-child{border-bottom:0}
  td::before{
    content:attr(data-label);font-size:12px;font-weight:700;letter-spacing:.06em;
    text-transform:uppercase;color:var(--muted);text-align:left;padding-top:3px;flex:none;
  }
  td .actions{justify-content:flex-end}
}
@media (prefers-reduced-motion:reduce){
  html{scroll-behavior:auto}
}
</style>
</head>
<body>

<header class="site">
  <div class="wrap">
    <div class="header-in">
      <a class="brand" href="/" aria-label="Learnhub Kisvoca, ke halaman utama">
        <span class="brand-mark" aria-hidden="true">1/0</span>
        <span>
          <span class="brand-name">Learnhub Kisvoca</span><br>
          <span class="brand-sub">Lab Linux Debian &amp; Windows Server untuk siswa</span>
        </span>
      </a>
      <div class="header-user hidden" id="headerUser">
        <span class="whoami" id="whoami"></span>
        <button class="btn ghost small" id="logoutBtn" type="button">Keluar</button>
      </div>
    </div>
    <nav class="main hidden" id="mainNav" aria-label="Menu utama">
      <button type="button" data-page="dashboard" class="active" aria-current="page">Dashboard</button>
      <button type="button" data-page="materi">Materi</button>
      <button type="button" data-page="lab">Lab</button>
      <button type="button" data-page="validasi">Validasi</button>
      <button type="button" data-page="riwayat">Riwayat</button>
      <button type="button" data-page="guru" id="navGuru" class="hidden">Guru</button>
    </nav>
  </div>
</header>

<main class="wrap">

<!-- ================= masuk / daftar ================= -->
<section id="authView" class="hidden" aria-label="Masuk atau daftar">
  <div class="auth-grid">
    <div class="auth-intro">
      <p class="eyebrow">Belajar Linux Debian &amp; Windows Server</p>
      <h1>Baca materi, kerjakan lab, buktikan konfigurasimu.</h1>
      <p class="lede">Setiap lab dicek langsung di VM-mu. Hasilnya biner:
        <strong>1 berarti benar, 0 berarti masih salah</strong> — lengkap dengan
        keterangan bagian mana yang perlu diperbaiki.</p>
      <ol class="steps">
        <li><b>Daftar dan verifikasi email</b>
          <span>Akunmu menyimpan progres materi dan hasil validasi atas namamu sendiri.</span></li>
        <li><b>Hubungkan VM dari console</b>
          <span>Baca kode pairing yang tampil di console VM, masukkan ke web. Tanpa SSH, tanpa perintah panjang.</span></li>
        <li><b>Validasi konfigurasi</b>
          <span>Pilih lab, klik Validasi, lihat bit mana yang masih 0 lalu perbaiki di VM.</span></li>
      </ol>
      <p class="binary-note">Contoh hasil lab: <code>11101</code> — empat cek benar,
        satu cek masih salah. Detailnya menunjukkan target dan hasil di server,
        jadi kamu tahu persis yang harus dibetulkan.</p>
    </div>

    <div class="card auth-card">
      <div class="tabs" role="tablist" aria-label="Pilih masuk atau daftar">
        <button type="button" id="tabLogin" class="active" role="tab" aria-selected="true">Masuk</button>
        <button type="button" id="tabRegister" role="tab" aria-selected="false">Daftar</button>
      </div>

      <form id="loginForm" novalidate>
        <h2>Masuk</h2>
        <label class="field" for="liEmail">Email</label>
        <input id="liEmail" type="email" autocomplete="username" placeholder="nama@email.com">
        <label class="field" for="liPass">Password</label>
        <input id="liPass" type="password" autocomplete="current-password" placeholder="Password kamu">
        <button class="btn block" id="loginBtn" type="submit">Masuk</button>
        <p class="auth-alt"><a href="#" id="forgotLink">Lupa password?</a></p>
      </form>

      <form id="registerForm" class="hidden" novalidate>
        <h2>Buat akun siswa</h2>
        <p class="muted" style="margin:0">Kode verifikasi akan dikirim ke emailmu.</p>
        <label class="field" for="rgName">Nama lengkap</label>
        <input id="rgName" type="text" autocomplete="name" placeholder="Nama sesuai daftar hadir">
        <label class="field" for="rgClass">Kelas</label>
        <input id="rgClass" type="text" placeholder="mis. X TKJ 1">
        <label class="field" for="rgEmail">Email</label>
        <input id="rgEmail" type="email" autocomplete="email" placeholder="nama@email.com">
        <label class="field" for="rgPass">Password</label>
        <input id="rgPass" type="password" autocomplete="new-password" placeholder="Minimal 8 karakter">
        <button class="btn block" id="registerBtn" type="submit">Daftar</button>
      </form>

      <form id="verifyForm" class="hidden" novalidate>
        <h2>Verifikasi email</h2>
        <p class="muted" style="margin:0">Kami mengirim kode 6 digit ke emailmu. Kode berlaku 15 menit.</p>
        <label class="field" for="vfEmail">Email</label>
        <input id="vfEmail" type="email" autocomplete="email">
        <label class="field" for="vfCode">Kode verifikasi</label>
        <input id="vfCode" class="pin-input" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="------">
        <button class="btn block" id="verifyBtn" type="submit">Verifikasi</button>
        <button class="btn ghost block" id="resendBtn" type="button">Kirim ulang kode</button>
      </form>

      <form id="resetForm" class="hidden" novalidate>
        <h2>Reset password</h2>
        <p class="muted" style="margin:0">Minta kode reset ke emailmu, lalu buat password baru.</p>
        <label class="field" for="rsEmail">Email</label>
        <input id="rsEmail" type="email" autocomplete="email">
        <button class="btn ghost block" id="resetReqBtn" type="button">Kirim kode reset</button>
        <label class="field" for="rsCode">Kode reset</label>
        <input id="rsCode" class="pin-input" type="text" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="------">
        <label class="field" for="rsPass">Password baru</label>
        <input id="rsPass" type="password" autocomplete="new-password" placeholder="Minimal 8 karakter">
        <button class="btn block" id="resetBtn" type="submit">Ganti password</button>
      </form>

      <div class="msg" id="authMsg" role="status" aria-live="polite"></div>
    </div>
  </div>
</section>

<!-- ================= aplikasi ================= -->
<section id="appView" class="hidden">

  <div id="page-dashboard" class="page">
    <p class="eyebrow">Dashboard</p>
    <h1 id="dashHello">Halo</h1>
    <p class="lede">Ringkasan server, progres materi, dan hasil validasi terakhirmu.</p>
    <div class="card"><div id="dashSummary">Memuat…</div></div>
  </div>

  <div id="page-materi" class="page hidden">
    <p class="eyebrow">Materi</p>
    <h1>Materi Linux Debian &amp; Windows Server</h1>
    <p class="lede">Buka catatan tiap topik untuk membaca tujuan dan contoh konfigurasinya, lalu tandai yang sudah kamu baca; progresnya tersimpan di akunmu. Contoh memakai target bawaan agen — sesuaikan dengan instruksi guru bila berbeda.</p>
    <div class="card"><div id="topicList">Memuat…</div></div>
  </div>

  <div id="page-lab" class="page hidden">
    <p class="eyebrow">Lab</p>
    <h1>Lab Linux Debian &amp; Windows Server</h1>
    <p class="lede">Buka contoh konfigurasi tiap lab, kerjakan di VM-mu, lalu validasi hasilnya. Contoh memakai target bawaan agen — sesuaikan dengan instruksi guru bila berbeda.</p>
    <div class="card"><div id="labList">Memuat…</div></div>
  </div>

  <div id="page-validasi" class="page hidden">
    <p class="eyebrow">Validasi</p>
    <h1>Validasi konfigurasi</h1>
    <p class="lede">Hubungkan VM-mu sekali dengan kode dari console, sesudah itu tinggal pilih lab dan klik Validasi.</p>

    <div class="card">
      <h2>Catatan validasi server</h2>
      <p class="muted">Syarat: akunmu sudah terverifikasi, VM sudah menyala, agen Learnhub Kisvoca di VM berjalan, dan VM berada di jaringan lab yang sama dengan server Learnhub Kisvoca.</p>
      <p class="muted"><strong>Install agen dulu (sekali per VM).</strong> Kalau VM-mu belum ada agennya, jalankan perintah ini di VM sebagai root/sudo. Waktu download, VM perlu internet; sesudah agen terpasang, validasi hanya butuh jaringan lab.</p>
      <pre style="background:var(--surface-2);border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;line-height:1.55">cd /tmp
wget pingfromsaiko.github.io/learnhub-apt/b.deb
sudo apt install ./b.deb
printf '%s' '{"serverUrl":"http://192.168.178.7:8080"}' | sudo tee /etc/learnhub-agent/config.json
sudo systemctl restart learnhub-agent
learnhub-agent-code</pre>
      <p class="muted">Ganti <strong>192.168.178.7</strong> dengan IP server Learnhub Kisvoca yang diberikan guru. Perintah terakhir menampilkan kode pairing <strong>LH-XXXX</strong> untuk dimasukkan di bawah. Kalau kode tidak tampil, cek <strong>systemctl status learnhub-agent --no-pager</strong>.</p>
      <p class="muted"><strong>Untuk VM Windows Server</strong>, install agen versi Windows dari PowerShell sebagai Administrator:</p>
      <pre style="background:var(--surface-2);border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;line-height:1.55">Invoke-WebRequest https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/windows-agent/install.ps1 -OutFile $env:TEMP\install-learnhub.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\install-learnhub.ps1 -ServerUrl http://192.168.178.7:8080</pre>
      <p class="muted">Sesudah terpasang, kode pairing <strong>LH-XXXX</strong> tampil di PowerShell. Untuk melihat kode lagi: <strong>powershell -ExecutionPolicy Bypass -File C:\ProgramData\LearnhubKisvoca\learnhub-agent.ps1 -ShowCode</strong>. Daftar lab di bawah menyesuaikan sistem operasi server yang terhubung: lab Linux Debian untuk VM Debian, lab Windows Server untuk VM Windows Server.</p>
      <ol style="margin:8px 0;padding-left:22px">
        <li>Nyalakan VM, lalu baca kode pairing <strong>LH-XXXX</strong> yang tampil di console VM.</li>
        <li>Masukkan kode itu di kolom <strong>Kode pairing dari console VM</strong> di bawah, lalu klik <strong>Hubungkan Server</strong>.</li>
        <li>Pastikan status server berubah jadi <strong>Online</strong>. Artinya VM sudah terikat ke akunmu.</li>
        <li>Kerjakan konfigurasi lab di VM sesuai materi.</li>
        <li>Pilih lab yang mau dicek, lalu klik <strong>Validasi Sekarang</strong>.</li>
        <li>Baca hasilnya: <strong>1 = benar, 0 = masih salah</strong>. Contoh <strong>11101</strong> artinya empat cek benar dan satu cek masih salah; detailnya menunjukkan bagian yang perlu diperbaiki.</li>
        <li>Perbaiki konfigurasi di VM, lalu validasi lagi. Hasil terakhirmu tercatat di <strong>Riwayat</strong> dan terlihat guru di dashboard.</li>
      </ol>
      <p class="muted"><strong>Kalau bermasalah:</strong> kode pairing tidak ditemukan berarti VM/agen belum jalan atau alamat server di konfigurasi agen salah, laporkan ke guru. Server <strong>Offline</strong> berarti VM mati atau agen tidak menjangkau server; nyalakan VM dan tunggu sebentar, agen menyambung lagi sendiri tanpa pairing ulang. Kalau salah menghubungkan VM, putuskan server dari halaman ini; agen akan menampilkan kode pairing baru.</p>
      <p class="muted">Kode <strong>LH-XXXX</strong> jangan dibagikan ke siswa lain, karena server yang terhubung tercatat atas nama akun yang memasukkan kodenya.</p>
    </div>

    <div class="card">
      <h2>Hubungkan server</h2>
      <p class="muted">Nyalakan VM, baca kode pairing yang tampil di console-nya, lalu masukkan di sini. Server akan terikat ke akunmu.</p>
      <form id="pairForm" novalidate>
        <div class="pair-grid">
          <div>
            <label class="field" for="pairCode">Kode pairing dari console VM</label>
            <input id="pairCode" class="code-input" type="text" placeholder="LH-XXXX"
                   autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="12">
          </div>
          <button class="btn" id="pairBtn" type="submit">Hubungkan Server</button>
        </div>
      </form>
      <div class="msg" id="pairMsg" role="status" aria-live="polite"></div>
    </div>

    <div class="card">
      <h2>Server terhubung</h2>
      <div id="servers">Memuat…</div>
      <div class="validate-bar">
        <div>
          <label class="field" for="labSelect" style="margin-top:0">Lab yang divalidasi</label>
          <select id="labSelect">__LAB_OPTIONS__</select>
        </div>
        <button class="btn" id="validateBtn" type="button">Validasi Sekarang</button>
      </div>
      <div class="msg" id="valMsg" role="status" aria-live="polite"></div>
      <div id="valResult" aria-live="polite"></div>
    </div>
  </div>

  <div id="page-riwayat" class="page hidden">
    <p class="eyebrow">Riwayat</p>
    <h1>Riwayat validasi</h1>
    <p class="lede">Hasil validasi terakhirmu, dari yang paling baru.</p>
    <div class="card"><div id="history">Memuat…</div></div>
  </div>

  <div id="page-guru" class="page hidden">
    <p class="eyebrow">Khusus guru</p>
    <h1>Dashboard guru</h1>
    <p class="lede">Semua siswa dalam satu daftar: hasil validasi terakhir, skor, dan status servernya.</p>
    <div class="card">
      <div class="guru-tools">
        <div>
          <label class="field" for="guruQ" style="margin-top:0">Cari nama, kelas, atau email</label>
          <input id="guruQ" type="search" placeholder="Ketik untuk mencari">
        </div>
        <div>
          <label class="field" for="guruLab" style="margin-top:0">Filter lab terakhir</label>
          <select id="guruLab"><option value="">Semua lab</option>__LAB_OPTIONS__</select>
        </div>
        <button class="btn ghost" id="guruRefresh" type="button">Muat ulang</button>
        <a class="btn" href="/api/teacher/export.csv" download>Ekspor CSV</a>
      </div>
      <div class="msg" id="guruMsg" role="status" aria-live="polite"></div>
      <div class="table-wrap">
        <table>
          <caption class="hidden">Daftar semua siswa beserta hasil validasi terakhir</caption>
          <thead><tr>
            <th scope="col">Nama</th><th scope="col">Kelas</th><th scope="col">Lab terakhir</th>
            <th scope="col">Biner</th><th scope="col">Skor</th><th scope="col">Waktu</th>
            <th scope="col">Server</th><th scope="col">Akun</th><th scope="col">Aksi</th>
          </tr></thead>
          <tbody id="guruRows"></tbody>
        </table>
      </div>
      <div id="legacyBox"></div>
    </div>
  </div>

</section>
</main>

<footer class="site">
  <div class="wrap">
    <span>Learnhub Kisvoca — dibuat oleh Ida Bagus · <a href="mailto:saikooopss9@gmail.com">saikooopss9@gmail.com</a></span>
    <span>Hasil biner: <span class="mono">1</span> benar · <span class="mono">0</span> salah</span>
  </div>
</footer>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let me=null, selectedServer=null, statusData=null;
const TOPICS=__TOPICS_JSON__, LABS=__LABS_JSON__, NOTES=__NOTES_JSON__;
function noteHtml(id){
  const n=NOTES[id]; if(!n) return '';
  return '<details class="note"><summary>Catatan &amp; contoh konfigurasi</summary>'+
    '<div class="note-body"><p>'+esc(n.tujuan)+'</p>'+
    '<pre class="note-code">'+esc(n.contoh)+'</pre>'+
    (n.catatan?'<p class="note-warn">'+esc(n.catatan)+'</p>':'')+
    '</div></details>';
}
const PAGE_TITLES={dashboard:'Dashboard',materi:'Materi',lab:'Lab',validasi:'Validasi',riwayat:'Riwayat',guru:'Dashboard Guru'};
async function api(path,body){
  const r=await fetch(path,{method:body?'POST':'GET',
    headers:{'Content-Type':'application/json','X-LearnHub':'1'},
    body:body?JSON.stringify(body):undefined});
  const data=await r.json().catch(()=>({}));
  if(!r.ok) throw new Error(data.error||('HTTP '+r.status));
  return data;
}
function setMsg(id,t,ok){const el=$(id);el.textContent=t;el.className='msg '+(ok?'ok':'err');}
function authMsg(t,ok){setMsg('authMsg',t,ok);}
function showAuth(which){
  $('authView').classList.remove('hidden');$('appView').classList.add('hidden');
  $('headerUser').classList.add('hidden');$('mainNav').classList.add('hidden');
  $('loginForm').classList.toggle('hidden',which!=='login');
  $('registerForm').classList.toggle('hidden',which!=='register');
  $('verifyForm').classList.toggle('hidden',which!=='verify');
  $('resetForm').classList.toggle('hidden',which!=='reset');
  $('tabLogin').classList.toggle('active',which==='login');
  $('tabRegister').classList.toggle('active',which==='register');
  $('tabLogin').setAttribute('aria-selected',which==='login');
  $('tabRegister').setAttribute('aria-selected',which==='register');
  document.title='Learnhub Kisvoca — Belajar Linux Debian & Windows Server';
}
$('tabLogin').onclick=()=>showAuth('login');
$('tabRegister').onclick=()=>showAuth('register');
$('forgotLink').onclick=e=>{e.preventDefault();showAuth('reset');};
$('registerForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await api('/api/auth/register',{name:$('rgName').value,className:$('rgClass').value,
      email:$('rgEmail').value,password:$('rgPass').value});
    $('vfEmail').value=$('rgEmail').value;showAuth('verify');
    authMsg(d.message+(d.devCode?('\n[Kode mode dev: '+d.devCode+']'):''),true);
  }catch(err){authMsg(err.message);}
};
$('resendBtn').onclick=async()=>{
  try{const d=await api('/api/auth/resend',{email:$('vfEmail').value});
    authMsg(d.message+(d.devCode?('\n[Kode mode dev: '+d.devCode+']'):''),true);}
  catch(err){authMsg(err.message);}
};
$('verifyForm').onsubmit=async e=>{
  e.preventDefault();
  try{await api('/api/auth/verify',{email:$('vfEmail').value,code:$('vfCode').value});
    showAuth('login');$('liEmail').value=$('vfEmail').value;
    authMsg('Email terverifikasi. Silakan masuk.',true);}
  catch(err){authMsg(err.message);}
};
$('loginForm').onsubmit=async e=>{
  e.preventDefault();
  try{const d=await api('/api/auth/login',{email:$('liEmail').value,password:$('liPass').value});
    me=d.user;enterApp();}
  catch(err){
    if(/verifikasi/i.test(err.message)){$('vfEmail').value=$('liEmail').value;showAuth('verify');}
    authMsg(err.message);}
};
$('resetReqBtn').onclick=async()=>{
  try{const d=await api('/api/auth/reset-request',{email:$('rsEmail').value});
    authMsg(d.message+(d.devCode?('\n[Kode mode dev: '+d.devCode+']'):''),true);}
  catch(err){authMsg(err.message);}
};
$('resetForm').onsubmit=async e=>{
  e.preventDefault();
  try{await api('/api/auth/reset-confirm',{email:$('rsEmail').value,code:$('rsCode').value,
      password:$('rsPass').value});
    showAuth('login');authMsg('Password diganti. Silakan masuk.',true);}
  catch(err){authMsg(err.message);}
};
$('logoutBtn').onclick=async()=>{await api('/api/auth/logout',{}).catch(()=>{});me=null;showAuth('login');};

function showPage(page){
  document.querySelectorAll('#mainNav button[data-page]').forEach(b=>{
    const on=b.dataset.page===page;
    b.classList.toggle('active',on);
    if(on)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.page').forEach(p=>
    p.classList.toggle('hidden',p.id!=='page-'+page));
  document.title=(PAGE_TITLES[page]||'Learnhub Kisvoca')+' — Learnhub Kisvoca';
  if(page==='guru') loadGuru();
  refresh();
}
document.querySelectorAll('#mainNav button[data-page]').forEach(b=>
  b.onclick=()=>showPage(b.dataset.page));

function enterApp(){
  $('authView').classList.add('hidden');$('appView').classList.remove('hidden');
  $('headerUser').classList.remove('hidden');$('mainNav').classList.remove('hidden');
  $('whoami').innerHTML='<b>'+esc(me.name)+'</b>'+
    (me.className?' · '+esc(me.className):'')+(me.role==='guru'?' · Guru':'');
  $('navGuru').classList.toggle('hidden',me.role!=='guru');
  $('dashHello').textContent='Halo, '+me.name;
  showPage('dashboard');
}

$('pairForm').onsubmit=async e=>{
  e.preventDefault();
  $('pairMsg').textContent='Menghubungkan…';$('pairMsg').className='msg';
  try{
    const d=await api('/api/pair',{code:$('pairCode').value});
    selectedServer=d.server.id;$('pairCode').value='';
    setMsg('pairMsg','Terhubung: '+d.server.hostname+' atas nama '+me.name+'. Servermu sekarang Online.',true);
    refresh();
  }catch(err){setMsg('pairMsg',err.message);}
};
$('validateBtn').onclick=async()=>{
  if(!selectedServer){setMsg('valMsg','Hubungkan atau pilih server dulu.');return;}
  $('validateBtn').disabled=true;
  $('valMsg').textContent='Memvalidasi konfigurasi di VM-mu…';$('valMsg').className='msg';
  try{
    const d=await api('/api/validate',{serverId:selectedServer,lab:$('labSelect').value,targets:{}});
    const bits=d.result.binary.split('').map(b=>'<span class="b'+b+'">'+b+'</span>').join('');
    $('valResult').innerHTML='<div class="binary" aria-label="Hasil biner '+esc(d.result.binary)+'">'+bits+'</div>'+
      '<p class="score-line">Skor '+d.result.score+' dari '+d.result.binary.length+' cek benar</p>'+
      d.result.checks.map(c=>
        '<div class="check"><span class="bit b'+esc(c.value)+'" aria-hidden="true">'+esc(c.value)+'</span>'+
        '<div><b>'+esc(c.label)+'</b> — '+(String(c.value)==='1'?'benar':'masih salah')+
        '<div class="detail">'+esc(c.detail)+'</div></div></div>').join('');
    setMsg('valMsg','Selesai: '+d.result.binary+' (skor '+d.result.score+'/'+d.result.binary.length+')',true);
  }catch(err){setMsg('valMsg',err.message);}
  $('validateBtn').disabled=false;refresh();
};

function fillLabs(){
  const srv=((statusData&&statusData.servers)||[]).find(s=>String(s.id)===String(selectedServer));
  const win=!!(srv&&/windows/i.test(srv.os||''));
  const list=LABS.filter(l=>win?l[0].indexOf('win-')===0:l[0].indexOf('win-')!==0);
  const cur=$('labSelect').value;
  $('labSelect').innerHTML=list.map(l=>'<option value="'+esc(l[0])+'">'+esc(l[1])+'</option>').join('');
  if(list.some(l=>l[0]===cur))$('labSelect').value=cur;
}
async function refresh(){
  if(!me) return;
  try{
    statusData=await api('/api/status');
    const d=statusData;
    $('servers').innerHTML=d.servers.length?d.servers.map(s=>
      '<div class="server-pick">'+
      '<span class="dot'+(s.online?' on':'')+'" aria-hidden="true"></span>'+
      '<label><input type="radio" name="srv" value="'+esc(s.id)+'" '+(selectedServer===s.id?'checked':'')+'>'+
      esc(s.hostname)+'</label>'+
      '<span class="chip'+(s.online?' on':'')+'">'+(s.online?'Online':'Offline')+'</span>'+
      '<small>'+esc(s.os)+' · atas nama '+esc(s.studentName||'-')+
      (s.className?' ('+esc(s.className)+')':'')+'</small>'+
      '<span style="flex:1"></span>'+
      '<button type="button" class="btn ghost small" onclick="unpairServer(\''+esc(s.id)+'\')">Putuskan</button></div>').join('')
      :'<div class="empty">Belum ada server terhubung.<br>Masukkan kode pairing dari console VM-mu di atas.</div>';
    document.querySelectorAll('input[name=srv]').forEach(r=>r.onchange=()=>{selectedServer=r.value;fillLabs();});
    if(!selectedServer&&d.servers.length)selectedServer=d.servers[0].id;
    fillLabs();
    $('history').innerHTML=d.results.length?d.results.map(r=>
      '<div class="row-item"><span class="mono" style="font-size:19px">'+esc(r.binary)+'</span>'+
      '<div class="grow"><span class="title">'+esc(r.lab)+'</span>'+
      '<div><small>'+esc(r.hostname)+' · skor '+r.score+'/'+r.binary.length+' · '+
      new Date(r.createdAt*1000).toLocaleString('id-ID')+'</small></div></div></div>').join('')
      :'<div class="empty">Belum ada hasil validasi. Hubungkan server lalu validasi lab pertamamu.</div>';
    const online=d.servers.filter(s=>s.online).length;
    const last=d.results[0];
    const pct=TOPICS.length?Math.round(d.materialRead.length/TOPICS.length*100):0;
    $('dashSummary').innerHTML='<div class="stats">'+
      '<div class="stat"><div class="num">'+online+'/'+d.servers.length+'</div>'+
      '<div class="lbl">Server Online</div><div class="sub">'+
      (d.servers.length?'dari '+d.servers.length+' server terhubung':'belum ada server terhubung')+'</div></div>'+
      '<div class="stat"><div class="num">'+d.materialRead.length+'/'+TOPICS.length+'</div>'+
      '<div class="lbl">Materi dibaca</div><div class="progress" role="progressbar" aria-valuenow="'+pct+'" aria-valuemin="0" aria-valuemax="100" aria-label="Progres materi"><i style="width:'+pct+'%"></i></div></div>'+
      '<div class="stat"><div class="num mono">'+(last?esc(last.binary):'—')+'</div>'+
      '<div class="lbl">Validasi terakhir</div><div class="sub">'+
      (last?esc(last.lab)+' · skor '+last.score+'/'+last.binary.length:'belum ada hasil')+'</div></div>'+
      '</div>';
    $('topicList').innerHTML=TOPICS.map(t=>{
      const read=d.materialRead.includes(t[0]);
      return '<div class="row-item"><div class="grow"><span class="title">'+esc(t[1])+'</span></div>'+
        (read?'<span class="chip done">Sudah dibaca</span>':
        '<button type="button" class="btn ghost small" onclick="markRead(\''+t[0]+'\')">Tandai selesai dibaca</button>')+
        noteHtml(t[0])+'</div>';
    }).join('');
    $('labList').innerHTML=LABS.map(l=>
      '<div class="row-item"><div class="grow"><span class="title">'+esc(l[1])+'</span></div>'+
      '<button type="button" class="btn ghost small" onclick="gotoLab(\''+l[0]+'\')">Validasi lab ini</button>'+
      noteHtml(l[0])+'</div>').join('');
  }catch(err){
    if(/masuk|login|sesi/i.test(err.message)){me=null;showAuth('login');}
  }
}
window.markRead=async topic=>{await api('/api/material/read',{topic});refresh();};
window.gotoLab=lab=>{$('labSelect').value=lab;showPage('validasi');};
window.unpairServer=async id=>{
  if(!confirm('Putuskan server ini? Agen akan menampilkan kode pairing baru.'))return;
  await api('/api/unpair',{serverId:id});
  if(selectedServer===id)selectedServer=null;refresh();
};

async function loadGuru(){
  try{
    const q=encodeURIComponent($('guruQ').value),lab=encodeURIComponent($('guruLab').value);
    const d=await api('/api/teacher/students?q='+q+'&lab='+lab);
    $('guruRows').innerHTML=d.students.map(s=>'<tr>'+
      '<td data-label="Nama"><b>'+esc(s.name)+'</b><span class="sub">'+esc(s.email)+'</span></td>'+
      '<td data-label="Kelas">'+esc(s.className||'-')+'</td>'+
      '<td data-label="Lab terakhir">'+esc(s.lastLab||'-')+'</td>'+
      '<td data-label="Biner"><span class="binary-cell">'+esc(s.lastBinary||'-')+'</span></td>'+
      '<td data-label="Skor">'+(s.lastBinary?(s.lastScore+'/'+s.lastBinary.length):'-')+'</td>'+
      '<td data-label="Waktu">'+(s.lastAt?new Date(s.lastAt*1000).toLocaleString('id-ID'):'-')+'</td>'+
      '<td data-label="Server"><span class="chip'+(s.online?' on':'')+'"><span class="dot'+(s.online?' on':'')+'" aria-hidden="true"></span>'+
        (s.online?'Online':(s.serverHostname?'Offline':'belum ada'))+'</span>'+
        (s.serverHostname?'<span class="sub">'+esc(s.serverHostname)+'</span>':'')+'</td>'+
      '<td data-label="Akun">'+(s.disabled?'Nonaktif':(s.verified?'Aktif':'Belum verifikasi'))+'</td>'+
      '<td data-label="Aksi"><span class="actions">'+
       (s.verified?'':'<button type="button" class="btn small" onclick="guruAction('+s.id+',\'activate\')">Aktifkan</button>')+
       (s.disabled?'<button type="button" class="btn small" onclick="guruAction('+s.id+',\'enable\')">Nyalakan</button>'
                  :'<button type="button" class="btn ghost small" onclick="guruAction('+s.id+',\'disable\')">Nonaktifkan</button>')+
       '<button type="button" class="btn ghost small" onclick="guruAction('+s.id+',\'reset-verification\')">Reset verifikasi</button>'+
      '</span></td></tr>').join('')||'<tr><td colspan="9">Belum ada siswa yang terdaftar.</td></tr>';
    $('legacyBox').innerHTML=d.legacyServers.length?
      '<h3>Server lama (tahap 1, belum terikat akun)</h3>'+d.legacyServers.map(s=>
      '<div class="server-pick"><span class="dot'+(s.online?' on':'')+'" aria-hidden="true"></span>'+
      '<b>'+esc(s.hostname)+'</b>'+
      '<span class="chip'+(s.online?' on':'')+'">'+(s.online?'Online':'Offline')+'</span>'+
      '<small>atas nama '+esc(s.studentName||'-')+'</small><span style="flex:1"></span>'+
      '<button type="button" class="btn ghost small" onclick="unpairServer(\''+esc(s.id)+'\');setTimeout(loadGuru,500)">Putuskan</button></div>').join(''):'';
    $('guruMsg').textContent=d.students.length+' siswa terdaftar.';$('guruMsg').className='msg';
  }catch(err){setMsg('guruMsg',err.message);}
}
window.guruAction=async(id,action)=>{
  try{await api('/api/teacher/action',{userId:id,action});loadGuru();}
  catch(err){setMsg('guruMsg',err.message);}
};
$('guruRefresh').onclick=loadGuru;
let guruTimer=null;
$('guruQ').oninput=()=>{clearTimeout(guruTimer);guruTimer=setTimeout(loadGuru,250);};
$('guruLab').onchange=loadGuru;

(async()=>{
  try{const d=await api('/api/me');me=d.user;enterApp();}
  catch(err){showAuth('login');}
  setInterval(refresh,5000);
})();
</script>
</body>
</html>
"""



class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, code, obj, extra_headers=None):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_payload(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 65536:
                return None
            return json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return None

    def client_ip(self):
        return self.client_address[0]

    def session_user(self):
        raw = self.headers.get("Cookie") or ""
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return None
        morsel = cookie.get("lh_session")
        if not morsel or not morsel.value:
            return None
        now = time.time()
        with _db_lock, db() as conn:
            row = conn.execute(
                "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id"
                " WHERE s.token_hash=? AND s.expires_at > ?",
                (token_hash(morsel.value), now)).fetchone()
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        if not row or row["disabled_at"] or not row["verified_at"]:
            return None
        return row

    def require_user(self, role=None):
        user = self.session_user()
        if not user:
            self.send_json(401, {"ok": False, "error": "Sesi habis, silakan masuk lagi."})
            return None
        if role and user["role"] != role:
            self.send_json(403, {"ok": False, "error": "Halaman ini khusus guru."})
            return None
        return user

    def cookie_header(self, token, max_age):
        secure = os.environ.get("COOKIE_SECURE", "") == "1" or \
            (self.headers.get("X-Forwarded-Proto") or "") == "https"
        parts = ["lh_session=%s" % token, "Path=/", "HttpOnly",
                 "SameSite=Lax", "Max-Age=%d" % max_age]
        if secure:
            parts.append("Secure")
        return "; ".join(parts)

    def start_session(self, user_id):
        token = secrets.token_hex(32)
        now = time.time()
        with _db_lock, db() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash,user_id,created_at,expires_at)"
                " VALUES (?,?,?,?)",
                (token_hash(token), user_id, now, now + SESSION_TTL))
        return token

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)
        if path == "/healthz":
            self.send_json(200, {"ok": True, "service": "learnhub", "stage": 2})
        elif path == "/":
            options = "".join('<option value="%s">%s</option>' % x for x in LABS)
            # Halaman login boleh terindeks; tampilan sesudah login tidak.
            robots = "noindex, nofollow" if self.session_user() else "index, follow"
            body = (PAGE.replace("__LAB_OPTIONS__", options)
                    .replace("__ROBOTS__", robots)
                    .replace("__TOPICS_JSON__", json.dumps(TOPICS))
                    .replace("__LABS_JSON__", json.dumps(LABS))
                    .replace("__NOTES_JSON__", json.dumps(NOTES))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/me":
            user = self.require_user()
            if user:
                self.send_json(200, {"ok": True, "user": user_public(user)})
        elif path == "/api/status":
            self.api_status()
        elif path == "/api/teacher/students":
            self.api_teacher_students(qs)
        elif path == "/api/teacher/export.csv":
            self.api_teacher_export()
        else:
            self.send_json(404, {"ok": False, "error": "endpoint tidak dikenal"})

    def do_POST(self):
        path = urlparse(self.path).path
        payload = self.read_payload()
        if payload is None or not isinstance(payload, dict):
            self.send_json(400, {"ok": False, "error": "body JSON tidak valid"})
            return
        # Endpoint web wajib header khusus (anti-CSRF sederhana, di atas
        # cookie SameSite=Lax). Endpoint agen tidak memakai cookie.
        if path.startswith("/api/") and self.headers.get("X-LearnHub") != "1":
            self.send_json(403, {"ok": False, "error": "permintaan tidak valid"})
            return
        handler = {
            "/api/auth/register": self.auth_register,
            "/api/auth/resend": self.auth_resend,
            "/api/auth/verify": self.auth_verify,
            "/api/auth/login": self.auth_login,
            "/api/auth/logout": self.auth_logout,
            "/api/auth/reset-request": self.auth_reset_request,
            "/api/auth/reset-confirm": self.auth_reset_confirm,
            "/api/pair": self.api_pair,
            "/api/validate": self.api_validate,
            "/api/unpair": self.api_unpair,
            "/api/material/read": self.api_material_read,
            "/api/teacher/action": self.api_teacher_action,
            "/agent/register": self.agent_register,
            "/agent/poll": self.agent_poll,
            "/agent/result": self.agent_result,
        }.get(path)
        if not handler:
            self.send_json(404, {"ok": False, "error": "endpoint tidak dikenal"})
            return
        handler(payload)

    # --- akun ---
    def _user_by_email(self, email):
        with _db_lock, db() as conn:
            return conn.execute("SELECT * FROM users WHERE email=?",
                                (email,)).fetchone()

    def _code_message(self, status, purpose="verify"):
        if status == "sent":
            return ("Kode %s sudah dikirim ke email kamu. Periksa kotak masuk"
                    " (dan folder spam)." % ("verifikasi" if purpose == "verify" else "reset"))
        if status == "cooldown":
            return "Kode baru saja dikirim. Tunggu semenit sebelum minta lagi."
        return ("Email belum bisa dikirim dari server ini (SMTP belum diatur"
                " atau gagal). Akunmu tetap tercatat; minta guru mengaktifkan"
                " akunmu secara manual dari dashboard guru.")

    def auth_register(self, payload):
        ip = self.client_ip()
        if rate_limited("register:" + ip, 10, 3600):
            self.send_json(429, {"ok": False, "error": "Terlalu banyak pendaftaran dari alamat ini, coba lagi nanti."})
            return
        name = str(payload.get("name") or "").strip()[:100]
        class_name = str(payload.get("className") or "").strip()[:50]
        email = str(payload.get("email") or "").strip().lower()[:200]
        password = str(payload.get("password") or "")
        if not name or not class_name:
            self.send_json(400, {"ok": False, "error": "Nama lengkap dan kelas wajib diisi."})
            return
        if not EMAIL_RE.match(email):
            self.send_json(400, {"ok": False, "error": "Alamat email tidak valid."})
            return
        if len(password) < 8:
            self.send_json(400, {"ok": False, "error": "Password minimal 8 karakter."})
            return
        rate_record("register:" + ip)
        existing = self._user_by_email(email)
        if existing:
            # Jangan bocorkan email sudah terdaftar: tanggapan sama seperti
            # pendaftaran baru; kode hanya dikirim bila akun belum verifikasi.
            status, dev = "sent", ""
            if not existing["verified_at"] and not existing["disabled_at"]:
                status, dev = issue_email_code(existing, "verify")
            self.send_json(200, {"ok": True, "message": self._code_message(status),
                                 "devCode": dev})
            return
        now = time.time()
        with _db_lock, db() as conn:
            cur = conn.execute(
                "INSERT INTO users (role,name,class_name,email,password_hash,created_at)"
                " VALUES ('siswa',?,?,?,?,?)",
                (name, class_name, email, hash_password(password), now))
            user_id = cur.lastrowid
        user = self._user_by_email(email)
        status, dev = issue_email_code(user, "verify")
        self.send_json(201, {"ok": True, "message": self._code_message(status),
                             "devCode": dev})

    def auth_resend(self, payload):
        email = str(payload.get("email") or "").strip().lower()
        if rate_limited("resend:" + self.client_ip(), 10, 3600):
            self.send_json(429, {"ok": False, "error": "Terlalu banyak permintaan kode, coba lagi nanti."})
            return
        rate_record("resend:" + self.client_ip())
        user = self._user_by_email(email)
        status, dev = "sent", ""
        if user and not user["verified_at"] and not user["disabled_at"]:
            status, dev = issue_email_code(user, "verify")
        self.send_json(200, {"ok": True, "message": self._code_message(status),
                             "devCode": dev})

    def auth_verify(self, payload):
        email = str(payload.get("email") or "").strip().lower()
        if rate_limited("verify:" + self.client_ip(), 20, 600):
            self.send_json(429, {"ok": False, "error": "Terlalu banyak percobaan, tunggu sebentar."})
            return
        rate_record("verify:" + self.client_ip())
        user = self._user_by_email(email)
        if not user:
            self.send_json(400, {"ok": False, "error": "Kode salah atau sudah kedaluwarsa."})
            return
        if user["verified_at"]:
            self.send_json(200, {"ok": True, "message": "Email sudah terverifikasi."})
            return
        ok, err = verify_email_code(user, "verify", payload.get("code"))
        if not ok:
            self.send_json(400, {"ok": False, "error": err})
            return
        with _db_lock, db() as conn:
            conn.execute("UPDATE users SET verified_at=? WHERE id=?",
                         (time.time(), user["id"]))
        self.send_json(200, {"ok": True, "message": "Email terverifikasi."})

    def auth_login(self, payload):
        email = str(payload.get("email") or "").strip().lower()
        password = str(payload.get("password") or "")
        key = "login:%s:%s" % (self.client_ip(), email)
        if rate_limited(key, 10, 600):
            self.send_json(429, {"ok": False, "error": "Terlalu banyak percobaan masuk, tunggu 10 menit."})
            return
        user = self._user_by_email(email)
        if not user or not check_password(password, user["password_hash"]):
            rate_record(key)
            self.send_json(401, {"ok": False, "error": "Email atau password salah."})
            return
        if user["disabled_at"]:
            self.send_json(403, {"ok": False, "error": "Akun ini dinonaktifkan guru."})
            return
        if not user["verified_at"]:
            self.send_json(403, {"ok": False,
                                 "error": "Email belum terverifikasi. Masukkan kode verifikasi dari email kamu."})
            return
        token = self.start_session(user["id"])
        if user["role"] == "guru":
            audit(user["id"], "guru-login", email)
        self.send_json(200, {"ok": True, "user": user_public(user)},
                       {"Set-Cookie": self.cookie_header(token, SESSION_TTL)})

    def auth_logout(self, payload):
        raw = self.headers.get("Cookie") or ""
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
            morsel = cookie.get("lh_session")
            if morsel and morsel.value:
                with _db_lock, db() as conn:
                    conn.execute("DELETE FROM sessions WHERE token_hash=?",
                                 (token_hash(morsel.value),))
        except Exception:
            pass
        self.send_json(200, {"ok": True},
                       {"Set-Cookie": self.cookie_header("", 0)})

    def auth_reset_request(self, payload):
        email = str(payload.get("email") or "").strip().lower()
        if rate_limited("reset:" + self.client_ip(), 10, 3600):
            self.send_json(429, {"ok": False, "error": "Terlalu banyak permintaan, coba lagi nanti."})
            return
        rate_record("reset:" + self.client_ip())
        user = self._user_by_email(email)
        status, dev = "sent", ""
        if user and user["verified_at"] and not user["disabled_at"]:
            status, dev = issue_email_code(user, "reset")
        self.send_json(200, {"ok": True, "message": self._code_message(status, "reset"),
                             "devCode": dev})

    def auth_reset_confirm(self, payload):
        email = str(payload.get("email") or "").strip().lower()
        password = str(payload.get("password") or "")
        if len(password) < 8:
            self.send_json(400, {"ok": False, "error": "Password minimal 8 karakter."})
            return
        if rate_limited("reset-confirm:" + self.client_ip(), 20, 600):
            self.send_json(429, {"ok": False, "error": "Terlalu banyak percobaan, tunggu sebentar."})
            return
        rate_record("reset-confirm:" + self.client_ip())
        user = self._user_by_email(email)
        if not user:
            self.send_json(400, {"ok": False, "error": "Kode salah atau sudah kedaluwarsa."})
            return
        ok, err = verify_email_code(user, "reset", payload.get("code"))
        if not ok:
            self.send_json(400, {"ok": False, "error": err})
            return
        with _db_lock, db() as conn:
            conn.execute("UPDATE users SET password_hash=? WHERE id=?",
                         (hash_password(password), user["id"]))
            conn.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
        self.send_json(200, {"ok": True, "message": "Password diganti."})

    # --- status / pairing / validasi (terikat akun) ---
    def api_status(self):
        user = self.require_user()
        if not user:
            return
        now = time.time()
        with _db_lock, db() as conn:
            if user["role"] == "guru":
                servers = conn.execute(
                    "SELECT s.*, u.name AS owner_name, u.class_name AS owner_class"
                    " FROM servers s LEFT JOIN users u ON u.id=s.owner_id"
                    " WHERE s.revoked_at IS NULL ORDER BY s.paired_at DESC").fetchall()
                results = conn.execute(
                    "SELECT r.*, s.hostname, u.name AS owner_name"
                    " FROM results r JOIN servers s ON s.id=r.server_id"
                    " LEFT JOIN users u ON u.id=r.user_id"
                    " ORDER BY r.id DESC LIMIT 50").fetchall()
            else:
                servers = conn.execute(
                    "SELECT s.*, u.name AS owner_name, u.class_name AS owner_class"
                    " FROM servers s LEFT JOIN users u ON u.id=s.owner_id"
                    " WHERE s.revoked_at IS NULL AND s.owner_id=?"
                    " ORDER BY s.paired_at DESC", (user["id"],)).fetchall()
                results = conn.execute(
                    "SELECT r.*, s.hostname, u.name AS owner_name"
                    " FROM results r JOIN servers s ON s.id=r.server_id"
                    " LEFT JOIN users u ON u.id=r.user_id"
                    " WHERE r.user_id=? ORDER BY r.id DESC LIMIT 50",
                    (user["id"],)).fetchall()
            read = [r["topic"] for r in conn.execute(
                "SELECT topic FROM material_progress WHERE user_id=?",
                (user["id"],)).fetchall()]
        self.send_json(200, {
            "ok": True,
            "servers": [{
                "id": s["id"], "hostname": s["hostname"], "os": s["os"],
                "agentVersion": s["agent_version"],
                "studentName": s["owner_name"] or s["student_name"],
                "className": s["owner_class"] or "",
                "legacy": s["owner_id"] is None,
                "online": now - s["last_seen"] < ONLINE_WINDOW,
                "lastSeen": s["last_seen"],
            } for s in servers],
            "results": [{
                "lab": r["lab"], "binary": r["binary"], "score": r["score"],
                "hostname": r["hostname"], "studentName": r["owner_name"] or "",
                "createdAt": r["created_at"],
            } for r in results],
            "materialRead": read,
        })

    def api_material_read(self, payload):
        user = self.require_user()
        if not user:
            return
        topic = str(payload.get("topic") or "")
        if topic not in dict(TOPICS):
            self.send_json(400, {"ok": False, "error": "topik tidak dikenal"})
            return
        with _db_lock, db() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO material_progress (user_id,topic,read_at)"
                " VALUES (?,?,?)", (user["id"], topic, time.time()))
        self.send_json(200, {"ok": True})

    def _owns_server(self, user, row):
        return user["role"] == "guru" or row["owner_id"] == user["id"]

    def api_pair(self, payload):
        user = self.require_user()
        if not user:
            return
        ip = self.client_ip()
        if rate_limited("pair:" + ip, 10, 60) or \
                rate_limited("pair-user:%s" % user["id"], 10, 60):
            self.send_json(429, {"ok": False, "error": "Terlalu banyak percobaan kode salah, tunggu semenit."})
            return
        code = normalize_code(payload.get("code"))
        now = time.time()
        with _db_lock, db() as conn:
            row = conn.execute("SELECT * FROM pending WHERE code=?", (code,)).fetchone()
            if not row or row["claimed_server_id"] or now - row["last_seen"] > PENDING_WINDOW:
                rate_record("pair:" + ip)
                rate_record("pair-user:%s" % user["id"])
                self.send_json(404, {
                    "ok": False,
                    "error": "Kode tidak ditemukan. Pastikan VM menyala, agen jalan, dan kode sama dengan di console.",
                })
                return
            server_id = "srv_" + secrets.token_hex(8)
            token = secrets.token_hex(24)
            conn.execute(
                "INSERT INTO servers (id, owner_id, student_name, hostname, os,"
                " agent_version, token_hash, paired_at, last_seen)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (server_id, user["id"], user["name"], row["hostname"], row["os"],
                 row["agent_version"], token_hash(token), now, now))
            conn.execute(
                "UPDATE pending SET claimed_server_id=?, token_once=? WHERE code=?",
                (server_id, token, code))
            hostname, os_name = row["hostname"], row["os"]
        self.send_json(200, {"ok": True, "server": {
            "id": server_id, "hostname": hostname, "os": os_name,
            "studentName": user["name"],
        }})

    def api_validate(self, payload):
        user = self.require_user()
        if not user:
            return
        server_id = str(payload.get("serverId") or "")
        lab = str(payload.get("lab") or "")
        if lab not in dict(LABS):
            self.send_json(400, {"ok": False, "error": "lab tidak dikenal: " + lab})
            return
        row = server_row(server_id)
        if not row or row["revoked_at"] or not self._owns_server(user, row):
            self.send_json(404, {"ok": False, "error": "server tidak ditemukan / sudah diputus"})
            return
        if time.time() - row["last_seen"] >= ONLINE_WINDOW:
            self.send_json(409, {"ok": False, "error": "Server Offline. Nyalakan VM dan pastikan agen jalan."})
            return
        request_id = "req_" + secrets.token_hex(8)
        waiter = {"event": threading.Event(), "result": None}
        _waiters[request_id] = waiter
        queue_command(server_id, {
            "type": "validate", "requestId": request_id, "labId": lab,
            "targets": payload.get("targets") if isinstance(payload.get("targets"), dict) else {},
        })
        try:
            if not waiter["event"].wait(VALIDATE_TIMEOUT):
                self.send_json(504, {"ok": False, "error": "Server tidak menjawab dalam 30 detik."})
                return
            result = waiter["result"]
        finally:
            _waiters.pop(request_id, None)
        if not result or not result.get("ok"):
            self.send_json(502, {"ok": False, "error": (result or {}).get("error", "agen gagal validasi")})
            return
        if lab == "ip-statis" and isinstance(result.get("checks"), list):
            # Jaringan lab 192.168.178.0/24: alamat host berapa pun di
            # subnet ini dianggap benar, bukan hanya satu IP target.
            for c in result["checks"]:
                if not isinstance(c, dict):
                    continue
                detail = str(c.get("detail") or "")
                hasil = detail.split("hasil di server:")[-1]
                ips = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", hasil)
                if c.get("id") in ("address-file", "gateway-file", "ip-aktif"):
                    if any(ip.startswith("192.168.178.") and ip not in ("192.168.178.0", "192.168.178.255") for ip in ips):
                        c["value"] = 1
                elif c.get("id") == "dns-file" and ips:
                    c["value"] = 1
            result["binary"] = "".join("1" if c.get("value") == 1 else "0" for c in result["checks"] if isinstance(c, dict))
        binary = str(result.get("binary") or "")
        score = binary.count("1")
        owner_id = row["owner_id"] if row["owner_id"] is not None else user["id"]
        with _db_lock, db() as conn:
            conn.execute(
                "INSERT INTO results (server_id, user_id, lab, binary, score,"
                " checks_json, created_at) VALUES (?,?,?,?,?,?,?)",
                (server_id, owner_id, lab, binary, score,
                 json.dumps(result["checks"]), time.time()))
        result = dict(result, score=score)
        self.send_json(200, {"ok": True, "result": result})

    def api_unpair(self, payload):
        user = self.require_user()
        if not user:
            return
        server_id = str(payload.get("serverId") or "")
        row = server_row(server_id)
        if not row or row["revoked_at"] or not self._owns_server(user, row):
            self.send_json(404, {"ok": False, "error": "server tidak ditemukan"})
            return
        with _db_lock, db() as conn:
            conn.execute("UPDATE servers SET revoked_at=? WHERE id=?",
                         (time.time(), server_id))
        if user["role"] == "guru" and row["owner_id"] != user["id"]:
            audit(user["id"], "guru-putuskan-server", server_id, row["hostname"])
        queue_command(server_id, {"type": "unpair"})
        self.send_json(200, {"ok": True})

    # --- guru: satu daftar semua siswa, kelas hanya kolom data ---
    def api_teacher_students(self, qs):
        user = self.require_user(role="guru")
        if not user:
            return
        q = (qs.get("q") or [""])[0].strip().lower()
        lab = (qs.get("lab") or [""])[0].strip()
        now = time.time()
        with _db_lock, db() as conn:
            students = conn.execute(
                "SELECT * FROM users WHERE role='siswa' ORDER BY name").fetchall()
            out = []
            for st in students:
                if q and q not in (st["name"] + " " + st["class_name"] + " "
                                   + st["email"]).lower():
                    continue
                if lab:
                    last = conn.execute(
                        "SELECT * FROM results WHERE user_id=? AND lab=?"
                        " ORDER BY id DESC LIMIT 1", (st["id"], lab)).fetchone()
                    if not last:
                        continue
                else:
                    last = conn.execute(
                        "SELECT * FROM results WHERE user_id=? ORDER BY id DESC"
                        " LIMIT 1", (st["id"],)).fetchone()
                srv = conn.execute(
                    "SELECT * FROM servers WHERE owner_id=? AND revoked_at IS NULL"
                    " ORDER BY last_seen DESC LIMIT 1", (st["id"],)).fetchone()
                out.append({
                    "id": st["id"], "name": st["name"],
                    "className": st["class_name"], "email": st["email"],
                    "verified": bool(st["verified_at"]),
                    "disabled": bool(st["disabled_at"]),
                    "lastLab": last["lab"] if last else "",
                    "lastBinary": last["binary"] if last else "",
                    "lastScore": last["score"] if last else 0,
                    "lastAt": last["created_at"] if last else None,
                    "serverHostname": srv["hostname"] if srv else "",
                    "online": bool(srv and now - srv["last_seen"] < ONLINE_WINDOW),
                })
            legacy = conn.execute(
                "SELECT * FROM servers WHERE owner_id IS NULL AND revoked_at IS NULL"
                " ORDER BY paired_at DESC").fetchall()
        self.send_json(200, {
            "ok": True, "students": out,
            "legacyServers": [{
                "id": s["id"], "hostname": s["hostname"], "os": s["os"],
                "studentName": s["student_name"],
                "online": now - s["last_seen"] < ONLINE_WINDOW,
            } for s in legacy],
        })

    def api_teacher_action(self, payload):
        user = self.require_user(role="guru")
        if not user:
            return
        try:
            target_id = int(payload.get("userId"))
        except Exception:
            self.send_json(400, {"ok": False, "error": "userId tidak valid"})
            return
        action = str(payload.get("action") or "")
        now = time.time()
        with _db_lock, db() as conn:
            target = conn.execute(
                "SELECT * FROM users WHERE id=? AND role='siswa'",
                (target_id,)).fetchone()
            if not target:
                self.send_json(404, {"ok": False, "error": "siswa tidak ditemukan"})
                return
            if action == "activate":
                conn.execute(
                    "UPDATE users SET verified_at=COALESCE(verified_at,?),"
                    " disabled_at=NULL WHERE id=?", (now, target_id))
            elif action == "disable":
                conn.execute("UPDATE users SET disabled_at=? WHERE id=?",
                             (now, target_id))
                conn.execute("DELETE FROM sessions WHERE user_id=?", (target_id,))
            elif action == "enable":
                conn.execute("UPDATE users SET disabled_at=NULL WHERE id=?",
                             (target_id,))
            elif action == "reset-verification":
                conn.execute("UPDATE users SET verified_at=NULL WHERE id=?",
                             (target_id,))
                conn.execute("DELETE FROM sessions WHERE user_id=?", (target_id,))
                conn.execute(
                    "UPDATE email_codes SET used_at=? WHERE user_id=? AND used_at IS NULL",
                    (now, target_id))
            else:
                self.send_json(400, {"ok": False, "error": "aksi tidak dikenal"})
                return
        audit(user["id"], "guru-" + action, target["email"], target["name"])
        self.send_json(200, {"ok": True})

    def api_teacher_export(self):
        user = self.require_user(role="guru")
        if not user:
            return
        now = time.time()
        with _db_lock, db() as conn:
            rows = conn.execute(
                "SELECT u.name, u.class_name, u.email, r.lab, r.binary, r.score,"
                " r.created_at, s.hostname, s.last_seen"
                " FROM users u"
                " LEFT JOIN results r ON r.user_id=u.id"
                " LEFT JOIN servers s ON s.id=r.server_id"
                " WHERE u.role='siswa' ORDER BY u.name, r.id").fetchall()
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["nama", "kelas", "email", "lab", "biner", "skor",
                         "waktu", "server", "status_server"])
        for r in rows:
            writer.writerow([
                r["name"], r["class_name"], r["email"], r["lab"] or "",
                r["binary"] or "",
                ("%s/%s" % (r["score"], len(r["binary"]))) if r["binary"] else "",
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r["created_at"]))
                if r["created_at"] else "",
                r["hostname"] or "",
                ("Online" if r["last_seen"] and now - r["last_seen"] < ONLINE_WINDOW
                 else ("Offline" if r["hostname"] else "")),
            ])
        body = ("﻿" + buf.getvalue()).encode("utf-8")
        audit(user["id"], "guru-ekspor-csv", "semua-siswa")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition",
                         'attachment; filename="nilai-learnhub-semua-siswa.csv"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # --- agent API (agen yang membuka koneksi keluar) ---
    def agent_register(self, payload):
        code = normalize_code(payload.get("code"))
        if not code:
            self.send_json(400, {"ok": False, "error": "kode kosong"})
            return
        now = time.time()
        with _db_lock, db() as conn:
            row = conn.execute("SELECT * FROM pending WHERE code=?", (code,)).fetchone()
            if row and row["claimed_server_id"] and row["token_once"]:
                server_id, token = row["claimed_server_id"], row["token_once"]
                srv = conn.execute("SELECT * FROM servers WHERE id=?",
                                   (server_id,)).fetchone()
                conn.execute("DELETE FROM pending WHERE code=?", (code,))
                self.send_json(200, {
                    "ok": True, "paired": True, "serverId": server_id,
                    "token": token,
                    "studentName": srv["student_name"] if srv else "",
                })
                return
            conn.execute(
                "INSERT INTO pending (code, hostname, os, agent_version, last_seen)"
                " VALUES (?,?,?,?,?) ON CONFLICT(code) DO UPDATE SET"
                " hostname=excluded.hostname, os=excluded.os,"
                " agent_version=excluded.agent_version, last_seen=excluded.last_seen",
                (code, str(payload.get("hostname") or "")[:100],
                 str(payload.get("os") or "")[:100],
                 str(payload.get("agentVersion") or "")[:20], now))
            conn.execute(
                "DELETE FROM pending WHERE last_seen < ? AND claimed_server_id IS NULL",
                (now - PENDING_WINDOW,))
        self.send_json(200, {"ok": True, "paired": False})

    def agent_poll(self, payload):
        server_id = str(payload.get("serverId") or "")
        row = server_row(server_id)
        if row and row["revoked_at"]:
            self.send_json(200, {"ok": True, "type": "unpair"})
            return
        if not auth_agent(server_id, payload.get("token") or ""):
            self.send_json(401, {"ok": False, "error": "token salah"})
            return
        with _db_lock, db() as conn:
            conn.execute(
                "UPDATE servers SET last_seen=?, hostname=?, os=?, agent_version=?"
                " WHERE id=?",
                (time.time(),
                 str(payload.get("hostname") or row["hostname"])[:100],
                 str(payload.get("os") or row["os"])[:100],
                 str(payload.get("agentVersion") or row["agent_version"])[:20],
                 server_id))
        deadline = time.time() + 20
        with _cond:
            while True:
                queue = _commands.get(server_id) or []
                if queue:
                    command = queue.pop(0)
                    break
                remaining = deadline - time.time()
                if remaining <= 0:
                    command = {"type": "none"}
                    break
                _cond.wait(min(remaining, 5))
                with _db_lock, db() as conn:
                    conn.execute("UPDATE servers SET last_seen=? WHERE id=?",
                                 (time.time(), server_id))
        self.send_json(200, dict(command, ok=True))

    def agent_result(self, payload):
        server_id = str(payload.get("serverId") or "")
        if not auth_agent(server_id, payload.get("token") or ""):
            self.send_json(401, {"ok": False, "error": "token salah"})
            return
        waiter = _waiters.get(str(payload.get("requestId") or ""))
        if waiter:
            waiter["result"] = payload.get("result")
            waiter["event"].set()
        self.send_json(200, {"ok": True})


if __name__ == "__main__":
    init_db()
    print("LearnHub self-host tahap 2 jalan di port %d (data: %s, SMTP: %s)"
          % (PORT, DB_PATH, "teratur" if smtp_configured() else "BELUM diatur"),
          flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
