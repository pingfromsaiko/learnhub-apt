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
<link rel="icon" href="data:image/png;base64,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">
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
.brand-logo{width:44px;height:44px;object-fit:contain;flex:none}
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
        <img class="brand-logo" src="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAMAAAAC6CAIAAAB3B9X3AAABTGlDQ1BJQ0MgUHJvZmlsZQAAeJxjYGA8kZOcW8wkwMCQm1dSFOTupBARGaXA/oiBmUGEgZOBj0E2Mbm4wDfYLYQBCIoTy4uTS4pyGFDAt2sMjCD6sm5GYl7K3IkMtg4NG2wdSnQa5y1V6mPADzhTUouTgfQHIJZJLigqYWBg5AGyecpLCkBsCSBbpAjoKCBbB8ROh7AdQOwkCDsErCYkyBnIzgCyE9KR2ElIbKhdIMBaCvQsskNKUitKQLSzswEDKAwgop9DwH5jFDuJEMtfwMBg8YmBgbkfIZY0jYFheycDg8QthJgKUB1/KwPDtiPJpUVlUGu0gLiG4QfjHKZS5maWk2x+HEJcEjxJfF8Ez4t8k8iS0VNwVlmjmaVXZ/zacrP9NbdwX7OQshjxFNmcttKwut4OnUlmc1Yv79l0e9/MU8evpz4p//jz/38A9Ylkoq8RzkUAAKd5SURBVHja7L11nFZV1z6+1t4n7p7ugRlgZmCG7m4QEBUUA2zFfPQxwC4UW+x87FZsUUG6u2tm6Bym+64TO35/3AMiIYPi877f9+f+zB9w7jpn72uvvfJaKKWEf8aJxjdfffXjjz9OemxSTk6rf2bjZAP/AdDxw7Ksd95+++P33jfMcFpa6r0PPDRw8OB/puUfADVqVFZWPv3447NnzdQUDQkym2m6dv3N/7r2uvGU0n/m5x8A/dHIz986+eFH8rdudTh0KYALriiKFMJm7OxzzrnngQdiY2P/maWjB/lnCo6M2TNn3XrzjYWF+Q6HgzGuOfTcvFzbtiWgpmm//PTTv264YVtBwT8T9Q+Ajh2Msf+8+dYD90ysqarSVN2yrJjY2MlPPfH+xx9fe/11EiXjzOF05G/ZctP118+YMf2fGfvnCPttHDhw4NWXXp45Y7pDoUCpaZh5bdpMenxyXus2kTf88vNPU559rrqyUtc0xhih9Orx46+/8Qan0/UPgP5/DaBAIPDj999/9OH75YdKdV3nUti2PXT4WQ8+/EhcfAIIKREQEQC2bt06+eFHCvK3OhwOKaVtWV169Jh4992t27T5B0D/fwSQZdlzZs38+MMPC/LzNUqpojDbRkW59rrxN9zyL03RQPx2vEspEbGqsvK5Z5759ZdfVFVFRNO0oqKjrrz22ssuv8zt9vwDoP+/DNO0Fi6Y/+Vnn2/YsB4kVxUNuAjbZmbz5v++7bbhZ48EkCARELZt3z531qwrr7rKFxUVwRCz7Y8++OC9d98NBgK6pgkhbMbbdWhz079u7duv/z8A+r9/YM2dO/fbr77O37yRc6FpmpTStExfVNSo88+/9rrxCQlJEiQCAOCihYuefOyxA/v2devR45HHJ2dlZR35nrVr1r7w/HNbN21UFY0QYlkWVZWhQ4eNv+GGlq1a/gOg/4OjtLR05owZP037cdeOnUSCpiocwLIsh8MxYPCga64bn5fXBgCkBESQQn72ySevv/qqUW9oTukPsyZN0u5/6MFBg4ccOc7q6+s+/eijzz/73F9Xp+m6lNI2rajYmJHnnnPpZZdnZGb+A6D/C0MIsXnz5l9++mn+vDnlJWUaUaiicBDMtnWno0/fvpddeWWXrl0BMAIdACgqKnrj1Ven/zRNCnrWoPDw4aF3P/Zu3ay6Pfo11193zfjxTqczgiEA2LJly9tvvL50yVIphKqqQgjbsuISEs8+55wxF13Y4iih9Q+A/h8blZWVixYs+HXG9E0bN4aCIV1VFUK54JZtu7yefv37jx03tnPXrgCkQd8BMAzjxx9++PC99w7sO+Rz04svrB9/Ra3XZx8q1V99I+7XeU6QolefHhPuujs3L+/ID3HOZ/0684P33tu+rVChlFIqhIi4kfoPHHD+mAvbd+yo/J8OgPyfApBpGhs3bJg5Y8byJcuKi4sQQVN0ROS2bQken5Q4eOiQC8aMad267dGf4lwsWrjgg/ff2bRuk5RKbktr/DX1A3rX20KUlzsyUgzDIlO/j/nk06iKGpmQFHP1tdeMHXepy+U+8g3+ev+0H3748vPPDuzfTylVFEUIYdu2w+Fo0779iLPP7tu/f0pKyj8A+t87Dhw4MGfmrFmzZuzevsMybappCiWRVVQUmpWdM3zk2cNGDE9PbwpHlB0AIeTKFcs/+/jDFUtWGSZLTJYXnBscc35tSrJZX+t46x3H9z+SCf9m548JKapYv8Hz9jsxqzfoKK1OXTrfdOu/e/bqdUQrAoDKyqqffvzhh+++2b93PyIqigIAtm2DlAnJKZ26dhowcFC3rt0TEhP+AdD/orF+/brvv/128cJFVZWVCiWqokogNmeC2TExMV27dzvnvPO69+rpdnkAQEqBSACAMbZ8+bJvvpi6fNnysN+IjlEGDgqNvaC2ZcsASnXNWueUV5XleyRtxegmcskw7Y7bjbS0cFU1/fb7qG++iS4qF16fY/iI4eOvv75Z8+ZHw6i6qnLWrFnTvv9x+7ZtzLZUVSWEcCGYbSEhCUlJXbt2G3LWWd26d/f5fP8A6H9uSFi5cuVnn3yyctkSwwjrqoMQIjg3ma069JycrKFDhw0aOrR58xaH396g64SCwYULFnz79dcb1603wyIqGnv1Cl10fqB9O7+myL37HB9+5PzqZ+LPMZwjwjLRlDv18HfePAe9dyIbODCsEFa4zfvhZ77FSxz+EEtNThh10YVjLx2bnJR89K8Y4fCqlSt/+WnaqlWrqiqrKCGqqiIC5yISDMnMyBw0ZMiIc0bmtGz5D4D+2yM/P/+9t99etGihZRi6piOAzZgUIikluU+/vsPPPrt9xw4O3XX0igJAaUnJrF9n/vzzT9sLttuWiI+lvXsbo0bVtWsbcOlQVqJ/973+4RfqfjXsHsFIblgiBwGgAAlp1iynska7aATedJPdPDMcDJHFS9yff+XZssVlCbtpZuqYMRedP2ZMYmLiMbe6b9++hQsWLlq4YHtBfqDeD4gRRzZjjDEWFRXVp1+/i8aO69K1yz8A+m+M2traD99//5upX9XX16qaRhBty6aU5ublnXveeYOGDU1KTG6w4Q+HIphtb9y4cfrPPy9ZuLj4UBkgpKbw/n2Ms4cHW+UGHaooL9d+me76/HOaH2L6AJN2DRGHkKzhVJKIiEAIip1a8BdXc0u9cbw9+nw72mfWVOqzF7i++d69bZcmhWySkXb2uWePHnVBZrPMBql3GLtC8N27dixbunzRgkWF+fmBgF9RlAZd27J1p7Nv//7XXHdtu3bt/wHQ3zjWrF495dmnC7cWaKqGBG3bRkI6d+k89tJL+/TrF4mNH9FyAKC0pHTRgvkzZ87asmljfX3YqSs5WfaggeEhAwJNMwyFiuJiffovzq+/U/P9Nu1l6t0N8HJgIKU4wUypgIZqL3GwxWqvZur1N5r9+nCXwywpc/w6x/3Tr+49OzSTs5SUhH4D+p476rwOHTuqqv7biQsY0b0KCwrnzJ65YO7c/fsPIEhFUQHAsiy3xz3qgjHX33hjfHz8PwA60wqPlJ99/Mlrr70SDgYdms65YNxu067tNdddP2DgQFXVjj6tgsHgurXrZs6YsWLF8rLicgk0PlZ0bGsOHhro0SWYGMc4V3bvUX78WZ/2s7KbMbWHSbsY6GMgAAVIOPmEIIBCZCU1Zzu0fH1IVzr+artrF0NVRUk5nb/AO3Omd9t2NRBmLp/etm3bIUOH9uvfPyOjKTRg+jeZVFtbs2D+wu+//Xbr5s2Sc1VTOeemZTVr0eKOiROGDBn6D4DO2LAs6/nnnvvi848VqmlIDcuMjou9evy1F18y1uPx/s6Y37dv5syZM2fO3L1jjx22NSfJyeS9e9f36xvOzjJdLhEMqps2aT/8qM1bjKUOU+3FlA6mjLKRAXApUKLE3/myJRA87oYoICLsV4OzPb79dFgfcuXldrsOhkOzqqu1lWvcs+e612/Sq6qpQDsxIaZdh479+w/s2atnepMmR/ZDxGSzTGvB/Pmffvzhpk2bKKEKpcy2iapcefXV/7r135qm/QOgvzpCofDjkx75ZdoPmkOXEplpd+vVY+I99+TmtT56JfI3b/n66y/nz1tYUV5FkaQkQtcuRv8B4Y7tw/GxppBYUqItWar9+COs3UbCTZjSy1RzLOLgQpzwvAIJ4KLYIca1vCII0PArx8AIgPDdGpvndB/UBnaFseOsrp1tj9cKG2T3LsfCpc5lK117dqt1QUEIJCbGdezUYciwob169Y6LSzj65sPh8I8/fPvBex+UHCp26LoQwjLNs0aMmDR5clR09D8A+kuy57FJj0777muHw8GlFAIuHXfpv++83eX2HJn97dsKP/7ok/lz5lZX+90uJTfHGDwwPKB3uGlTU9UhECD5W5UZ0/W5i2BvmEEbpnYzMI1LIpABwkkfnglo61PuauX81/pAiAt6PIAiOFMAJeF7FHuJU9uldMqhF57H+w+wUlJMILK2SissdCxdra9d5zi4z1EfYqoGTTKaDhoyZNSoUdk5vzPg9+/b//KLz8+ZPVtTVEJI2Aj37tP36SnPxcXF/wOgPzlenPL8+++97dR1LoBQ+u/b77j6mmsAG/ZuXV3dxx98+PXUL8sr6n1u6NLRPv+8ui6djZgYmwuyb7+2aIE+cxbZsIv5E4Ta1VTyLBIjheDAEaQEeSK5cngYAq7PVO/OVsatZhvqLI2cBEAoAZAQKSkRh1RrpQs20wwXHdxXjBjG2rSxoqKZYLKmVi3c5liy1LNijeNgkWJZLC4+asCQIZddcXlubu4RacSY/eH777/z1lvMZpRSIxzu3b/f8y+97PV6/wHQaY+ffvjxkQcfpBQlACC5+977xl126RFFdP26dVOeeWbzhnxFpR07GJdfXNe9a8jjZf46dc0Gx7RpZOEKLEVO2jGtvUlTTalK4ACNe1YJgJK820kbEi+e2kle2204ThkPRQAikRBZr/B8zVyjO0swr6kyoJ/o15e1amlGx3DOsKSELl3lmTvLs7FAC4RFXJz3/AsuuHr8+ISEhCMydcbPvzw5eXIoGKCKEg6HR11wweQnn4wERv4BUGPH7t27r7v6mpqqKoUSm7Fbb7/9+ptuOoKe77/7/oVnn6mp9Kel4+WXVZ87LBAdw2prtXnzHFOn4updYDSxHT0MJZtJt5BSAAf8w6cUEo5WhJiEHLfyZTcap8hVtfSqtYYl5WEZJAGQHvFOHj8IIEXBUJYqLN8htyrOaprTBIYMEEOGitwsQ3Ha9XXKytWeb7/3bVjvDNssq1Xzu+6+u/+AAUcecP6cuQ/cf68ZNighlmVOuPe+q6+99h8ANXYwxu687d8L5s53OHTTMEZfOOaxJ54ghEZm9723//PmG28wQ/boZtx6S2VuTpjZdPZ81/vv0jUHAdtZek9TppkSBTJsjMiRgHE6iVGlzTEifEwO56Xqt2cJyWVI4oSNck+QKyTy+1KlUGJCkAtyCoEESABsIkvU8FaFb9bjgqRnBzpmDOvTKxQdxer8+ux5zo8/jdq1X/G6tRtuuvG6G24ktOFbf/j+h8cnPYIAUkqH0/XOB++3adv2HwA1avz664z7Jk7QqWox1iIn+90PP4iNjY+Y1B99+OFLU6ZIQc8/r/5fN9TEx5q797hffkX/aQnnHS29v0ETbSFRCgHicJLYqQaX0NyrP5CtdY/hTEomQUrQiVRQSikRwBQKkwgICgAn9Idi8cbuUB0TBPDUCEUAAoAETML3qdYajW7TujSn11zFhg0J60579z7nf96Nmz/XySUbd+Xld997j6qqkY++8NyUjz54X9c007R69un92ptv6rr+v22x6KOPPvq/6oYCgeBjkx6pKS8nQAmlj0x+NDe3tQSJiDNn/PrME08JDmMvrLvzXxVer5g913P7XY5lfku7NKj2CYGTCQFSAgqQSP7gnPndmYNQZYqFFUwjSqcY6aZCQUmOMtAUFDrhHoXXMPL8Tv7+vrDBJUUCjQFQ5FgSEqggCUxvb0Me218qZ39BCjc7mjejuTlmrx4BBLml0Lluw4ZwKNS7d5+IMtS+Q4e1a9cWFxXpurp//77M5s1b/u+LvP6vA9DMGb9+/eWXmqqGbfOsESPGX389ACCSfXv23nPP3bXV/nNGBCfcWuF0yC++9d7/iFbVMeQaG4R4E5hEARgRO43EzlEYMoRcUmXvCiq5PhKjHOsbIkiW16p3b2Hzq0wFgSABkAinKbwFCCnQx5Q2NmnJCzbQWVP12Ci1fRurc8ewg9L1m9wb12+Mjotp266dlFLTtLTU1Nkzf5USpJClpaUjzzn3iHz6XzL+d5U2CyG+/eZrkJJL8Hi8V15zFSEUADnjL7/88qGDpW3aGLfeVOVx8a++90x6RjXP9uujA1K1kcEfxiAasZMQFAIzyozr19r7wkQ5CoAqgbnl9Kb14W31lguBSAAQEv/MryEAMiQ2yHTTc119TV//XU+KV9/wCaCXXVE99mK/RHzz1VcKtm6NCKHuPXsOHDLUtCxVVQu2blm2dOn/Ngn0P2kchkKh0tLSgwcOHCo6VFFR5g/6a6qqCvK3qqpqWdbAIYPbtGkbCY4uXrJ40YJ5MVH0pmurU5KsZSvcTzxDxdCw0t8QTAAcqSD9a/oggIpgg3RQjFhDBIFLQABNBUuCSkBCQzgL/xxaJUIkbMdAINMGCRaLz3+Iiua6+ca666+s3rVDWbaSvf76q6++/kYkzjru8ssXzJ8vGCNI33jl1aVLFisK9Xh9CQmJ6elNmjRtkpyc7HK5/n8EoLKysrWr1yxftqywoKCkuCgUCgsuhbQlSoJEUx0IoKnqqNGjABARbNv+9OOPjRAbOdrq0SVUVqk/+axam2c5BwYkFyilIA3LKf/QN9gohVpgr1g1xcGFAEBSbmGyLoSUHaOghYvuCghC/ix0TqQbSVsoHYOEyxffdmc194wcEbrumvrCbYkrli5ftnRJ/wGDAKBdu3adOndesXSppml79+zeuWObjLgSCEVCHE5nWnpabqvc3n36du7WNSkp6f8ygNavWz/th+9XLFlaUl4ihNQIpURVqAKKkJJIKVGCEJwxnpOT07lLl4hbZMO69RvXbIiNoWNG1Tp1/v5Hzg2l0ntHyEKOQgICSkRAccKY1uktKChI+iWATqDSVl7bDbPL7RubKRenQ4IqesZiYQC0iIJ15ixXaUvsHDb30SkvOzp2dHRoH+zfL/TDNP27r77p07c/IZRSOnzE8OVLlgguEFFVNQRAgg35IZa1Z+eundu2/zxtWmJycp++/c4dPapz587/1wC0ft26jz/8cPnSpeFQSFM1TdWlEJJxwzKpQlRN0XSHy+XSNQ0AA8FA34H93W5vpE701xkzQkGrf28zt2W4qET77CuiDAjxWIYWIIAEBIkC8K+fYUJCmhN6xOGGOuXJQrG61gSUk7exzXX6/S3J4GT8vIiAFHhmp0aCFFw/K1T4gvLjj9q/bgyNPNs/Z6FrzZq1u3ftzmmZAwDduvdIz8i0TUN36BFqh1AobFuWZVmcc0JIJPO6qqLi26+mTv/5p959+lx17fiOnTr+XwBQWVnZu/95+6fvvwuHwppDc2kOkzPOrGhfVIusrDbt2ufkZjdtmhEfn+RwaBGHPWfc5XZH8ntqa2tWrVipaWTgwJDDSRcu1veGhKNTWHCIpF5gQ3ziDMgEJqFzrD6vgjy/3aiyuEYjprz8utgo9Ku3ZjmyXGxHgFNyhiEEHMBn097mDz/Siy/S27QyW2Zba9fzZUuW5LTMkSBTUlM/+fwzAKlQChI456ZpVFRU7tu3b+fOHVs2bd69c1d9XS2l1OFwCM7nzZmzYvmyc0eff8NNNx2fZfv/EoAWLljw4nPP7Nm1R9cdmtNpW6YgJDev1bARI/r069eseTNFOWnKi5QSEHZs21FSVJyUZLdtY4QNnD2bYG4YvBK4lIeVWYQzc6JoFNbVsZnlli2lqoAkKKUECRqBrUH7gQKuEopnHD0RnwOTSnt72xJcv14dOjTcvUtozVrPmtVrrh5/LSICQkLCscVAaU2adujUCQA453t2716yaNHsmTMLCwulELqu25b95WefrVyxYuLddw8cNOj/PQDZtv3OW2+9//570rScTqfNBWdWh04dL7/iyn4D+jmd7sPyW+BJXAmRI2nzpk0hw2rRwkpIsIqLtU07pDaaRfKdz4AiggAoJQEJQCVBgcX1TOGKzlBwChwJkwAoKChUBIkERVKVgCqBSIlSSkQpQTbYVn/t+EQSx4Lx9ooVZMhg3qGt4XC4du7cWVNdExsX+8enM6U0OycnOyfn0ssvX7Rw0eeffbZpw3qC6HI6D+7bd9cdd1x7/fU33HiTqqn/zwCorr7+ycmPzfhlmq46VFULmEZyaur1N1w3avT5R6BzeAVJfV19aWlJeXlFdXVlKGyAEJqmR0VHx8fHxcXFF2zdCpK0zBZuh9hWqFQzJKkMpCTiz64aAiBIKkECtRT0U1LrINUKVhNSqxM/wbDKTMltqQggER0LQVIERYIuqQuEhwufjTGMxVksxgAPFxoHBBAA8s+fpUiFkmWv3ayHDaVJExYXT6qra7cVFGQ2b1ZZUVlZUVFbX2eZJgC6XM64uPiExITk5GRfVNQRVcrhdA4bMbz/gAHTfvzxvXfeLiluSE/7z+tv7N+3/6FJj/wdlWhnHkAVFRX3333XyuXLHA6HEBBi1uAhgyfefU9GZjMAecTSPlRUtGLpsmVLl+3atbO8vLyuPggiUgYBiIBIqKbExkYLI+z16M0yawFheyEJeU2Pj/9J9BAJBJERWqsqh1xYpNJinVRrIkiJBFXX3E6P0+n0xUVFxflcLpeqqqqqECSWbVm2HQqG6mrr/LX14UPh8K6wYRiUCIdbyFguki2WEeLJYR5tS4WDADh9VVtKiU3tks3uygoSG8vSk0VlJXts0iPM5tU1taZhiaOiloSgx+NKTEzIbpnds3ev3r37pKU3gYbIq+OScWN79Oz50vNT5s+do6qarmnTf55WVV35zLPPJZxplegMB1NLS0rvnjBh87q1mkNnXCCh42++8frrrtM0XQqBhABAYUHh119+uWjhwvKSCsZR12V0NI2LFh5vSHMgImGWDIWoP6DW1oBpUKTw1itl7dvXT7gr+tuKkOPSgBSIjb5tSSQioiC0StP2eugetzxEsI4qRIlPSkjLSM9tndciJzstJS01NSU6Nk5TFVVXFarC0eEQKTnntm1bpllTU1NcUlJSXLxr587tBduKig6Vl5XZ3AY3hxRbZIesZgEWawIVkiNKbKxQIlJU6PrrcZ+9GerczbjvwaRfZvkcGnM6ZXQM8Xpsp4PpupQSjTAGgqSmRqmqQdMSoMi0xIT+gwZdPG5sXl7eEX+YbVnvvfPOe+++yxlTKA0b4U6duzz/8stn1ld0JgFUUVk54d+3bli3yul0M0s4fb77H3zg3PPOiywAIFZUVHzw7jvTfvixuqrO7dBaZNmdOoc7tTPS08y4OOZ2gYoAVAhJzBD1B7Cqnh4s0vfulaNGhuNirSuvjVqVZCrDapFho0UOkJCq7XPTfDfs1TCgRXl9LXKzO3Xp1L179xbZ2QmJCccrYUJy27YpUaiiHPY8A+ccEQk59s3lZeV7du9cs3r1urXrd27b6a+rE24mm5ksz281C0gXByEbJZAQMEzDL0S98zA5e2T9Dz9F7dqptW1rN0m1vNF2rBccDoEoESQXNBAmVVV44JC+YaO+dq179y4aMll0vHf0BeePv+6Go9PTfvnpp6eeeDwUCKqKEjaMTl27vfjKy2ewcuiMAchfXz9xwp3Llyx2OHRmc19UzONPP91/QP8jtSxLlix+4dnndhXs0DS1c2fz3FGB7h2DcXEWoGSGUuMn/jrFthGkVBR0uO1oH7g8XCVSIBhhMA31/Iu0XT1MpVcI7EaE+AjSek0r9CobPaIYHZqrVevWAwYP6t23T3Z2VqQSKAILaAiO/qa85xfkP/zA/eedN+rqa8cDQG1NzQfvv79uzWpEbNOm7cXjLm3eonlk3o5Wb23b3rNr9+IlSxbPX1i4dWvYCNM0ZrYPsNZ13GcDBxCnUs44hl+Pe2IsXHlVPePg1AEBhKCBEKmrE+GQxmwJiJomfD4ZHY2Kg6EQNVXqqrWO76Z51m5yGSZr1arFXffcE6Hci8Bo8aKFD93/QH1traIohmH07tf3+Zde8np9/4sAZFnWQ/ff/8vP01xOZwQ9T095tnefPpEHEEJ8+MEHb7/xRrDebJEpLr+yZthg0+e1A365eau+dJm2cQOWVEBtiIZtDkIqquLRIdrNU1N4m1aY21a0zrU0Ss8bp5acFVA6GMD+cBkoYEBxboxRNnlkuRobH9evX59zRo/u2Lnzb4UyEiqrKj/95FPLMu+cMCFCd3cEQBs2bLhs7CWXXX75gw8/IqV85IEHp/34fZeuXRDJ2tVrU5s0ef+jD1NTU6WUjLHVq1enp6c3bdr0CJhs296wbv3PP/28eMGiyvJyksxEu5DZrsaOMoHjSY1HBJQYfD9uQh86cUL9oSJl+w66pVAtKJBFJaQuiEGTGIwRCQ6F+jyQlsC6tic9+7J2bU2Ph9XVkXnzoz78NHrvPnT7HDfdfNNV1157pDfDiuVL7514d31dvaLQsBEeed55Tzz19BkpGzozAHrx+effe+8dh6ZLLhxO59PPTRkwaKAASQBN03xxynNffv4FgDJkQPjm68symplWWJs3z/XZF7hhB62Ps2hzrqSYECPRAQRQ2igCglUilDtYMWj1NFknOU3UdQXCvKIack20T5LiTqViaUqBR10TBQeVxJTkkeeeff6FFzZvkRXZjmVlZZTQCMHKc08/8/rrr7zx5pvnjjr/6ElAxPyt+ZePu+SC8y94ePLk+vr60SPOSU1P+eyrrwDg7bfeevapp5567pmx4y4DgKKiovPPO7dHj56vvP46IeQYsbRnz57vv/3215+nl5eU0RQe7l5t5tVJBz/ZEYwKmlN9Hau9TdLs1fmy3JJmDIdUW40TJI5TL4AmUAI3UdRSUUz4Ls1VQzrn4JXj5OChpttp7dnveP0/sfMXOCWKsZeOm3jPPbquRw6BhQsW3H/P3UYoTCg1TWP8DTfeOXHiX1/6M5AP9O0337z68kuaqkgBlNKHHnlk2NkjIjUPhmE8/thj33z5la7RK6+ov/OWiqRElp/veWiS8/UvyN50A0b59cFBpbWppHGMYejj4GMkmmESU5oztbWpdrNoB9ufxPbVCM6BtLExmh9/FkgigaJ20OuaHk+Wu6NJwsVXjJ302ORhZ58dExsbcWrv2bPnqsuuKCsvHThoUGlp2ZNPPNamdd7Eu+8+Jl8dEetq63749ttmmc0GDR1KkMyfP7+gYGtlVUVsbGyfvv2GDB3SKjfX54tCxAXz58+YNu2CMRd27tr1mK2IiDExMb169x467CxU6L78g2wjqqUuiBIixjrxwUtR7tdL90GBzwz3NeiQkN7X0NsYpLlFkhjGMOIT6OMYy5Q0prS09C6maMX2l9DpXyqFG5SsFpDT0urZwwSAgnzX+vUbyyrKevfuE4nqZzZrlpSUsGjRIimlQpUN69fHJSS0bt36fxhAq1aueuSh+4VtK0gZ57feftu4yy+PbEPTNJ94bPKP3/zg8Wi33lx99aU1usq/+9F35/3KZrS0K4JKjxBEMZQAHOQRJ0rkTyAIBAGAEhycJDOltUU6WOg9UWkFBcXQnMsSHTPjaIXjrJFnT3pi8ujzx/iifFxKIThBgoiapv30w/clhw6Ouejib7/+Zt6cOffcd1+rvNZSyqMNLkT0+/3ffPN1apP0YcOHU0ozMzPXrl07d/acn6dN275tW7/+A5q3yIqImQ/ef3//vj13TLzrZOYxInp9vt59+vTu29vvr9+/pojkuxRb48mmcHD8vXItJWAyU3qFlU4GSWGgMQCUAqQAlNiQwRbxWwoAAZJIEi3UNibmWds20Jlf6IlRWrvWVueOYa9Xbtji3rKpoKKivE/fvpGzrGWrXErJ8uVLKaEo5drVq9u0a5+env4/BqAD+/bdNWFCbUW1pqhhwxxz8UW3T5hIkCCCFOL5Kc99/cXXLje9/daqi8+vEZy+9h/v5Jch1C/kHGOAz0YusTHmyeH5AkVEsrmO1hukCtohl+unFFznbJbZ4p5HHvjXv29NSEySUm4rKHh00sPlZWWdOneRUuq6vmfv3uXLl+fmtvr8s89CweDFYy9JS08/xs2LiKFQ8JuvvkpJTh4xcqQUIjUtbdiIEZmZzQJ+/4rly5YuXT54yGCvz1dbU/PKiy+mpKdfd/0NJyy7iYCspqbG6XTGx8cPGTYss0WzXdv31K4POEs8LN4U0ewYlQh1CYoEDtAQ7DuSgHQyFzZIIdHHtc52kMOcD1Vpq527sI5twx6vXLfevWVzfigY7Nm7V8R+7NCxY0V5+ZZNm1VNMwxjw/p1ffv1+yv1r38eQPV1dffcddf2wq0OTTdMs2uvHpOfesrhcETW9f333vng7fccKrn5pupxF9TYtvLMFPcbXxA6LqD1MoSUGMnU+iuDAAJxboxx/pygVDjOuWjUE88+3bFjpwamsOqqG667btO6dbt27Ro0aFB0TAwAMMbmzJ5VWFBQUlLCGFu2ZGmz5s0zMpvh7yVQOGx8M3VqYlzCyPPOe/XlV1549tmhw4b27N171Pnnh0PGvHlzunbt2iIra83atZ998smoUaP6DRhwMvR8+fkXD9x/f11dbceOnRRFycrOHjJ0SCBYv33FHn2blzgkSzElyr8alpEAADTHxkS55DPVqNa6d7fbtzY0HTZucG3csEXV1M5dukgpCSFdunbdujV/3759uqbVVFUVFBYOGjKkYeH+zCL8ucC1zZ6Y/PiaNat1XTdtM6N55qOPP+71eEFKQJjxy/S3Xn8TQBk3tn7sBTWM45SXXO98L9Rr6pUOpmQCpfiL4SNJJdjUtSBB+TkmVkt86KlJjz/1VFJSsmVZwUAQAKKiYpo0aer1RddV1b791lsRBaVd+/bxiQl7d+9pmZ0z6dFHw+HwXRMm/vDd9/D7jEZN05ASw7YAICY2Zs3aVR9/+EFlRUVtbW1NbSUlxOvzAsDSJUsRsVev3g2h39+jxwgbTz/11JOTJxUfOPjrL9O5ZUfelpCY+NjjT0x66tFoZ5zyc5x3TjK1FPjrRK5SggWkQ1i/Nvju9/L5l7yWUMZeXDfusgABfPetN3+d8SsiSik9Xu8jkx/LyMy0ma3p+vo1a55+/HHbtv+rEujlF1/8auoXDofGmfB6o559fkpuXutI+unmTZsfuu/++jrjvOHB226pUFV84z+eNz4lytVhmhtCW6DECN0J/gX0kKDm+zmRrPK2bJ37zEvP9x8wGAA2btjw2MOPzJg+vU/fPh6Pp7y8bMvmTe3bt184f0G79h2aZjR1uVwbN27YsW37jbf868KLL2mR1WLRgoWzZv5KCbZt3y6iKCAiZ2zq1C+9Xt/oUaMzm2Vu377952k//Tp9+tdfTV21cuXgIUOvuvpazvgrr7zsdrsm3DVRUdWj8YeIpSUl991zz/fffTt8+PBAwJ/dquWo0aOPvAeR5ObmdeneLX/r1so19Vqti2cY0iHOQFYBB5IksAlb8aniELR3N96+vVFcTgry1XXrV3Xs3DlCFhsVFdWqVe6CBQtNI6xpamFBoWlZvXr3/i8B6NOPPvnP66/oCgUpCVEemjRpwKDBABKRlJaW3jNh4v59RT262g/eXRYdxad+63nyVUIvCWG7IDIpASTi4Tg8/jn0KLUO709NZYHWb9jAKS++0Lx5FoC0LOuB++5bvWx5cfHB/IKC/gMHxsfHff3VV2ePHLlv/4GCgsKzR56tqqq/vn7enNn9Bw5s265ds2bNc1pmL1u6eNWqVampaa1yc4/Et1u3aT2g/4CExCSnyzV48OAWLVq4vd7UtLQxF1508y23eH2+rflb3nnnLYpohMKKoni9Pt2hIyIibtq46a4778jP33z7nXdefMnYzz79tHffvn369jvGyE9MTBo4aND+ov17VxzQy5wy3WQeG/9yvhoKwCRB43HVJ2piHO3UIdw2l2/fpm/fyfK3bh4wcECEEyc1LTUxKWHRgoWHjbK1bo+7fYeOfzuAfp427ZmnniAIBInF+a233T7usssisicUCj1w771rVq5p0RwmPVDetElo4TLXXQ9TNsygPUNgS0QExEjNzZ9DDyhSrXZ5v08h+7VzLz5/8pNPxMTERhZGURRfVPS8eXObZDQpOnBow4b1I88ZuWLZcl3TBw87a+oXnyckxLfv0NHpcf3w/Q/BQOC880YhIRkZmb379L5gzJguXbtRSiMIIISkpTdJTE6OZP/ouqNVXl7/AQMGDR7Srn0Hh9MJAAQxNibGMIw5c+Z8+9VX03+Z7q/3d+ve/eeffrrv7rv37Nrdq3ev+x58qLCw4IfvfrjwoguPdB9DxA/ee3/+vHmdunSJiooaOHBQdW1V4eKderGbZYSFh6H463JIYhoXlCz/xNOuFclrG8ptKdasc+/cWXlg/56BgwerqialbNmyFSW4YvkKSggirl61OiUt7XRLz04PQAvnz3/s4YeZaaBCDdMae9kVt91xOwIgopQw5emnf5n2S2ys+uA9VZ3a12/f5b59gqMs13AOD0pxON39ryQUU6DVTu+PqeKgOm785fc/8KDD4YwsSeR0z8jM2LVr5/aCwnGXXjF/3tydO7anpqavXrt6wl0Tt2zevHDhwqFnnZWe3mTfnj1paek9evaMhLri4xPi4xMVRYk4rqoqK8vLyvbt3bd3z+6du3bu27O3uLi4sqI8HA6blkUJjVRmuT2eTp27nHfuecPOPjs3N7eurt7jdW/atP6JxyYnJyb16NVzxYqVSxcv2rtn76GiomuuG5+Smha51VkzZz37xBPr1qysrKzs27+/rut9+vUNG8ENi7boJW7ICHMPg7+OIQmkmR2swfU/qH16k5ycUJMUtnK1Z9u2A4H6uj79+0WiN+07dqirrdu4YYOqqpzzFctXZGVnZzZr9rd4opcvW37fxAn1/lqNquGwNfzcs5946mnd4Yi46d5/592XX3pRU8jdt9eOuaCmqlq98WbXCsPyXhvkinUGTncqqV/3fJsm9muXX3PFXffeSynNz9+6YunymNiY/gMHxsXFIeLuXbsuu/iizt26nnPeeY8+9LCu6f5g4M13/kMQr7r8yltvvfXWO+5knB/dfqCkpGTH9u1bt2zdsW17cXFxdVVloNZvWRaglDySsyQIEE1zuL3e2ISY5NSkVrm5eW1at8zJTU1LPfI9pmnOmP7LvDnzbr/jjuyWOfPmznvjtVd2bNsenxD/5ddfpaSmA8CmTZv+deONwjYDwdDF48Y+9MijkX3FOX/x+SmfvPcxbcr8Fx1kPrOxAeM/SkMAYiuhD1y9Xc433ggkxdjf/hD/7CsxNhO3T7hj/PXXRwJNpmk+cN99s6ZPdzgcjDF3lO/5F16McKifSQCtXrXq7gkT66qrFFU1DKN3335TXnrB54uKoOfnadMenTTJttg1V9TdeG2VYOSBRzxTVwj3vwIQY0n+lzcUkdTQXT+nwFbtoivGPfDgg4qqfvHpZy88/1wgEGBcPvTww9eMb+CveP3VV157+eWXX3tV0/R77747FAxePHbso49PnvXrzPYdOyUnN9C4HjxwYPHiRcuXLC3cUlhVXWMxQ3ER6WHg4eDl0iOkIgmVAFIIQJsqQUUEAOoUCBEZRg21mIT4nNa5ffr27tevX5OmTX+zqA8vfVVV1dgLL/T6PJ9Pnep0ug8dOnT9+PGhQCA7K6ugoODTqZ83b55tW1ZxcXFGZqYQ4unHH//y4y9oaxYYXcR1+wzIISqxTgu+6R3bVXnyyZCuirfeif/gU6+qK5Mem3Tu6NENzYfq6u+eOHHp4kVOh8O27djY2OdefLFr9+5n7AhbtXLlfXdPqK6qVlXVNMyOXTs/O+XF2NjYSLRr2dJljzx4fyAQHjUidMsNFYqGb7zhfv9H6bjWL1OsMzALCCgV5+wEudZx1jkjJj0+WdO0eXPnPnT/vf36933wkUl9+/UbNXo0SIiYUTktWy5evHjZ0mV33nVXZmbmqlUrW7dp06dv36zslh6Px7LtFcuXvfryy2+89Nq8mbP2FO8xompZXlD2qjN7VYmudUbHOivPb2cFzBZ+q3nAygzazcJmdsDMrbXb+HnbIMv1QzMmo8xwMFxUeGDpvGW/Tp+Rv3Wr0+VKTUmhCj0SBq8sr/j0k49z83LPG31BIBC4Z+JdO7YX/OvWW5YsXDxo8ODRF1xYWlo6+dFHX3351ZiYmJatWvbo1eNA0YHdS/cqlma3CJ6BpF2J4BJKptj8ra7YSq/urHWbcFkFzS9U1q9e0TI3t2lGhpTS4XD07Nljy5ZNBw8UOXQ9GAwsXbIkr3XrtEY4qU8NoCWLFz94913VNTWaqhum0aZ9uxdfeikpOTmCnk0bN95/992V5fUDexn33l3pixbffOV96nVQLg1jyzCyMzADSNG5Op4uiercrcszzz/n8XgA4NmnnrZM48NPP23eIosz9sZrr73y4ovLlq9omZOTmpYWGxf7+aef2pZ53Q03Dh48eOTIcwlVGGPz5sx+6rHJH/7nvZ07t1lxAatrnT2wyuxebbas54mGdDNOOZKGcAoKRI4oEAWgABQICEJhwstYYthsEWSt60WrMMZYVr21a+OeOTNmrVq10uVyNc3MiEDZHwgsX7q0U8dO3Xr0ePyxyTN/nf7Qww8H/IFVq1Y+8exTBQX5d90xIX/DplA4uHbt2sFDhiQkJHbv2XPT5g0layqpA+ym4TNw9AvAWE4SYNXnekoM7dzR6tDO2rvHsW0nrFm7omPHzsnJyVJKt9vTo1fvjRs3HDpUpGl6MBBYunhJi+zsjIyMvwSgX2fMePSBB/z1tVRR7bCV167tCy+/lJrWREpJEHfu3DnxzgmH9hV36sAffKA8OdlaMM/zwKNqeHhQ6RGCv4yeiOKs7fC6ZsSnpTWd8vJLKakpkc09e+as/fv2udyuzz/9dMpzz23ZvNnlcBQU5G9cv37osGG5eXnlZeVNmzRt37FjbFwcoWTtmjWPPTLpw7ffPVSxX7Y07KF1wX4VZnO/9NiSSoyE3iQ2wjZEkAgCUaCkknttOyNo5wWgqQEMygorFsyYt2792uS0lLS0dJ/Pd9bw4bm5uZ999vlbb705fvy154+58NFHJvXt17eqqurRRx5p2qSJ1+etqq66Y+KEiDvb4XB06txp6eLFwXyDxzOeaOIZwVCaLRVY9rGWk03b5Vlt2pr5Bfqunea6dau69egeFxcvpfR6vT16dt+wfmNJSYmuaaFQcPHChWnp6VnZ2X8SQJ9+9PEzTz5hGmGqqqZhtevU4YWXX05LbxJZwv37991154Rd23fmtMLHH6ls1jy8bq3njru0yu4hdUgQuDwj9S9IwLE5hux2pTZNveiii52uBrMrMTFxwfz5P//08+7du1rl5t599z133n0XAPw6fXqXbt1atMgaOHBgpy5dELGqqurVl1544aln9+zdJfNMa3i10aPaTgxLwjGS4vdXQioSQKCknMebdsugzDDRgoObSudMn1tWUZbXunVcXJzH692/f7/X65z06OSPP/506aIFgWBw0cKFV155VUJ8/Ny5c6+4+qp/3XprhNwq0gVh9qyZ1SU1IsFmGcEzUgUrhaSZ3AgrK75wduwAebmhNq2tTZsd23fWb9ywtmfPXtExMVLKqKjo3n16b96y8dDBQ5qmmYaxcOECh8PZvkOH0wNQSUnxs08/9cn770sJhCqGYXbr0X3Kiy+mpKZF0FNUVHTXhDvyt+zIaiEeu7+qda4/v9B9++3agQzLOTooQZzB4l+WbqqmWr2+Pn9bQZ9+fVwut5SQlpbWt/+Atu3ajh176R133pnbOs/ldq9ft27t6lUXXnxJepMmkfzrlStW3Hf33YtmzePJlnF2RbhPFY8zUACISEH0GUvsBIEAkseYZssApDClQt24ZPPyZcsyMjKaNG2Sl5c39KxhxYdKHp88ORwIuD3uJ59+2uN2vzDl+cFDhzz86KOKokbgU1lZdfedd27dsEV29YcHVJypImoEBJBqllVbStb9oPfsquTkhFvl8I2bnLt2Vm/evLFnr15RUVFSSp/P16dvn23bt+/bu1fXNMHFsqVLig8dysvL85yI6/NYAAkhpv3440P337N6xUqHogFi2DSHDhv65LPPJiQkRtBz8ODBuybcuWXD1ox0fOLh2k7t/Lv2Oe+83VngNZ2XBSUV8JfjpL93Hgq7eVANOg6sLN21e1u//gMjkb/Y2Ji8vLzYmOhvv/1aCLFg3vw3X3u9V5/eV187XlFVzvknn3zyxCOTSiuKoEfIP7LETg9JAMLxzJcG/k5lA55o2q0CKqE1+f4FsxYQhbRr354QGgqF1q1ZnZmR+dIrr3IuJk6Y0Kplq+dfetHna+gKXVtbd//d96xavEx2CfqHlUqFwxmlj5ME1FZ2yTbcMNPRszfJyw7nZssNm9zbtpdv3LSuR/eeUdHRUkqPx9uvf78DB/bv3LFTVRRKyNatW+bNn+fxeVvmtDymSO13ZvzuXbtefeWVBfNnKxKpolnMRsCxl467feIEp9MdadO2d+/eeydM2Lp1e9M0OenByp5dAkUl+s3/1taEpfPaeuG0gSP89fDycTFfYimu6SmwUR9y9llPPP20x+ONTPq777zz7JNPOF0e2zJ79e7z1HNPJyenho3wlKef/f6rb2RM2BhUY+T6ATlylGeUF+EUW55QfYfHOTueValjxl50z733uNzugD9AKSkqOnT9+PEA8O5772W3zIk8SMAfuP+eexbNmiM7GYGRpaAKEH+R8+gkM2lQ/wee7rr+xqtGepPQ6nXeSZOTDhbJNu3zprwwJbNZ88j9hEPhV15+6cvPPkMARVFsxiTIwYOH3nL7bUf3sG6QQIZhfP7pZ5MfmZS/eZOmaRSoaVqpaWn3PHD/tTfcoKqqlICI+fn5E26/rTB/R7OmdNKDFd071xeX6ndOdC6p5q6r/eCxI+UHZ36LS5CKsJuFtDrX3uUHi0uK+vTrG/HHZ2Vn5+S0TE5JvuiSS267887Y2Li6uroH739w+vfTSKYZPK/Ubh4CLkH8hfjJn71plmCKZoZW5dy2aMeO3Tt69enti/Kpqjp71qylyxY9+9xzHTt1iqxWKBR65KEH5/46m7Q3gueUCE0STuQZCGqcaCY16Wwt9iyj+UvVPn1IXk6oZbbYuMW1fUfFmtUr2ndon5iYJKVUNbVP377p6WmF2wqrq6t1VSOEbN++fc7sWYSSVq1yIylQ9NFHH920cdOkhx78buqXpmWrmiosBhTPuWD0E08+1aVb98hxhIgrl6+475579u88mJ0Fjz5S2aVTXWmx84673YvKbNd1AfAxZIAA8JdJek6qrqqCZYYcVe7dy/dVVJX37tNHURSHw9EqN7dvv355rVtrmlZbW3vfPfctnD2PtAkGzitl8TZwiAR6oaFo8b84BHAPM7OCul/fv+Lgrp3be/Xp43Q683JzhwwZ2r5DxyO+4McnPTZ92k+ktRU4p0w4WUNI9W+SlhKlQ+h5sGcR3b5M79Wb5OaYrXLZ1nxt1876ZcuXZGfnHPGLtmzVauDgQaFgcNv27TazNV0Lh8NLFy/ZuHFjRrPM5OQUGuX1PvfsU3t37XZoDgnStMycli0ffHTS+Otu8Pp8EXMdAb/75ttHJz1SVlbdvh2b/FBlhzb+/Qdct93tWFou3eMDMtoC3rA4+PetkQSpczszqFc6ty/ZXVtf3at3H0LpkSh3KBh68P77Fs6eSzqEQiPLmdtG/jvB819Fz+E0HengZvOAI+AsWl66c9/OAQMH6g5HTGxsZKfZtv3kE5OnTf2O5rDAeSXCbQGHvxE9Rwx7F3O0ETsW04LFSu8epGWrUPs2fPt2feeu0NJFC6OjonNbN3Qj8fmiBg4enNMyZ/fOnWVlZaqiqopyYP/+ObNmhcNhGhvlO1i036E5pJS6yznuissnPT45L68NHLYqS0tLX3jm2f+8+VYoZA3oFX74vors5saOPd5/T1TX1TLHeD9EW8j+NsFz3O4RDmFnBtUSZ/7i7aFwsGfv3oSQiPU7efJjM6b9QtuFgyMruJP/HSfAn9GqBaICVrOA4nftX1FUUVner39fSikgcs6fferprz/5HLNYcFSpiIrsQ/zvSEfp5mqe3LVC3zCfdukMeTlWpy7WoSJl906ydOnikrLiVq1aHSkfa9a8+VnDhgHg3l27LNtWFCUcClFFoQ8//NDSxUsIoaZpjrvs0rvuuc/pdEXSM4SQv/z8yyMPPLho8VJNxUsuCNx9R3VKsrFhk/vfd2qbgHmuDkCkZA7+W48NgBKES7CmIa3Ys3lhPud2tx49EPH9d9/76O33aZYVOrecu62I0vM/PhqEnwSpCtY07Cr3bF+2g2pK167dpRAvvfDix+9/hJnMGFXO4kyMxG7hv8XcLUA6hd7WOrBBWTXN2aYd5rUye3QzwhYp3KlsWJ+/aPGCqOio7OwsRCKldLpcvXr3rqquXr92raIoQsh/3Xorff2NN2bNnBX0+wFRUZSR555DKUWA6pqaRx56+L3//Keupi6nBdx5e+2lF1V53HLOHPed9yh7U2zPpQHpZpL/T6yKAOnmoqmpF7nWzd+kOFV/ff0zk5+UMaHw+SV2rEX4/y72WQBAicLJeHpI3+vdvGxrVsusubPnvvfGOyTdNs4v43GG5BIkwf/2XQHqQmtnl+4j86dqTdOU1q2tHl0DzdLkwYPOvfuCC+fP3rNnV5eu3ZxOZ+TAff/d98pKSgAgISnh9gkT6ZQpU7ZvKyzMz1dVraKislef3knJyYAYCATfeOWlQH1w4AD21KSKDm1DpqF88KH74WewqrvhOd8AlXEp/8uGzdFnA/PZIt3U97s2LN64dPFSg/mNc8usjDDyE4UfqEQaKXmO/P9vuCMKQCVGfuKE8lii8DAZw9Vt7mULl69buYYnhEKjilmSAezwHUmB/11FHwFBFWobVu8nc95XCah5rUVey1DfvuHSMmXvHhoIBsZceKHb7QGA/K35H7z9DiDYtj1k6JBzR40mAHDWsOGKogBiOBSaO2d2RPVLSIjvP3CwaQtdY/EJdjhE7n/Y/di7yC4MO0eGOLEjFGH4P9coATnYaSHjgnLutULV9WaP2nB2COyjTgCUUpFAkBiKXuJRC6O0dXGupQnOFXHSomcS+AjAFNfKBM/SVMe6RDU/Wi12kbAqKYDy2xyhBLTRyqoP9ag06kJGlD9wbomdEpa2jLBBIsj/MnoiarLkIIBp5/iti+qffkc8cL87FCbx8aaiCdOW/QcMjE9IjEzrvDlzwqEAAlBFGTpsOET4gTp36ZyekXlw3z5FURYtWnTDTTdH0maHDDvru6+/WbUO9+0jzTJtbhOaZSrdDGmDgAiTcoPDUP73pRACYRSrVDMtIEeWaBvdRrfqCC0egpRUIhLqV5X9HtzuwUOaM6y7NWmZhJsYHF4qnQLP4OErQeqMAjoWJik6I5SHLORu204Js5b1ItMQXkuKw0VwHIyu1bROtdv7WVqQlDqEzwZNwP9s0xKJkkmlm2VtdAsJus73H3SuW+t0u7QhQyMNXDEYCC5euAAVwjhvmpHRqUtniAh0j8fbv/8AxhildP/efRvXr498Z4cOHbJaZldU0BVrPaoqhw+38RDKWspJA6sb+Z96ZARE4l6S5NwaLUGamf7AORVc58BRUiGpVKtc+oIEx4fNYn9N6y708cPDUx6tnHh7na6A2b4u3KUKj+cE/mtBVeQQ6FpptKnWUEy8o/6FxyquGWb0lI6E6Wna+xn6/ASt2glUApEgAXQRGl7G00MI4Cj0upbHA5L/eZ2fgKyhtJgOH2rrOqxe46iogKysrHaHM+3Xb1i/d99elWqMsb79+0UMtIZ6ysFDh0z9/HMpBbfZnDlz+/TrDwBOp7Nvv/6bNxeuXu26aHRdh3ZmMnFV71ewnY1cSjwDGhCHP1URRcC1Ms61Mj7Uq/Kwn5pLIKgKrU5XV8fRTdFJqhw8MDRwSFV2VtjnYcxSJt6fXOW0rIHlgMdXxCIJUekUXOGEN0JDQikpUE45yCNUV5Lw8IDSykPp82fpTz9T26dPvT+o7NztnD/HtWBhTOmaGNq53u5Sy6IN5FJSziVIKVGic1WS9Ipwt4rGt8Q7AnomgZ6p+AwBdlBJptCunRU0yLLVTpvL3v36ulyuwyk0M5nFqE5cTufgoWcd/hAAAOS1bp3TMocxpqrKyuXLqyurItd79+7ldmvbtislpXpKqtWmJbd2qPSwafpXbxgxVT99hhFFalti9YVJJMJLKBtOUyLAsS5W+ygjpSD6uvOCb7xZcvudJe3a1muKzYX85Mvo5Wud9tAyK9o8NkmSAAZU39Rmzm9TlT0uFFQqJ5FGCEABKBBDU7Z6nN8nO1bEH6nNRIE82uKDq5at1T//MlpIqSt2uzb+OyeUvPFG6bVjjKT8KP2jDPfaBORUHiW9iSTO+Yn6pmigpzenUkKaS6dnMPFhh9o6B1PTRUmJun2b5nKpffr1ifhoqqqqVq1coWiEMzu7Zasjzcsanl7X9QGDBnHOCaFlpaWbN21q8GS3bJWWmlZZjYXbNadDdu8k2H5FmhEz4y8JHyEhViU3t3BohDQ+eC8VqezzOWYk9u9lpKbZnAMgSAX1Urfnm0zPrNTRXazXXi2+6eaytJQQs5CZqCiyoNDz+edes1OVmeUHdtyPIZAw6mFXD9fAlJ9z1U8StS0eZORo/ReIBEUSTpX9TjojSnsvufmyjimlWUrF7xt4cWnl1Ie71n0x1VdQ6KGKZJa0TUxPCd98Y9nrL5eN7ma5ZiU6vklTy1ygACBwTtPT7IE9mGN2krbXK5VGTwWAinhThh6nEXFGtAIbxV61Wxfp0M3tO5wVFbJJ0/SWOTmR1zdv2lReWqpQwgUfMGjgEW6h3/wlvfv2dXu8UkrO2IoVyyIXvT5fu/btDEPkb3VwBu07obuWiHoCf6myFADAltDGpwxJstKdlEvZqNx+Immdpv+S0i3Xuv22Gl2VQiIB6lwfo33cJMtUn5hU8cCD5c0ywqYlBAeUQFGapvb2uzFVTmb2rpYAROBxOr8EDqpCH3j8oQ8+/vyKHtenLsjVPkhWV0XTkAYKICKtcihLopSPE2N/yBogz3301qc+nfpVx25dbBL43TRIFCCt3hWVmv3+2/GGqUUY8RhHy5LNM4P3P1D86KMVrUxd+7Spc10cAgoJDo3ddlt515a2Pj1VrdEaqVpyCU2dZEQib+1V2BlIPJe8RnH5aYd2tpS4abNuMWjdJs/j80WOmhUrVnDGQKDT5e7dt89v58GRf2VlZTdp2nTX9m2U0s0bN5mGoTscgNCxY8cfv/s5v1AJhJVmmXaKz1F8UMF4JuRpK9ESwBZSSgQEm0OveJquis7RZEOtdBAEBAKgkpObXZJq8xPSBb39jqoYX1giV+pUZUayti5m+NDQjddXJCealik5PwJuqWo4bZp75ToqxlSIKAvtk8TEOCAoqqplZWc8/OSjV1x39S8/TJvxyy/F6/eZWX4SUJS97mYJWQNHDBk8fEir1rkKVQCgvr5e6HhM0zkUIL22GFi+7Nv0X2d6x5xfbZqHDwiGCGJIv9q2rYy334udMTMRyhxoEIE8Jtq8447aiROSDyxMZOcVAZ40j8MWDSewyaF7LE1w8N7xyvQySx5+MIX8KcIDgqKYpjpJ8yyrzq9u26EBkZ27dIl8qWVZmzZupJQyJrKzMps1b3ECAOkOvUPHDtsK8nVdP7B/f/GhQ81atACA1m3autyOohIsKdMymljZTWH/XlXvHD5dM1hKiFKVnnEqBcmkVFH2j5OWFKOSlVrTSVFqSOolLK+2TM5PINyoVAu9WoHn6jtqW2b5A35UHRw3RUfF2jffWTV6ZB0AM83fmVJEkcWljs8+9dktTaOlH3gkr+DYJBsJICUSoEcoWjKbZd464fZ+gwbceuNN7r0ZtXV1E++9a8Q5I90ez2+Q4ywcDkOUkCCPRSQDs5Wf5Pk/+yKqV89gQrxx5IEkoGlBfJzxwL2lbVpHv/tudKlfo61DgmF2C/811+hTXoqyc6PsVjXH14VJACeh/RI0H+G2BAk4MpkyxvrEw9g0zRRSJWADXVnDai1GTv8IE3u1FhkyJoYdPOQ4eABjfJ68w/RTBw4cOHjgACGUWXbbdu2dTudRCuRRo33HjpFygkAwkF+QH7mY3iQ9LT25ukYeOKDqOstthaJMlX+i7A0hxEW0Cvfnqf9pT6a0JSm6CDPoECVebS/f7Ai3ZBNJpHnCbiYIxFBxeWzP9vzss+ptEwjlSLB5hjXl8aoLR1dJwY9HHVL65Te+ffXU7lclKEfRsLGP+QEEIIwoVDmGM5Cq1Ol1XnvTeE+0u1uv7m6PRx5FJG6aVsgIS+eJQ26SCNavoqhOmfptNKHHvoNxEIKPGV3z9JNVWU3CKIGqYFowbFhNlw6WuiiWhtXjvxYBwkIAyluztNc74svtZHsfMwSkaeLZNvhmR3ywlRatYMgWf0ICISd2EbTK5U6H3L+X1PhJQnxC08zMyKs7Crf56+qAoETo3LXL7y2Qo0Ze6zyX2wUAjLH8rQWRi74oX1qTJpYl9+xWQUKrVoJUIjHo6YYDEMCW4uP94WtWmwtqkPEIIxcIIUwBXx8il60xZxcbJ/anUVB2uX3lzrGX+DWHJaRgQHr3Cj3zZGmH9jWmgeK4DymK3LHDNXO6R3QJsKQQYYASBIkknR4/fZQiqopytHEZCARAgsPpkEJSQg+L0YY3mKYZNkLSKU54v8jRTgqzrlUzfvXs2OFWlePlMRqmbN++9tknS3v3DnAppQCnxseOrXNWaXSXE0+kHyDIuaXmFauN74qoxTBymEkAJmFxpXLVGvbpgbAtxWmrpwRkiGh1WqscgUh279VDYdEsu7nb7YncRH5+vpCSCBnl8+XktDwpgFKSU1JS0zjnlNBdO3dwFinMwVa5uVLArj0aY7RJU8ODVNYo8GdkEDgo5PvtezZZZRYoKAmAQmFLPXkg3yy2mPb7icbD6Y2EEdzkbdva7NQxzGwQgJTA2IurmjYJ2hY5ib5Fv/3aXaUyu0slSNGQWSEb/o7JuAAGlFBF/103iVAoRCgllHIpdN0RkYN4OMplmVYo7CcOeTJrVAqwO9bUAv/66xhBTtye17Kwabpx2dgalAwALYadOgQ75XFlY5w8HA8+JrihEXnIZvcVGFvqiEIkAVAQyky8fyvbGrQ0Cn8uvCTricawRRZYNuzdp4OE7JyWBAkCCCG2bd9GKeVcJCYm/laDezyAXG53ZmYm54JSemD/3oDfH7menZ1NFCgtcQYDkJoq43S0K5H82YA3gmjmwiQdAGlIUIqQ7pSJjobv++3pEZQKF+EEqCRVGj3kHtAv7HSYQqIEJADIBT9J9YeqyvxtzoWLXbxbPY+2QOApJpVJShRKf2dbBgNBVVEoEkB0OI8l8GKMGeGAcJ7UnYECWbRpdK9asNhRWOBUTtLqhHOUh+WnlODQed+BAVrsJlWapEAYJeX6MVYjAUjSMc0lCEJIEARM0CHVBXCYMl2ebjkwkbxKSXLRpHg7HNb2HaSapmS1aNCUa2tqS4oPKQSZ4M2yso7hMjsWBVk52ZEe2/V19YeKD0UupqU1cXlcJWW83q9Fx0BiDBcV9E/HvwTAoGTqVOhHB8nla9kvpSTVhT1iKDumkS2issanHnSjQmixK0bBTh0Mxn8zoiQQOElpjpB02g+eep3b7f2RxKA/uFuUIF1QVl1y3x33rFy2UoiG2ffX17tcLsu2NUVRjlr/srKyH7/94fEHHg3LMHHyP4KmkKxtXY3D+u77WC4b5XJnAjp1CMbqkhQ7JZXqAY9jne+YaCPn0DdGSXXTX8rVK9aKj/YTJ+JZSYgios/L0w6LILJSTE0Er9euqYaqGkVzqM0Oc3RUVJRXVVYSQqWUWTnHFhkeezi3yGoBKAkhoWDo0MGDEVab5JRkr8dTVxeqqKLpqXbTpri6ishIL5vT9x8mqEoLtzZxq/HjIctGeVc+3RbQu8SpP5ZY8uiJYoSW6dRQzKwAlulNkkVSksm5POUBr1K5e7dryRIn61nD3AZhABIEObnTgaPdLFQ7Zv/MVd8tuW1htza9LrlibN8B/UKhkMfrM03T6XQ6HA6/P7B+zbo5M2avXLW8OLyXtQjL8w3hMyU/+SQIlF4bOgdWLo/es1vPahFipzI+OIfUJJ6cYJeVuKis19b7SD0ljAhVHGmsp1PsEKu+tJO/v88MclEYwPygck6anqCxGvZnMqFQIq+kScnc7ZGFO6jfT+JjYmITGtohHNx/IBwOq4qiqMrxzC/HAig1Ld3hdEnGOedFRUWRi9FRUTFxsVWVZaWlSDqKJqkgdiH+gbPiD9UgpOSJbcZuv6VS1BAZiLf2GDleTafEZLwBHgRIvaL4HaSK6nvrSLWeksRcbtEoJj+Kv851VSOYeXXAhQQU9BR6AYKwMuuxadA+5J+/pnT5PQu7te7FOEtISrIsKxwOP/fkc0uWLD5QuctIrWa9DZFpSB+LEBGfolRIAG9dXbnCN2uONyc73JgZ0nSelso2l2iOvV51r1s6BAmpIto4snM0Sj7Zzwr8BqGgE5Agvy+2N9X/Wc8uAnBJapWmeYBEVFYo/iBv0SI+6nBvqP0H9nPOFUpVVTtGAToBgBLiE6N8UdVVlYh4qKjhCFM1LTklaceWwvJyHUkoKZmTAJEWhdPPOkaEOsuuMUGjkSgoUABEuctvkqOdOCiVWo0y6aAoVsVb9UpMWwOQnXKSKJEVVc7li1w8z8+jLRQoEUjEgMc/tmMRQPAmQZEeEmXhxet/0bZFZ5a02LNtd2ll8QcLXmatQuIcU8SYgkjkgOwwB+8fbyKBdrRF84KLFnvGXaxHRxviD0nspARVkfHxnOxwKCtjnJRwRki1KmNMPGLMclboZxQxMv0IoBPYH7QJ/knOVMmI9ENKqgQJFRWUC4iJi3E4nZHkmEOHDkU6N7rdrsSExOMMuN+PmNgYj8cTIRQrKSk5YggkJiTYXFbVUCllXDxXGcXwn4Q8AhznGQGKv88TRIBKJc4jLrkooO9x00qnx9Mo9kBFgXVrXPvKVdE2AATEaTobkCMIYMlha2SNeXXpjhbrt6YsDV5RZF1ZznrX8ThDSkCbnCaToWRta4sr6ap1utKI/myUSKfbomWautd1yUX+OJ8k1U48brpQNnSN/e3Knw5j2EQJQ3IKkxIrKhSQmJCY2GD/CVlRUUmRSC7i4uJdbvcpAKTrelx8fKT1W3V1NWcN/ua4uFiJWFOj2raMi6UqR2mesbR1eTg8hUfDrFyPi+GjRtXktAxzAxoZcmW2sniB00gOmskBKSQ5HG85hcp/THITB2DSjg1ag6rMIVV2SlCgABvRRhRH4byRjy+AJxvhpOCShV6b0VOnHCISQkwDcnPMMRf6vT4G5erR+0AeLlU6M/W/BKSJDqA+H4LEyhpKJSTGN7RotWyrprqSIOFCxsTGuVyuUwAIAOLi4qQUiBgMBkOhUIMaFBNLKQbqic2lL4pRDjKs/H0JrVIgrXUkJWB6Aht/TY3utA3j1MJEobK4VN1YQKFVEDSBjTQUEcBSSLWOSIDK3z4kEBgAQzwmQyjSMZMCsWmjfkKi1BjPDW7d4jhUrNNTRRClhLBJnC52/VX1cXGhlASO1Qr5G5M+pQijU6FuF2cM6vxApIyNjW0IvVl2bV0dUBTAo6Kijm+XdgIARUVHR4q8wuFwKHwYQL5oSmlNEIWluV2gAYD1txXqIaAF4CdJSYyj6N4tcMctdcKSUp7iiKcUNm5yVoUVq3lIysbCW1Lp2OGJ+qgZ/SGBHnARiVI5ibQjEhSJApQilz47zvtJU2Wvu1EZcRJEs1ClSTZt0smp8ncYl5LjnbfUdutWK7lMTrIxQIGRv2+2ZRg1FZxuadokHNIESl9M9OGIjRkMhAkikRAdHXWCTXv8JY/Hc6Tk1jwcSna5XEggbAjOQVG4y0nr7L907v7xfBOuEJvGxplCCtvG0aOqy0s0dioTjAu6Zq3DjrdkjHFaaooMYdPo5k1iM1Z/t6w+vpx1CfAWYalz4Icd2BRAUFKrkB1Omu/01sW2apJ7MHgwbFQ1ago48jjDig9vXOs+d2Q9AP+DzWfbePEFdQlJpsWlQ8PYeBsNJ9gUFPb3JJ8jmKhQcOpo29IyASke0XWCoRDnNkqUgN4T9ew9AYBcLleESsGyLMtqaEzkcOpEAgsTDoJS1HQJFvnbareBMEpt6nEzKbiUCoBITjXEH8b/CZG1dcq27bps4gddNN4ZiwDCFKnpqa++8/qmjZu+n/r1gtlzyl3F0DnMWwWFi5GQSva7cIuuFUc3i80aMGTQWSPPSkiIv/Kyy7jOGlkIKFUum1j5O111ddTr5UL8gQokk5NDXDQYpW43UIbI/s5yQxt1EKoGnIFlgUKpfjiubJoGFwyIlAjHK0AnBpCu/9YOkvOGRdN0TRDCuBQ2pZRpCpys69uZ2BEgGEgJKm1ItgAAcarsEUrhUJFeWa3y3oY8Tf1SMESFEiQdO3Xs2Knjrp3X/vjNDzNmTitbe0im2GqpK9pO6NGl11n/GtG1R1dflA8ADh0qDobqpaOx64oAIt1fscFXVKy0ybOE+GN3IjmiD1EFSEMKwd8y4YggGSAVqsJNGzkTqGiKqh6O1tmCRaZTarreKABRejjpWfIjYRpKFYIgpZQCkIBCUDYUhv0ZTVpECiv+YPKplJFU50bXSVGEnXtIQNgiPnS6uxUZas7fMiiysrPveuCe+KTYd956J7oyzu11Pv/aSxmZv6ObDAUDBjfQIWQjE3IF8EQzgHLvbke71qHT8d1Ljkw0dKXHP5jSP12NK6UkSJCAlMgFEiQEG4AhBJeyAbwRAtpTK9FwuKJbyt+a0CCQyB/AUUkxfyryKwG6xzqc9OQfjQRLCQbCiI2eFS7h4H6de7jwnS6tAiLD4xuIhsNm63ZtRowc5ouLiqBHHJ3sUe/nhEmlsfVcUiL3MO61d+9WG7/WiGAYKCn5g3x7CaAT7BHv+vNnnIwQE0e8Hfj7LSEB5WEnCzYWQL/dPx75GgnAJchIYFsIKf9MJAMEgJOQG5opTXTyBzycUuVCtyursJFlPwjAmVJ0QBcxTKr8dO8LGR4vn2vr6rxen2VbEYXgGHdSfV0ACJdKY1vsoASpcYjmxSWqbTe2AFUIqK5ShQ6ondSXxSU2cdLrMokTiZB/Ej8Na3NEdhzON5W/a2QlGwWgI00tjv5EhJyJI4oGPwiRcBpMAEdaWXIB2W7aNZp1jkEupPy9PANAoCARuSqEl5cV66yRyZkomU1LK6WM5oin2YxMgmBE045FaiBQ5/W5DTPscGjHT54/4OcUQIkcHY36PaRSRJvV1VrYwEZ6yIWA4mJNeJhQBSAcLYeOTB0TslO00iuKZ3sok3DclJ56aRrUKwQpj++QeJTuhY2TQJQqkXcerURTQkGi5AQYUIKUSrAba8QjAgEQEoQEW2DvBOqjsnc8oZRwiUICAkQCYRimWn4UcAq6kHF2abEjHATSiNx9RAgEMRTS0GsC4mmZuwgIJvDjKhvq6vwelzccNg6fbr+7jZqqakat063kEl6rpg5MU2mMBEKUhqkVHaKQYAiNIyNafjQx1Eh7PAQQErgEDUnveHQpslecakvCJQjRaFBH3sYJEiQUpAAuJBJyOAMTOPst5VI5UU7TCZRoTdMaVA8pbcs+bJo5gEohiG0Th1MqKpesUTcpATRULs1wdPQKWwgG2ClKGox3jSIvt9EtITUqiy31s31WqWlSBM+SRPfmuPphxSItVLLNV13tSEsPnNodjxAyZNiU4BanSxErAZQUMmf+XPNOdvFlF3fs0imyM/x1de5cT3llpdvlhkiDTYBwOLxpw4a5M+cunDefJoNU4bR2OzpFKCwtq1FeQUpkcTmpqFBkG6aXud1zEkitXp+5TwDEa+o1TdV0BzM5aojdfRiyxZhU3sStKhJ1ihvr6VdFoTA/tTdMggRGNAUUCpwTkyGlRP3NCrOE4BGqMb2RVpjD5SSURBSrUCgYueh0ulSqCouHLRmrosuBMiwbCXCDs5nFZvNs7eJUSUBaTDIBLkWel2xrSOdXK+/tMcsNRgigAqiCY49XfJIhs0PVNuzYozbNAM5P/TOWRWwOTIuYb/I0fJxcWn0qK5uEfli1b95Nv/bq0m/sFeO6du9uW4bH6zJNIykpEQAKCwoXzJ6/aN68XaWF/tg66G6wliGJAkVjo2ISADTBObHNRqlAhODefc5qQ2oHHXR+tDPosFIMULhCSJXJfi6R92Vr/ZKkLRgTwCWk6vKSZCqRfnNITC82Q0w0TslAaRCPCyiCwTBsCk1RjqQdGuEw5w1Z+i6Xs3GeaLc3IsGklPV19YclkO5yOUPhYCAoNR29XgB/Y8m0CMIhiz2Qz1dVqXdl0XjNliCJxHqmvH8AP9hnBLhoiBZSaRDRt1cwPo5Nm+ELhrGgwDFkYOOWh4OMEMpJeboeck4Yz66nzQO1BwMzV5cvvW1hp9bdSkvKdU23TGPjuvU3X3vD+i2ra9wVIseAAaadaIDCpQDkcFruGUGEAGlzggTh1LuCbNiihUOKb7Pv/HMDJZVywT4pScRgkgV+ceMmMT5Duy6DaESABInkoInP72Q/l9iSSIqyUfcmQdRDTDRShZth1TLAF6V7DhcwBQIBZtm6qgDgEbq7UwAoOjqaUoVzJqWsrq5ukEAuly866mB1eX29oqpmQjyX26kUBBrn8aUAEuTPJdZFqa5kLUISL/02/abICnBOacRERkGE7bSETSfcWd6pk/fdj6LWrVdCQUXVbCkbEcUGpID89IPUCAgMBAqRGcKmhv9QcNGGMmc49ouPv6iuq64jZcEWNXCBJZJsGenCJBHtiAuMyIZ+7o13swMgl3CK1SUoAwFl42atZZZ54zV1/fvWP/RICnMKUCKfRAVlmPMfitgl6WoClQQlgjgQghklFsFIykAj5Q+KWpLQWqoK1NaonFG30+GLagh71dbWCM6kqui6fkKm+hMAKC4uVtU1FrSFEGVlpZGLbo87Ni5mxzaoqHAABJpnIK7RpI1IG6kDSC4g16u28QED2Fir5Xh5moP1iMFvSoAejjgBkSSeFR9y1/tx8MDqdu3Cy1c5gyGM0U/tbaGqIATQJoDyTzptJQIDCdJMD2B6UJSFC7dXywRuNw1IDwNA5IAcD/d6PUHhliTyjxP4CacEQVMbQwCC4TCMGe3v09NIiA1V1WkHDyiQWicoBx7xHwOX0DWOpjpkjSV3+EmHGNk6GnJ8aqHfajznieRE1kKTdEFQlpQT05YJSfGRKhQAKCsrQyKl5G63z3eiWNgJrDCP1xsdHR2Jp5aUFB9xT6empEiB+w5QRNoiW5B6SYzT4PliIAcmqkDwyR3kyvXmXVthv6GdlaSoiHA4ci4ReIpRWkVLSyhj4PMZI0fUREWzU+qCUoLuAE1BsE+5NCgp/HGGO3IEDiwxaPWvtHJrpNNGBsgO+0R+53VoSFmTFIBTx/ZoYpy04AkBwKSqipoqTilQhYDoaHbu2TU+b9DmUFKmllShTLEi7rcIl4CKOCyJHgzRu7bCVRvY09upBDo4gcjGG6EEpB9dQbVFcy5BHiiits2aNMmgVIk85sGDByLtDLxuz5Ecj1MAyO12JyUncMEJIcUHD1qGEbme0zIXAHft1owwadbMTlQ0eUjFxkFdAngocWnqdeutTw5YEsS8CuvK1eGiME1x0QbCs4hJkGz4udya70EFuARmAWmEW0dK8LiErtsioMhT7Wx9U5S+zQcU5R8b4QIjyUDHJP0cT+6BCihlDsfXCa6vUt2L4v8g/IL1qscjNN1ujP9aSrAtEIIoFAu3uOu45Cm/cdMICclOpcikV64151XaDNlHB8PXr2UOVXPTRvN1EJClNAZlVgseCuGuXSoh2CwrJ7LRbNsqKjpEiSKEjEtI8J7oCDsBgBRFSW+ayYWglB46dKiqqoErKK91G4dL2bcPi0uVlDSW25wbhcppqBsI7+wMrqm2VOQopUblQYM9vzvoNyU97GVFDjzKZCnBVSudtk1JJIjXGEVQoMMpYqI5qVP+yG2kSG2PK2p2um96hvZrIg1oJ039aaT8pwASlZVRjo9Thqdf8MCjD3m2p6r5USf0n6NE8NOYaOFwyEb7OhERLZsuX+HgKbaIMY4AiCDU2eLF7cEDFtMpUAEOlOtqrbd2huxGd7tBJCzf2boVJqVY5ZXqnt3E6XC2bhNpMI3lZRXlpWUKQcl5ixYtEBsdymjduk3EWVVfV79t27bIxZYtc1JTE0vLaUGBw6GLs4YI2KpgkDYmXIUATMigYCoBRJQIUoJCgAthcH60FipVznMDm7bqe3a7KG1IlJaNkHCqwtLTONaoeDLnNQFSp6lzoi6++LIXX3q1fW0P/YNkdZtPkD8Vh0SQilTLXNoXiU3Wtn7gjkdfeOuVi8aNG3Xe+WSel9YeV9yOIG0qa/SUROZ0noaWT6nYs8e1OV/H3IBQBDk8WQhgcm5JoYCEBt8FqAghybgUjSJOQYAA4dvUQYOYy8W2FDhLK9XU1JQjxV+7du6sqa4ihEiElnm5J5nUkwAo0h3dtu21a9Ycsc66dutumbB4scuwxODBRoZDNTY6G8+JhMf9+0hrlt9e4mBlByqpPWeOixISUY+wURMNmRmM1DsxrMCJC8tBWR6bLDLHXnFZv/793/n0/WvOuTF6Wobj5yQaUIV6GpoDUACB2rJo7dOEs9JHv/vJh5ddc0UoFHrv3XfnzZ3tqHPScsfxTmpqoFJPMjJMgqLxjJqE4pzZ3hoijOx6yY8PNPzG+BBJLW+8DxoUsDbo6RoMGmjbBl2y2GuavEv3zjHR0ZFvXLVqFWNMALhc7jZt2p4GgJq3aN6kSTrnnFK6euWq8GE1aPiIkU6Xsnqtc9dOT3q6fcmFzJzrINXqnyI6PKkpxKNM0aZu9lzPgYOaojRW2EspWzQ3dQOwVjmxFiKIs8wZCoZuv+WW77/73uvx3fPwA6+89maHYE/9w2Q13wukcbyhCGqJy/N1epMtbR6564nX33uraUbG119NvWTMmKlfTB1z8cUJSYmSHRfWJJJUq46w2iLHanyugKLI/Qdds+Y7RJs66TNQ4MmQd9q5ihSwRmPz3JeNEelp5q5dzrXrVK9HP2vEiMhDhsPhtatWqJRyztPS05u3aHEaAHK5XN2692CcU0r37N69acOGyDnRtWvX9h3blVXzb6Z5bBsuHRfumUJD37kop3DmuOFRgN2hvtSEn36Ilo0uweccmjW3vC5BD7nwRC5YlGgb/LIrrxg0ePALU567fOwl8+bM7d2vz4dffnrt6H8nzGnpnp5Mgxqcqn6DMOKclejZFz9p8uNjL7ts1sxfL7zwgldefmnY8GFTv556w0036rqTc3LMuSsIkBJPnAebZZi8sdRKkhD88TtfaZDYHWrlGaxhQERBwz+4uqXBZZeEua1886OvrALadujQtWv3yK9s2rhh1+4dVKGMsa7du58wHRH+4PAfNGSw7tAAwLLMn6b9ELGQNF2//KqrdIcye653xUpvYrz1yCQrtVgP/eShkp4x2l8BPD7MutT8PNOzbZtbVRsZuCbx8Var5oLu8yDH41UQAMmFSElLvfX227+YOrVVbquHHrj/uquuKdxWcPPtN7dv256siFJ2e+Qp46MMFaa4otyvvvTyNVde+ejDD3Xq1PnLr76+fcLE+IQEy7QoIcjFMckKlBG615eRaSclCdm4fG1NgYJt7um/+uyu1XaCibyRCuGpLS8CxPzRnVzkmPQQT0xkq1Z7Zs51aQ7l8iuv1HUtcnM//TjNNG1A1DRt8NAhJ/+yk4wOnTq1zM21mK2q6qL5C7dv2xZRwgcNHjxo8ODaWv7aO9EHDjg7dQi9+AxL2eIIfOnBsArqX5Q9BAkCBRBgdampdNgffBBlW0pjsq+lBIcuOnQMY7Gu1KnHb9dIflyEVSQjM/PRJ558/6OPfFG+O2695ZIxYw4eLEpKSwSrEb8jQDB52513JCYlVVaUf/Tpp5MmPda0aUbEKY+EUKqgwKMNdUmA1GtKsd61s6FpjUohQgTT0j54N7rKbdhdq6QUkkogCJL8ldxWVABDaugLX3yh/uLTdqdO/v2HPK/9J7qulg0aMnDg4EGRt+3Ytn3hgoWaqtk2a9U6t/1hqujTAJCu6aNHjxFCICH19XUff/RRBPuUKndOmJjRPLVwGzzzfEJFhbNP//r/vGa3qdFDr0Xx7S6k9LRUInEkLw0BA4pjUZy+z4dMETEWH1q2dJ3zx+kxmtaog0xw2a1r2CsI2e8+rgRIIidENPDYRX4zr3XrF1995e577y8vLX/ssUnNMpsIsxGtKiQIjimpKVlZWVnZOS1b5TWkbR/uzKcoCvDfF98SIAdcPoGdOwc4b5RWp2n44wzf0rW6PaScRdnEUvR9XteCBOJXI5JeApxe+hgFUFDucPpf97aqVf/zMh/UL1BR6Xj6hejCQprZvMntd01QlAYv2kcffhisqyeESCHOv2DMCePwpwAQAIwYeXZOy5a2bWuqNnvG9CULF0Z01aaZTR+Z9Gh0jG/pCsdjT0cXHXR26uZ//93wlT1U8pE7ONWN5Qoq2BgYcQm5Pj1aoSKyqtE2MRXvlxlRn2Y65ieCV9pt/R987N1c6NS1U88W49CseTgvy6ZbvcCPJaCRUhLACIff0SdcZrNm3ihvSmoKVVTZiLA/CKSSKIpCFWpYxmF5cQRAoCgK/L7xMGFEzfe2zDGaNbc4O3Ump6bJ/EL3xx9EsfZ+8HJtQaLn8/SoL5opti6i7Qj/T5RC2/ocjaoOpkAUAuWa8aVHfhh9VS/68buh7p39+0v0SU/GrlziiE7wPvTYpIymmZG81kULF8z6dYaiqZZtZ7dsOfzskX94Hp58eL3ea8df17A2NnthygsV5RWIKKXs3afvpMmTo6Kdi5c47n84acMGX5NU+/HJde8+x3vaTvPV6NA3XizRCEVQ/kjiSolXZSjtfAoTGNnbRq9qEWO4yt3pm+Kdn6XhPldVjfrqa/E1dU5KT1nTiS6HPWBgWClyK+UnYIlDQOW4zPBQKIQECFUp0YQ4taaKAhFQ0VRVVW3TOkYpQSSEKpE+m4fXT2Klqhx0DuofcjttOJUCRKisrXU8/0psWZ0C+93OT9Kbbox1l7p4jBXoVSGRgwQmoEMUHZfxh6WxCKgAoQRKNONbj/GKp0dY/88L5pOT/U1TrHWbvfc+kLhkseaOcjzy2KTeffpFypErKipefv4FziyBEqS85rrxJ3RANwpAADBi5MgBgwaZpqmo6u5du55+4gnTNCMYGjZ8xNPPT0lpkrBhK7nnvoQPPk7wh+iQof4P3wu+8jB0Dzn4mzHBT6LkDidh6glBxCUk6rRPPHaPoyISZhLIoix/z0qG4vLLA0/cXTOyi9U8wyrYrrz2RpTViEQ+xqB3L3+aV2hb3cf8KBGEACH0WADZtkWRapqmqRpajTgLOAIoqqrqusO2bfn7Ch1EVFQNj5IMCKhvikvzkl59Q4KdQoFGlLapvvZmVOF2JaupNbKT8fi9tVdcGRKEBHtWMl+4gRdRQu9Y2jdOxOvkZEITbSq2O4KfRPG3orv59dcekR9+EB42xB8Iknc/iZ9wf9zGzZDSJOnpF6YMG362lBKRWKb59OOP79y1XVE127QHDB589shzTuVLOoUfQplw110FW7dWVlToujZn1sy4hNj7HniIUiql7Nev/1vvvPPcU0+tWLb6lbe9i5dr4y6u79srdNGY4FlDlZUrlO+nKUu+VOvdUrkkAOlGJANGSGRSAoApoH0UTdJ4r1j0UBLgkiASS4i8+uDWqJnT9dderx08pK6qWi0uUYoPaoEARseeIrTBOaamWP0Hhvb/GkW71PAo67cdL4AAOV4CWZZNFVXVNFVV0R8pJJJ/tMQCqERN01VNtWzrmBtSFEVTld88fgRorY753v7DQ4nJ4VOmkiGCP0i7dgmNGhVIT7Fj4uz6oDLhFl+gqd9qWystZAhCglclXWIxSRNto5Sfi5lOABEVBBJxLBKQtYrxqSe6QhvRk466PtytWzg6igf82uw5sZ9/7d20WeWC9e7X4/6HHs7Kzo4EzgXnzz83ZfbsmbpD55adkpo88a67KaV/CUARFeHeBx+8/667hBCapk394ksEnHjPvbquSymzs1u++uZbX3z22ReffLZ2Q8WWwoRuHUKjR4V7dAkMHBTs2Vsff617ScBSE+zDcS08N83dPVZYXFhCdvJSznmmCx5vrddydBBpMmVqmX2gf1nBZ00/+sj371sqoqOs2GizbV7ItmVjDGAuxfCR9bN+SSreEsUHVB4xrCKdTTRVOx5AhFBVVamqIj8V7RoCSiRANFVVVdW27KOrFsLh8PzZ8w/u3KO0p3akeyWRdFNUIsDwEbXAZSRR5w+2gBAYE20OP8uQAgQHkPLTD2PzD6jmlWUZUerYZJeLWKbAaEU2czEu8OZM0ivKpRCpEVxRq8woC4CUIACjOEmV8RZ55CErISFUH8JZs2J/+sm3dpMaDLHk1PjLr7ri0ssudTpdR8rYX3xuytQvP9N0VTJQVO3eB+4/no/stI+wyBh61ln/vvNOLpiUUle1qZ9/8eD9D1RVVUXOMqfTNf76G9796KOxl17sdrqWr/Y+93xMSRklCD/9pC/fKR2jgqCzSI0iB7m8Ihy2xaUpcEMT0dZn21xSkKOT+c1NWN9Yua7a3ldrsfSw1af6u2lRK1dHUSJtGy0LGhlrYDa2aB7uPySM6+JJtf7bI1IUVHz4zoeLFy5mDQS0EQBZhICqqpqqyFOXeUUyfqiqq7qm24xFCCuCgcD333x/7WXXPPj4xEPZO3lrAzkBIkmNLtf7Bg4MZTcPM9aQbHtKf4Rloc2QqrBmdfT3P0YZvatFev2BOmNttdUjjl6fIc5JFhSACdnGy6/N5GMzZBDksqoQP9LGCoU+PLjTst5+n0hCbUN7/z3fstUOTXdeMu7i9z76cPx11x1BT1Vl1UP33//FFx+rCkVGBJO33nnHkKHDGudUaty46pqrb77l31xIIaSmaTOn/3Lz9TesW7MWEaXkEqB5i+b3P/RgalqaEPbQIcHmzYyiYv2tt4nsE4Z0Sx5mAScAlRafXGDdugm3BxUhI30owZbwfQm9YjX7ucyIJBob3Wv8SeE334itrD61+nyMnYRCjBlTn0iktjb6MHMpCicLjS5ZZP5y25033nzVjbNnzjLNMABwwZASVVU1TcdT9XqSAFIAkajrusvl4oxVVlZ98ckXl19y2aTn7tnomx+64pD/rFI7OoRSAkHH2ugkJGPG+OE0mVMpFZVVztffjK5NCtrdq0CgAPyl1Lh8Ffu2WLHFEep72BHGf2+QjxcYVTajR+WiSB/TRhqffw/r12tJieboMUGCzO1233zLLS1aNJdSRtCzbt26m6+//tfpP2uaJqXkgt142y1XXX1NY+/z0UcfbeS6dOnWzeFyrlm9SnCha1p5WensWTO9Pk+btu1AAiIumL/gy8+/TIyBiXdWJSSyt//jnF4A+tgAkt9R0xEEQmRBgOd5lXZRHFEggi3JY4V8a5A5aEMlklAFJtg1y72hWrVPL+OPGS2OPwgS4+x6v75lbozICvDDtaoiioncMMsIHzi0b+7381YvWON2e8tKS/fu3XPBBRcumr9wc+la0foPK6MJYEDR1/t2bN21e/fuPTt2zp45+5el31Zm7TJHVJut67nTbiivIlIp9ZBfky4dFR42tN5ip+H+Q5SI6utvxC3eqFpjSkWMGXH5KICVtqgy4bwUVAlQBJXAjDLyxl5Dp8cFACXQJBHYqwZ3asOGsqZpYtVqx669wZjY6M5du0b0/Vm/zpx4+53FJUW6QxcMkCi3TZxw/Q03no5b+3TGNddc+8TTz8TEx3LONVUL1gdCoXAkZ0UI8fO0aabBevUJNm8WPLDP8d00og8x0GMfL7WllMk66RorFZS7g0qtrUQpsmc8OXr7EwZ2qp8Pqpjxq/fnX3yn21iMCTnmgrpmCUxblPBbZIMDcGBpQfvcivBlRWv0ufc9dvun731YVVp53ZXj58yeSb2noC9GgTLerh99aDb7bvbuaaG42j0tN1pXl4QGVlq+sGQy0jROIgAQuiQmOxYvGlPHOT+tOJam4bRfon/+1csGV7HUoOTQkJWAgCh7JWC0JuuYsiekUKQ9YmWSjpFS4WMAJAl3DAnNWwkr16nxiebwESFE8uuvvwaDwYi/1Olw2rapabrkEB0d8+TTz1xz7fjTjIuc5hhx9tm9evW0bUtIGRUT3b9/v8j1AwcOrFm7NspLhg8OaSr+PF05QJjSIYzsRKsrsX2U0sSlfFykjFvLbt0ottTTIYmKl9KjBb0UGO5YG2pb+8bbUavXReknKBD9I3MsOTF8xeW1+i6vVuj5XXIFRymAxZvWiCr/5fsqOuytSD643D299NxCq38N4fjHZ5ikwmhVa42otq8oqbt0f6hnmekxJEcUCIdpCwmRSkG0Y7vv8itrEpPDnOPpoEeu3eB9+90oo32d2bEGOaBsyLOWAF6FDIvXt/q1f21g41abHx0g6W6lU5TCTgh8DjTTDmaEv/laty05oHcwOUnu2bV3w7p1kdc7du6U1rSp4IIzltm8+YiRZ59+YO00h23b27dvJ5RyzppmZjTJyIg0Eli9cmVtRXVmczs3N1xXp/06S1E6c3TwE/rNKGArnzK50H6s0KzjbFWdec16e2M9zfKoR2fKoARAYQwprYm1nn8udt8BZyMDq4e1YzhrcKBv97CyKAHrj03QQQGSAYsxg/3L688/YA6uYtkB4WpUsikyRCY5CKHYkv3GutBQBkwlrXPQebF9uoeHDa5n5mlMr6rKgwecU56Lr4q2rMFlgkYaXzTcEheQ7VXW+eGatebqWrOO80e3hx/LZzk+jZ7kviUKR0++eDXs3aslNzE7tLHDYXvx4gWRveD1edu2a80YI4qyd8+estLSvx1ApSWlZaXlhBDBeW5enqrqkdNh7dq1Npcd24Wjo62CfHVHidTamCfzuqoEvjpgTj1oEJQKgE6g0mJPbwvsDx1HQimAu23j3OLdQfn0c/FVNS5Faaw2KiWqmnXDtdWpXNUXxYM4UQmAQIwUAtsI/DBJxelkL53omKPK4rhkSW6+oU7XuWy09qwooqbG8dQz8TuC3DqnhDlt5ABHbSlK4ECQP1UYKLeYTpEiUBBfHTK/KTI1chIPEwfSwqwAsXqV5tBkz25hRZGbN240jFDkXG/Tpi0iEES/v37Pnr1/O4DKy0v9tbUUiQSZ09APkYTD4W2F23Sd5LWyCMH169RwlFCS2ckS7wTIWsaUoyJSFIFJETiRrEcOdrxhn1eyfqf23HPxoYBOFdloeYlZOeHLr6zXN0XpBVEndXudQfYvBWiBR9scdfVV/qysgG03NniuKDIQ1J55Nm7tLt0eVWInhJA3NGk4qn0IBBjnII+EahFAI1BrM3kyD6UEdAmZwZavQmFjdpYV7SNFBw5VlFdEXs/JaUmpAgCWaR04sP9vB1BZaRljNgBompaSmhK5WFFeUVdd63Fis2bCtpWtW6jMtKUiiTypV5fgsX1oTkbBhRIJQ7OZ3xh9aMFa7dkpSUZIUxsthyxLjj6nZlDPkDI7QS11A/07e5VTVMod6qz4IT3D55/ntyyUjRNpCpXBkPLslIRFax3W6EMsIwTsN3oU/MNZamD2OfnJK1GSFtauPVhXS1NSeVSMXe8PHjx4MPJqYmKSx+OVUgrBSw9Xcf2NAKqsqhKAUkpN06Pj4iIXq6uqQuFwTKyM9thmmOwrsWgSAynlGdzaHK2cOuu8klnL1CefTqoP6IrSSGYnUFV287+qm7q5MjMOLEWSvwc9CGgTbU5Kc496w83VimLLxjFpq4r0B7Vnnkmau8xlnFdutqpHFgkMniFSTSHVRFFcDXV+ze3iCfGS26KstCzyotvtcXo8QkpCsLq66m8HUDAQBBQSQFEU9+E0x2AwGDYtt0touhkIykBII24hzjQtJDK0WteZo0tmr9YmPZZcVuHUGqdTM4YZTczb7gj4ijzasnj6N5ENEnQsi/cecN56e1XTJiHGAFDKU5GlaaqsrHQ88kjyzJW6OarUalMLAo+0VTxDrKxInNJi4PdLqrBor+Ac/PUNvbx0XXPpDpASAEPB8N8OIM4bGIsR8UikjTHOuVAIEAqMoRASqfzrPOonqHJnYLWuZxcWLy/Q7n8wcftOt0NvFI2iYcr+vesuu7zetSxeLYiRmgR6hpKMUQKVoIFW4FOWRl861t+/t9+28Sgt5aRxU12Hwp3e+x9IWLKTsjElZuta4ALEb+wQKEGIMwEiIiRK26YEkVKUUrDDPQgIoUeacnLO/3YAaVqEKwuEEEciSqqqEEpsRhgHXUNCuWBngEM6y6ufoE6YgZlVHx63f0uNvPvehDlzY1QFaSPSsQUTV4yr6dc7TGcm62vjlVInsRSgEhT5Z7K5CYAS4atXaJlDWxsD0+MG9LQuv6yOc35K4UuJVBQyZ17MfffEr68Fa1yRmV2PrIGeEGVDgxgKmON1/HVBhAxRgO6whQDLRkGocrg7JJOMi4Z1PELOejo2w2kOj8cbMRgZY4FAA/WT1+t1OHR/PQuHlaRYGeWVUKc25Db/qSEBnIT8q7nywnb7kMGPbc7CgKUG8bJDB2cnPv5k/LYCx+VXVkVFmZb1RzueC1B167bbKv1PJu1ekFhrC8vLeJMwZIZ5k5CIsiURyE/Z1QeAShBI6jTloIvsddJil1qnOhVo2dK687YaXQ/zU9HyaZqsq9M//TR66g/ecIugOayMR5sRJuhI2U5EMnIJSQ68obnyyFYI/5UCWgQepD4do7zAbFJTqygKxhzhog8bZthERAnS43b97QCKS4gHEATRNM0jVc8JCQlej7uuNlhX42iaHGyeIdcXoxbRAf/UKcEkNHORQfFyVgk9EGYUj0MGR9tnsNGH6lbFffxTwrqt6i3X13XsFADJ2Mndvpxhcpwx5ZlDpcXqrj2OrVv1LYXuAzNj6qmA9IDd1m83C4qI90WewJZBChhWlb1u2OLRDrijhdI03Wjdy27TJtyiWSglzdY1m7NT2OqIZPW66Hfe9m3ZQ81+1axrpVAZ/P6eIxhmAtr41KEJ8JGbbqpn6p/uMYpglUCTRBnlE34/VlVTTSWphy3ogN/vr68jhAghY+Pi/3YAJSUlq5pDSrBtu+jAgcjF+Pi45KT4LaUVu/bSDh1Yu/bwzYdEBuF0izRsAVxGSM2gexyJVVmfBPpTCQiIRIKkerS7jIMk3OhTzpuGN85LuOe+xGEj3OPG1jZNCzEuTxY94AI01W7W3M7KCg07iwRD9MABx9q1riUr9B0/pQWibdGl2mhbLTSBR+sDVBJb0TZE4yqvr07PzRK9Lwt37Rpokm65PZwQyTlnTApBTyYCKZWUkqIixxdf+ab/6vUnhNmlJWaTEACgIEecURLAFhCxP5jAfnE0RrF6xpMVtahLGXGYnS6ShETY6WjdEr0+XrjTUVeNsbHRaWlpkVeLi4uDwZCqqJTSlNTU/wKAkqKio2urqpHgtsLChm/RtNzWrdet3bJ1iz7qHOzSyY56yxEuVpVmFrBGscZLADdVhqdpiZqwmBCI5yZJg/O+sXhrc50BqASCXJldalda9m8VVxKAgd2kXlwaql0bM3Ve/PLlqaNG1Y8c5k9KDnEGJwxiSomMAQMAkJpqt8yx81oFLhyjbM3Xpv0Yu2xOMhZ6jWFlPCEUwZCkUq10OX5NchQ5+/cMjRpVk9cm4HYxwSXnaFqR3p/kpCcelVSB4jLnzOm+n6a5D1iS9a0wutSggyGPNH5sENQCIFZTRyQrHsINiTqSPnFgcHZOsmIwhRKpEay01VklZkg0OrpGAGtVUkR6XicIEYWFLr+f5bbPiI9PjNAobd+2DaUEkLquZx5uFP83AigxKTE9Na26opJSun3btnAo5HS5AKBr125fT/12wxaoqnJmZbEOLXDJBo22sBtp6SBAkPM9AXtcK0cXH7OlbQnF4pio8XuyQSXKzhB5bjurtfkJbC6OQuXhPpW0VeDgqoQ3P/dO/9l71rD6IUMCGU0tShhjJ7VljoBJVewuXexOHY1VKz2vvh63d2pa+JIiOzEMAGq5U/8mLcepXv94Zb+ufqowi4Np/tav+YRPSIhUFGCC7tuvzZ3jmzXbc6BOsLZ1dvc6Fh8CDiRCcyslIEgpIn7VWouVBvG+bCXby2zJLQGGIC1c4qGWUidkTa3y9E4eFOI0ZBAFVqg28ZIuXayQoaxe5+JAOnfppqiqAAApN2/ZwgFQiPi4uP8GgCih7Tp03LB+vUN1FB0s2rVrV9t27QCga9euyckJBw5VbtzoGD68+uyR1qKXFRhKwcMaqUkjyNU17Jo14Zuy9HGpVItUP0kwBPxYii/uNg+FmHYSelMpAATYsQYbUaR00nevj3n3O+/3P3h6dDH6Dw61bRuOi7YISsZBnKS8XEgUFiDyPn3qU9Kthx5K2T47iY09gJKqs1JaushTT5dmNPPbYbTt33UHx99rG4RISgEkqapRt2xxzpvnXbfBUWlL1qaWdayzE00AjgwbmPEaMCgjTvnIv2dW2Fv9/M5senYSNpyIUgaE8uFB8sYuo5pxnUBjU6MQ0KbWKn3YAEhJNLZud+Zv1bwevU/fvhE7sqqysnDLFpVQxniL7OyYmJi/HUAA0LVH988/+0SCDIVCS5csaduunZQyISmpT98+X3/57ey53v4D6oeexd/7UNuzRncMYaLRpphGZC1nz+8QHX16xyg7kuBeYirPFpplnGuE/HFHdOQAIO2kMBthKD1qyrdG/VTgnL0svkmC7NDW6NI91KpVOCHeduoCQHIhhUQpfpcpKyUapsxqFrrh+poHH4+3DrolEc5ixw0PVTVr5g8bJ9BPSSRHmgACMUwsK9e3bdfXrnJs2KTvrwAzhonOVTyvnseGAUAKgkdHrU4EZZ3IQwZ7thA6R6lNHAIRKMKmWnx2u8lQngZ6AECRLF+LrlTOP98CQhfMd1VV8y49WrVqnRc5v9atXVtZVqoQ1WJ2t+7dCKX/DQC1b98+NSW1pLiYErpw/vyrr73W6XQCwLnnjZrx08+r17P8QmeXDsYlF+uTP3Bo3UxwW9B4b5iEZm7SzM0RsNxSEjWR4oCcaKW0MuJWPDXHO3IEAB5jsP4Gdqe82LFzp2/XBtdP82NiXTHNMu2clnaLLKNFMysumnn/v/a+PD6qIl37raqz9N6d7qSz7wl7ErawiQgzIpusAm6ogIKIC+M43u+bGefOvaOOXpfr6AwK4oobooiAu+wKAmELkIQQCNn37k7vfZaq+v7omGHUcRTBceb3vfBXkl+dc6qeeqve7XltTJY5QuxLmkbOOTAGRUWRJAcLtIsIoSQbKxmsUMZEASMEvYkTnJOYgnxB7PGKDXXyqdNSdZVY24D9ERJz6jQvzC4PsrQIkxljHFHEATBw4NAbS/n7Tkbcz0FSJU4R6lJwikzzzTzXjE5Fvg96ECANx7Ya5v6MDxioNreI27YZOWHTZswwSDJwDgh9uvVjjekYS2aLZfTYsecVO/7+kpCQMGbs2HWvvyZLck119YED+y67bAIADB42dPioETu37934rqNoYPvcWbG33jac2WUUp+vfvQpX53CpizhF/EIje65Wm50qrijAV7jJ7k4N/k5uEWcIIQ6Ycwboy+A1pwAUuEDVnBDkhLEiKB5DtMnQ2mD8YquBbLJYMHdZweXSE916SgpNTNScTmq1UrOJmkxUUQTEeZz+n3He3E48XeZwlEQiQiDAfV5DVxduayWdXWKHh3j8XAFQLZQnKXREmGZGeZIGks6/zDpCPR0FEOcAmDPMEQIEqOfm8/XeHhwmJxOE0Z/O8M0t+sIcYVE2H+siJ0P0e7h+BdAPmpK6pJtuigqi9tFHjtoGMa8ge+IVV3AAhFDd2bP7vtgnCUZVV4YNLelT2OdHAhAATJk29Z133uIMNE3b+PaGcePGI4QEIly34Ib9XxzY9Rk+Wm4aVeq/fYl09wMyGqpAqsK/g5ecczALqMAh/fq49laryoE/c1Y/GTDMyRKTJNStfy1qQUCqt5A9dm7QWU6Mp6u6Q+Uy5Yj3xJN4vA4QmKhDWkhPD6JSjGJECMqKl3i6ROwxQoOIK2UUNRANiYBEIsqIEcTCIYEkMIR4wC/d+6sUykChXNOZCpSLiBsQs6jcHkMDVJoU4QkqtVIw6DriiCPMOMTzaDlwhDgChDhHDANmOhL8MukScZOMO2SUF4kM7v7b2xhPkgWHIN96NLrToyMED55UqoNiqVO2YF2D72Z/YUAhQfvYdP08PmBArKHO9O5mC0d07ry5Cc6EeLf7zZs2eTs9BqORA58ybSoh5McDUMngISUlQ8sO7Jclae+ePcfKy0sGDwaA0WMuGX3J6O2f7nztVfuA/tGpV8befd+89X2T+WYN0HeIriIQEPrLqVhjRJO+jHnu8CpVEY1+PeQVj37vSshR+jmMztPba0LUh60aSlVZhsJSNZqggoFywuJtRIDH+9xzLmuqQUNu4BgBB6xjpCOkEKRiFMNcIUjBoGGsg5oeRAiHrmjrJpTKDAQGkgZGzmTGDYwJlGNApIcgIl6zQzgCxDmBeBYqp0Ao4VEi+ETUKUGLRDoI6RYlaklxptrMtlO7q2JZEZqo9PboRAjpnD9QHW6JqRJCCBDDaEOLtt8HhHDtu0WrECax7cY+BnTjgghw/uZGe12z0Kdfzuw5V8XR1d7e9v7mdyVRYrqemZn988uvOD8knCeABEGYd801Bw+WAYJoOPLKy2uLiosQwoIgLL112cGyss8Oalu3m2dND9xzl16+RPQfNoilEdD+IX5AYaw1xmTyNzfrToXirzWL4ZhLzSbcJC/74/JJU6bU19cfKz9WfvhY1YkTbbsbfTGfZlKRk0GSRt0adenIqjOjzmWdC4DjnmXOOQAnlBMAWT+3UU0P6aeOAPNQaWfvhTfecht9WeCI44cTjme7A+gIaQhFRBTGuFsAjwidGDwCDgpGanaYnYnu5IJh+f0G9Os3aGB+XoG3y7NwwY2hRiNzq73mQTxrLMDplyYnx8AxQi1RBaPvRsIvAD8roL3Gu/+LpqVGDh51bH7PKgl88c032xN6CJw3vLW+tblVkuVYLDZt+nTXl5k5PxKAAGDChAlFRUUnyo9JkrRr5/ay/ftGjr6EcygZMmTm7NmvvvzaS6/bhpVEBw+JLLrB+tgbZrFAB5v6XUx6gv7xT3o0UKUxMzn3kksvFSWpoLCwoLBwztyrFCXW2tx85kxtdVV1TVV1c2Nz2+k2f8SnIY0aFG7TuINhC1CbhqwcmRmTdJA4FykXOBDghMebssdzuTgDxDjiwDlCHDjDSANEBdAwqBjFMApjHJJQALEgImERQphEJJGKBtHkciQmJbkzxmYV9inMK8jLzslOcrsN8l87TtgctuysDG9dPQwLnGuSoZ5PPvez+TfEc/6+6R7eYp59KZp8Rcgfkp9/yen16j/72ZjJU6fGNVxTY9OG9W8TUaSUJqekzJk397xhcP4AMhqNNy5c9B/33IMQUqOxZ595dsjQUlGWAOCWJbfu/XzPmZrGl9cl3PvLzhsXRnbsMhz+2GicTzn6ri3+/vFhF5SEKnn8rPEJTue5+XiybMjJy8/Jy//5xIkAEAlHPJ6u1pbm+vqGpobG1uaW9raOrqbOUCik6ZqqxxQWY4gyQrnEkcDjYXaGGMM9oU3MARgGijnjiALSATTMKZFAMhBJJAZZMlitFmdiYlJOSnJKUnp6akZmRmpaaoLT9Y3Rpd63FQVx6PDh5ZsOkrBADeqFSf8hoO4xpgWlu+8IC0b2/nrXgf2iy2W+fcUKSZLj6uf559a0tbYaDCZFjV41b15qato/AUAA8LPLLx8xcuT+L/bKknyw7MCWTe9eNX8+B+5Odi+7ffl9//HrDz4wjhtrHD82/Ms72eJ7RDRYhn4Rrl2AWeKEk9MWs5pwxZRJ8JWEToRqTp2yWCxpaWkAYDKbTOaszKysEaNGf5m9pCmxWDAY6vZ1d3d3BwOBYCAY8AfC4XA4HFFiMVVVVU2jOo13f0QYC4IgybIkikaj0WQ2Wa1Wi9VitVqtNqs9weFw2q1miyCIwtcK7yORqLery+FMiDdT//qHDCkd/uobRqVLhCwV6AVAD3RK/BPz8uVaQWHkVK3tldctCtVvvu66gYOK4x7Lg2UH39v4rkEWKdVycvPmX3ftD3ngDwKQJIrLli8vP3KY6hRh/Nyzq8eMHRsPyE2dNm3Htm3vb/74ueddA/qql10Wu2aK5aXNsjlbBfECtLDGOsInxEEDigcUDYJzenMihHRd/+///P2En/3slqVLPvno453bt9+4aCEg1NXRmeROcrvdCU6nYBHNFmtKaipcINF1Guf98Pv9p2tqigcPFjB59bVXN298J6ZEAZF77rl3/ITxX8fQoKIipzVZaezUs8MXQi+jyIemy/qx+XOjUUV44SVbYxMePGTgTYsXx38fjUT/8uSTMSUiGyRG9UW33Jz4/SPwFwxAADC8tHTG7DnrXnvNaDA0NTY98/TTf3jgAQDAmNxx14rDBw+VH/Nt2Gi/9WbvrUvV7bultr0G8eehH6qECAgtJtJkmXrTlaIofWVVAn5/e1trfn7es6tXr33ppZtvWZybl/ure+49UV6empYSDgWHDBvxm9/+9mBZ2eYtWxx2m81qttns02fNam5p9XZ1FRUPstsd7W3tXq83KytLZ7SlsUlRFUpZcnJyRmamP+DfuXPXhAkTrFbrjh07ak+fvuGGG++99968nOxf3HNPfV397+677/U33yjbv//ZVavvf+D+4pLiLZu3aOo3Uw8lJiX26dunteE00vH5taE9dzHZCaOtRrr9z7rdoX/4sW3bNqPRIt2x4i6bzRY/vNate+No2QGjLMcUtXTk6CtnzPihO/mHo37psmVZWVm6rkuS9N7mzTu374ifKbl5eQtvvpkDffMda0WlKT9XXbaM6dsl3iH9UF5pBEKlOdWWPm78ZV//ZVNzs6opf37qyVUrn37gwT8sunmJIJC62tply297/c31/+c397377saqyspDhw4dPXIkOcWt6WpjU6OmamtWrb5pwXU7tm0DgN/++jdzZ805cvjIpx99sujGBWtWr1qzavWiG2/6Ys9en8f7wH/+vqO1DQHUVFd/9N4HjLH21pbVz6zcsH5dWlqKpsW8XV27d+wcOWLE+AkTAoGg3Wavq6vraG//SiEK55wQMqR0MGoXcFj8QSm2CCBGIh8a51+JRw8LNbdKz661hqLqzJnTLxl3aRw9NTU1L77wHJIIZdxstt51993fQn744wEoOTn5tjvuiO8dqmlPPfmE3++Pz9T8a64ZUjqktYO9+Ko1FoH5M9XRfcTop0aEfsBtEXMcEdBJw7jx49wpKV8/FNrb2oL+QH5uflpaamtrGwB4ff5oNPzhe1ueeOLx9zZvyUjPSE1L7ehodbtcJcWDJ0+ZdsvSpa7ERCUcycrMqjhR0dBQX19f50pKQASpqpqalv6H+x/8/R/+YHNYGhrqJFmSZSkWjQKA05nAqMo4TXQ5R4+5ZNUzqw4dLDNKRk9XlyTLwUAAAKqrTu7euXP1qpVVlSe+8YNGjh5pVu2kTf5Bd2gBaXvN+TpevDgKIqzfaKuqxjk5mUtuXdZ7sq986ilvZ5eAhJiqzb/2urjr7p8PIACYNn36+J//XFVVURSrT1a/9OKLAMCBG43GO+68y2Yx7PzctPVzm82u3nmbYjohsloDF85/q+Fa2RpJmDVv9rm3n15pbW1Jy0h/5H8fn3PVnJdefCkYCERCIU7pJWMvOVRWdqjs4FMr/+JOTvb5fB0dbc89u/r+//rvNWvWcMZjSmzEyJFnz5799KOPs7Ky3EnJGAHBqLGx6d5f3bvizju9HV0F+QUYYUGUItFIHEDhaJQxZjKZi0tKlt627KEH/9jt725va584aVL5sWNbNm0aVjp8ytQpnPOOzo5zLvo9AgAYY4vBjlqMcN77igB4CN0pLbmZZWdEKipM77xrEhG+ZemtaRnp8T32wQcf7Nq+wygZVE3rN6D/4ltuuSBLf2EARAi5a8UvnC4XpVQWxfVvvF5x4hgCxDkfOXrUtBlXxiL01Vet7R557Bh16gQW+dBAdHyeWb4IiR6jDIYvPtt7rLw8HAqjcwQADAZDYWFfhPHM2bM0VXvxhRei4XBMUSZNm/bY449Tqu/asQMAur3d02bMePrZNa+ue/M3v7lPp3pMVQYVFQUDwTdef33M6DGCIDLKAKPkZPdDDz+8+rk1k66c9tDDD2OEJYN0tq4WAJSYokQVziAxKam+oWHe/GtmzprV1NRUXV09avSYFStWPP/8s8tvXbJ61TPLlt02ZeqVvdABgJbm5o1vv7Ni2e13Lb3Tz9ppZuT8jy+E1G3mEenizJmRqIJfed3u6cSlo0bOnDMrzrzT1dW1+pmngeuIcyKQO1f8wu6wX5ClF+ACSX5BwU2LFz/x6KOyLAe7/Suf+stTTz9NBAEAbr7l1t07dlVV+ba8Z1l0k+fWW9iOm6TgCYMw5LxMegrqwFB3R/uTL/zvmjVrsjLyBhUPKh05tN/A/tnZOZJsmH/1NXPmzgMAV6L74UcfPXP6DAO45NLLBCympKYvW778mVUrx40fJxsMH37wUXNTi9Eo2x326xbcEFNUmz0hLy/vWHn5kGHDNm/ZEopEjCZje3v7po0bKOMHD5QluZOdLteUKVNXr1q157M9NdU14yZMsFgtffsPiCkqMH7nil8kJiVnZWcBwLULrp8+e0bQ73clJkqSAQB0XT979uyhsoN7dn52/NixrkgbTY7yUk0tDDKHhs/PPCXAmyVyVFzyx1iCQ922w/HZbpPZJi69bZnB0FPw9cJza+pqT5tlQyymzJhz1WXjx1+odUecX7Dyv0gksmTR4uPl5ZIkarr+4MMPXzljRo/n6tk1jz/6eFY6rPxTe262ev+DppVbieUuLzs/kx4DAowDImkVUZ0BN8hit8EiONJTMwcUDSwZOrjfgH4Z6Rm2b9pknPGGhnqb3d7e2tbc1BQMBcLhEGN8+oyZW7duHThwUCwa2bt3z8JFi99+e/2w4cNNJvPGDRswwqIkut3JP5840eVyMUrLy4+2tbSmpWcMLBpEBKLrlFMmiSJ8rU0HZXpHe+eJYyeOHjpy5NCRhrrabuqlyRGWq9OCEHVrTNQ4A0Lx+dlgCOPQ2oSpVvzUk35NI/f8n9T9B4U582c8+NDDcX13rLx8yc2LNEXhjLsS3S++9kpmRuZPEUAA8Pnnn61YfhtwpOt6fkH+C2tfcSQkxL0jC29YUFVZs3hB5Jd3eOqa5PkLjJ0TgmRMCM7bpMfxRGSEFEJ8EmkVocGAm0UcEM3YnuRy5+QV5Bfm9+nfJy83z52c5HS5ML4AR3Z8S3z733g8nraWtppTpyqOVZysOtlQX9sd9WqmCE9Xab6ip8e4Q9UFjoAjitEPsd0Fzs4Y8EuWV5/kY8YE337X9cCjjoQE+wuvrM3PL+QAlNIVt9++c8d2o2xQFOX/3nff9TfccAFXXIALKmPHXjpp6tRN72w0GIw1p2rWvf7GstuXA+d2u33hosW/+819H35qnDZJ7j9AuW6e+OgG2VQS5TI9zwlkqIc0WaC6O6KnAAwOYJWAnyher6+l+XTr8e3HBRKWTcTssruciUnpWRlZWRkZmVnulGR3sjshwWk0GkVJFL9PQV0vejjnmqoqqhoMBDo62tta21qbWs/Wnm2oa2hva/H4PGEe5GaVpWr6mChL07hDB6PaU+rEMI5nm3AGP8AmRYzEtslzRgvDS0MdXYa33jZpqj5r9uz8/MI4J+72Tz/du2u3LMuqqpYMGTpn7twLu+IXWAMBwNmztTddvyAY8ANHCU7n2tdezcjKAgAlFluyeNHBA+XXzI3++t721lbDvAVy86UBcUz0ggQ3em00jgDiRIs6wjEBhwTWLQhdInQK4CEoRIgiGsAkSwZZNCbYXXa7zeawWW02q81is1qNZpPRaBQlSZREgRCEEHBOGVMUVVXVWDgSjoT9/kDIHwwEAt3dAZ/PGw76YmosTCOaqHCrihIQT1GpW+OJKph0TWYMM8IRYpzHg/aoJxkgnmd3/k4NAegZg/yS9aWVdPTI4KvrXI8+YU1JS3nl9XWpaakcIBIO33zTwpPHTyCJIEBPrlx56bhxF3a5L7AGAoDc3Lyrr7v2mT//xSDLHe1ta19+6Te/+0/OuWww3HDTovLye7fuwLOmG4sHxq6eIfzPZqM0WOOSfsGIGOJ5OXHNBJwaVN2oQjLofQA4YC5wBeEwioUlEiIoRJqDGIKI12MUQ0QVkY64jjDFiCPEBejpJRnnHqeAgBOqS4wLnEs6GDmYGc+lxMqojTIrZWYdyZxJOoqnMzIAjjAD3JP9gc4p4+gd+AdsFoaiOw1XjkLDhkXaOuRNm22Uwdz5V6empcbVz5ZNmypPHBclKabGpkydGs+l/6kDCACuue7aD957r7mhUZKk97e8N3fe1X369QWAyyaMHzKkuGzfwXc/sPbrG5sxS3t1g9xRIQmlGmgXhTED4uyCPXgChjjIOjUAJKp6z97nAAgoIB10ThDFnHLEEKaIcwwAiHEWZxcnDDBimHPCEEGccI4ZYADgWlyrMECcM44QjWMFAVxULiLgDaL5rHzt3apRYtt22E+fETKz3XOumhsPivl8vtfXvkwQcGBWq/XmpUsRuvCTfFGoclzOxAU33EgpxRj7/f5X1q6N3xgkSbr2+usEWdi13XS6VsrNVWdO5speEakXiXHl68cbII4QQ4giRBHSAXQEOgAHRjgTdGrQqUXTbarqVDRXVLWouoHSpKjujGl2VbcpzKJyg85EjWMKnAPlQOOUiT36Bp2rDC/qxyCkfG68pAiGDY62eqT33jfqVJs1e5Y72R1P/dy0cWPd2TNEFGOqNm36jP79B1yM17hIXEswY9bMPv3665omSeK2Tz85ebIqDv/Lxo8fOGhgeyf66CML53zGLM3hEVmt4UJ2Xf222xH7ljh2PIUeMRT/T4DwDy2xdWakCT0U8wz1sD5xdJHh8Y/XjXsEfBLPm0vNVr53r/FUDU5Ld8+aMyfu5fB5vRveXI+JqDPqcjlvuPHGi/YiF0fMZsu1C65nnGOEA37/m2+siyshg9E4+6rZjLDtu2wt7VL/frGxg0mkTOYcwU9JkAD0uCQdlG11JrrLggQC8FN6QwJaudwnWRg7RguFpA8+NEVVevmkSWlpGXFn0vtb3qurryWCoKra9OnTv0vXi58WgABg8pQphX376pomSdK2Tz6trz0bV0KXT7wiOzujsQn27zMaZD5zGhVPEQhgEDnEGx/gv0+Y+OOIAKxOjq233LYQPfB7HbbK2mEjFv55L4TilEFfTo7AkYa1w8Lkn3OnM3aiSjpWITscthmzZsZVaSgUemfD2xgRRrnL6br6uusvpiq8aGKxWK6aN49yjjH2ej2bN2+K/zwhIeHyyyeqOt2x0xQJi8NHqdkmpB80slaJtgm0i3C/gKICYgQhBASQACAiEKAHXujio6ddCr9suXY8WXJLdMb04N1LuL7egqolLP0oWIlTV4kAIgABhBBmBCsiCxLmIaxdoG2yXmGw+uXx4zXK9Z07jf4AGl46ol//AXH1s3vXrtOnTouCqGnaxEmTsrOzL+ZsXUyZPHXa2pdfbm9pEQn55OOPbly40O5wAMDEKyaue+ON4yfx2UapT0GsdISx9VOrvM9MOaOAGeIK6DoCMHOwA7JT7NSQk4suhK06GCnE6cj5Xxm+L+B8YI8UfME2fSD67W/DkqgxypYsDXUHLE+vNZuWAs6JXUivVS9iEEcIgY4ghiEo6D5MvZx6JOjGEEA8DKJOBCAYkMA54UA1NLAP5Ocr3i7pi4NGGePJUyZjTAA41fXN72zkQDlgi9Uyd/68i7zdLqY4nQlXTJ70wupnDQZDQ13Dvr1fTJo6BQD69OubnZ19srKmqlLqWxi5+67QjQtEAkynTNNILIrDIcEfoB4v7mgXmtt4+ynJ6xe7QiwiUrAxlqwJGQynaySJISPlmAPjPWWEP2wyUKcceN48MYc88GA4waF8utXR6RGunuf71d3hUMi8do3JvIhDoQoq/8Gg4YAx4ghiiHoJayO0jrA2EXcjSUFJZjnRormdkJKDUlJ4okOz2KnFohpN1CCBSBBDYLIys5EeP21tasGuJMfQ4cPiQ5+uOX20vFwURVXTxlw6rt/FMb5+JAABwJSpU996401FiTFKd+/aNWnqFM65wWAaWFRUfrTqRIU840qSksLSkpV4jAmJuiAAxsAZ55wzDpRiNSr4utUuDzQ1ijXV6NQZU80h1vQphASqpehiIZVydeTWuYH2lKKeh3tdBFRvDL5sntRHeOThYEpybM8++0NPOIMhZDDqs2f6//O+iEhMLz1rF6+PiiVBpn9/5YcAMCAMXEPQIWu1gl5DoFmwxEiKDfXLRXljeGE/np2lJbm6XS5kMuqE8B7lBJxzoDowhhhDgAAhJAlCZbUUCvOi4pze/O69X3wRDoVkUcAIT5s+/YKE//6ZACos7FPQp+DYkSOEkJNVlZFwyGS2AMDQYcPffnP93n3G+/47WddB0znngAkYJWqUmdkCDhtPSNCTEmmCk9qsmsOpJqfwkqIovpKrKgmGhNYWoapCOHTEcPg4PrONhcw6KqSGgSrJ1JiJAme9wbJ/aNEAEP2AUX/XdO14/tvfBhNd6r4y2/1/dHq9GCH+xFOJBMiMmd7f/i5iTTCtesWotSJxQphLlFP4LuW2cdyAivVmkVaI+inR3CXkOVHxABg+hfYfqGZnqQ47k40AlFMKSoz4/NDYLHv9xNMh+rqFbj8PhYVIDCsq0XXOOYgCFmVWXUUw5iWDS3oLk48ePYwQY4y53cnDhw+/+PbGxX6AIBQPLjl86KBBEpsaGxsbGvr2HwAAxcVFRpOxoTVc1yygHmXDOQLMCQJAGGGMBYIwYQYjt9vBaadpySwrV83OVvKyaGoq7dNXKSqOXXU1BHxCTS3ZXybs3WM4+rrskxjpq5IBKs7QsZkywoGfc8DxXrsGgABimLcKsU9Mjhr5tlv4ooVBg4Hv3OV45FFnUxsbMarEleD85OOtj/zJqaowe47/3hXhPvmmRx43NlQTeXKU5Ctc5Ih+GVI8Z3CEgGOEGEAMa62EnZT1E4I1iAZmy2Mn6qNG0T59FZeLiwKoGg+GcF2dWN8gn60X6+rF5hbs6TZ0d7NQhDMNcwo67/Gc83hXVA4AgLmABY4wlAweGp9tn893sqJSRETXaUFhgSsx8V8eQAAweMhQQl4GBNFotLz8WN/+AzjnaWnpt991RzDgN8hGSZJESQIAqmrRWCwcCQf8fp+v29PlCQT8gWCgsyvQ0KQcPU6AC0Qw2W3E7dYKC2BA30jRID07IzJkSHT4MFh4o1BXJ+zZI+7ebTj+ttlDdZ6pQY5GsihJ0MHIsASIAOecqwjChDWKylFROC1OKEK3r9JKhwWYTjZuSvjLSlunj5aOHPrIY4/ZHA5Bvu+9zR88tjKx3SstXuCbOytcNED8y2rDB2ulUIaGh8TkbA1sFEsAiANHXEUQQTSAaYOo1UnQRBw69M/E42bzcZdqhYUBu1XjjHcHhKpKQ9VJ44kK4WSN2NGBfH4eU0DAhGOQJGy32TMzLVabNdGV5HQ57Da7xWIzmAyiIAICXdd1VYspCkK4N7v5dE2Np6MTCNF1rXjY0IsRu/iqer3g0fivS0tLyzVz54YCAVVTp8+c9dAjj3zXQBbj4UjY5/P6PJ7mluba2traM2ca6huam1oCwbCq6ALBFhNkptOBA6MjS6NFg2IpSZog8VgU1zeIx4+L+8tIZTVuaIMw5ZrMqUgZAYwAx0QSY24DGlHCr5yhjxsVs5i1pnbz8y/b39tijqr6uAmX/eHBB5OS3ACgKMr/PPTQ+nXrMSfjx0WXL/X1KYyoKjl6VN6wUdx/EDd106gRmMQ4ogAgarIUA4np2YlCYQEbNpwOGaLm5VGLWeeMeDxC1Ul5/2Fj+VHj2XocCvKYSmWJmC3mlLSU7OysvLz8/ML8tPT0xMREhzPBbLIIwj/ONonfIJ9b8+yfHn0sXmuxcs2aUaNG/TsASNf1WxYuPHzoIEY4Kydn3fq3TBbzeY8WiYS7Ojurq6srTpw4dqT8bO3Zjg6vplGjjNLT2ZASZcSISNHAaEqKZpAoZSgUkLq8QmsrbmtBPj9WFCpiYnXwrEyelaOnuFVB5AG/tPsz46vrEk5WE0mCq66/esWKuy0Wa++JxBh96cUX1jy9KuSPpKXx+VdHrpwYdCdHNUo8XUJDg1BfhzxeomlUEJDDxpNTaHo6uBI1h50KRFd04vGIp6oM+8qMBw7J9Q1iJMwwgQSXPTs3u7i4ZGDxoH79B6SkpFit1m8Ax3d2fi1fdutnO3diIiS7k9dteNvpdP47AAgAnnjssRfXPCdKoiBKz734YlFJMWeMfym6rus65ZwRQZBEEWOCyXeyHRhjzY1Nx8qP7d3z2ZHDR1oa2mKKJsmQkgz9+ymDi8MD+tLMDMVq12WJiUI886bne3UNxRTS1CIeOmT++FNjeaWkqTw3L2v5HcunzpyOAHPek23Ru3779+554vHHTxw7iTEuzFMnXh4eNUrJzoqZjZokxJ2yPePrGqgqDkaF5mbpdI18+IhYedLY1IIjYYZE5E5NHFJSPOaSSwYPGZqTlyOJhu/4sYwxTdd0TQcAgRBBFHFvOQHGXV1d1119bUdbC9P1y3424c/PrPoxnOQ/DoB27tix4vbbRUFgjBX27eNwJKiKoum6qii6ruu6zijlABhjSZJMZrPdbktwJLjcyW53UkpqSlpaepLbbbPZviV10Of1Hjp0ePfOHQcPlrU0titRlSNmsyKXkyWn6llpPClRs1mYJHGNsmAId3aItQ1iQ73U5QFdp0nuhKnTp9+0eHFaWlovZvbvP+DzeiZPmdJ7RgQCgTdef33D+jcbG1oZB6cD52RqBblaaiq1WDRMBE55MMo9XVJLK2lqJV2dYtDPKWOSLCSnJJeUFI0dP7501Ii0v+Ez+BsVQykNBgIej7elpbmtpbWjo72jq8Pr9Qa6/cFQUFVVTgGAY4wwEcT4P1E0yJKm0ooTxxFjsVjsrl/96pZbl/77AKi1teXa+XP9Xj8hhFLKGOulJUXnsJbEX6ZXM1HOEeaiIEmSbLc7UtPSsnNy+g/o379fv5zc3IS/o5+7fb7Kioqy/fuOHj1ae7be5wmoqsIoBUAEI0wQZUB1xoFLRDKZxOyCnHHjx105fXp+fiH0dMxFALDhrbf/9/HHopHQ4luWLLl1mSzLvdnQra0tH37wwfatW09Vnw6HIppGEcIIcd7DZIUYo4JAJJE4rLb0vIxBxUUjR5QWFw1xJyd/4zuHgsGG+obqkycrKivra2sbm5u9Ph9VFV1RNEYJxoAwwghDL71r3BBDiDMGwAAIBwyISD1Nbla/8MLw0tJ/HwAxxhYvvOnAF19IvaXs5z6Y879uQ4RQvJgA494SKg6ccx5HHgAYJDkp2V1Q2Gd4aenQ0tLCwkKDwfCND21vb29qaDxz5nRjY72nyxMMhTRNwxhbzOakpOScnJwBgwbmFRTE+1b16oG21tanV67cvGkjMC5gEnfp/vLeX8U7NPbCSNO0utqzJyoqzp4+09nZHgwGVE0TBMFisTgTnGnpaXn5+dm5Oe6UZPmbDilN0+rr6w8fPHT4YFlV5YnWlrZILAacIYQxwQLC8cI5hoCxL52qPcjp4S4C9DeeJoYAIUR1PT0jY92GDY7vz9n70wUQALzw/PNvrXvTbDYRIgiEEIEIgiCKgiRJgiTJooQwUlU1GomEQ+FINBoJhfyBQDgcplRnjAEHQgghBCEMCBillFLGuclszsnNHT169Ljx4wcMGGA0mb7VrKOccwD0FT7bXuhEo9EP3n//+dVrGhvqJIOEWDx9GSmq6nS5rluwYP411/w9MmVOKeccYYQw+XaToubUqc8+273ns89rTtUEu/0EcUIIEAIIOGOUMsoo5kAwBowNJpPNZrNYLCaz2Ww2m01GSTYAAlVVVVXVVFVVVapTXdd1qjPKopHI8BEjfn///T+CDf+jAkjTNEVRBEGI4+DbXeyKokTC4UAw2O3zNTc11dfXN9TV19efbW5qDgYDqqJg3DMM56DrOqVUMhhy87NHjBg9eswlgwYNcn5PzjZPV9eOHTvefuutkyeOI8BEILquE0IEQYjFYqIoUko1XcvNL5g1e86kyZMzMjO+1/jBQLCqqrKsrOyLzz+rqTkVDUUJJoQgjjFnTNN1zpgoihaLJTk1JSc3NzsrJzMnOzMzw+l0WW02s9kc51L+uzqeM6ZTSqmm64IgfKNK/tcG0A8XRVF8Xm9NTU1lxfGjR47UnKrpbO9gjBIixB35OtV1nUqylJSY1K9fvwHFRQMHFmVlZSUkJNjstq8PGA6FOzs7Kisr9n+xb/++A01N9RghWZAYsJiipKVn3PWLFa7ExCcee6yqolKURIJJHKxJye5hw0pHjhlVXFKSnJxit39DBWM4HPb5fC3NzVWVlZUVFZUVFW2tLZFoVMBYEEQEiDGq6xoglOB05RfklwweMqiouLCwMCnZ/e1Y+UnJvxKAviId7e2VlRV7Pvu8bP/+xoYGRVHiRyMAcMZ0nTLggiCaLRaXy2lPSHAmOK1WiyRJlLFwOOzzer0eb3t7WzDkB8oFUSRE4DrTVMVos0yeOm3pslvT0zMAIOD3v7L25fVvrOvq6pJEkRDCGNMp5cBMRlNycmqCy+l0Oi1WqyiKuq6HQ6G40eTxerr9fqapwIFIhCABca5RqlMqEJKSljJ06PCx48YVl5RkZGb+i67CvzCA/mrChELHjh7dvWvXgf37GusbotEoxjh+SiIABpxRxjj7SrgKAcIYE4wRQpxznVJKqcPhuPSyy65dcH1xyeCvPKW2tvbNN9Zt/fij9rY2jLEgCPFLBqWUx+9o53Tnjg+OMY7/DWMsbgFIkpSWnj542NDx48cPHT7c6XT9q0/+vwOAeiUajdacOlV24MDRw4dP19R0dXXGYgqnFGPcs57xFeXAOGOUcsYpZ4QQs8mcX5A/dvxlEydNysvL/zZ/REvL9u3bdm7fVlVVFegOMF3vGfbLwTkHxhhnPYMjhGRZttvtefn5xYMHl44a1b9//2888v4/gH5a0u3zNTY2nq6paahvaGlu6ujo8HV5PF5PLBYjhNgd9iS3O8ntzsrKzi8sHDhoUFZW1ncvcGactTQ3V56oqKk+Vd9Q397W1tXZ4fN6VVWTZdmR4HAlJiYmJaWlpWdmZ+cX5Odk57gSE38cs+hHlv8HSkxU3WicGo8AAAAASUVORK5CYII=" alt="Logo SMK Islam Krembung" width="44" height="44">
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
