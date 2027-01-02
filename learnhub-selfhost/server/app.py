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
# ID publisher AdSense, contoh ca-pub-1234567890123456. Kosong = iklan mati.
ADSENSE_CLIENT = os.environ.get("LEARNHUB_ADSENSE_CLIENT", "").strip()
# Cloudflare Turnstile untuk form daftar. Kosong = captcha mati.
TURNSTILE_SITE_KEY = os.environ.get("LEARNHUB_TURNSTILE_SITE_KEY", "").strip()
TURNSTILE_SECRET = os.environ.get("LEARNHUB_TURNSTILE_SECRET", "").strip()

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
apt install ./b.deb
echo '{"serverUrl":"https://learnhub.smkislamkrembung.sch.id:8443"}' > /etc/learnhub-agent/config.json
systemctl restart learnhub-agent
learnhub-agent-code''',
        "catatan": "Alamat servernya sudah memakai alamat publik Learnhub Kisvoca, jadi bisa dipakai dari lab maupun dari rumah. Jangan diganti. Kode LH-XXXX dari perintah terakhir dimasukkan di halaman Validasi, lalu klik Hubungkan Server sampai statusnya Online. Install cukup sekali per VM.",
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
powershell -ExecutionPolicy Bypass -File $env:TEMP\install-learnhub.ps1 -ServerUrl https://learnhub.smkislamkrembung.sch.id:8443

# Melihat kode pairing lagi:
powershell -ExecutionPolicy Bypass -File C:\ProgramData\LearnhubKisvoca\learnhub-agent.ps1 -ShowCode''',
        "catatan": "Alamat servernya sudah memakai alamat publik Learnhub Kisvoca, jadi bisa dipakai dari lab maupun dari rumah. Jangan diganti. Kode LH-XXXX dimasukkan di halaman Validasi, lalu klik Hubungkan Server sampai statusnya Online. Install cukup sekali per VM.",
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
# Materi teori per topik, tampil di halaman Materi saja.
# Contoh konfigurasi tetap di NOTES dan tampil di halaman Lab saja.
THEORY = {
    "cek-agen": {
        "ringkasan": "Agen adalah program kecil yang berjalan di VM siswa dan bertugas membaca konfigurasi, lalu melaporkannya ke server Learnhub Kisvoca. Agen selalu menghubungi server dari dalam VM, jadi VM tidak perlu dibuka portnya dan tidak perlu bisa diakses dari luar. Kode pairing LH-XXXX dipakai sekali untuk mengikat VM ke akun siswa, sesudah itu agen memakai token rahasia setiap kali melapor.",
        "poin": [
            "Agen hanya membaca konfigurasi, tidak mengubah apa pun di VM.",
            "Validasi dijalankan dari web, agen menerima perintah lalu mengirim hasil biner 1 untuk benar dan 0 untuk salah.",
            "Status Online berarti agen baru saja melapor ke server, biasanya dalam hitungan detik.",
            "Kode pairing jangan dibagikan ke teman, karena siapa pun yang memasukkannya bisa mengklaim VM itu ke akunnya.",
        ],
    },
    "hostname-timezone": {
        "ringkasan": "Hostname adalah nama identitas sebuah komputer di jaringan, dipakai untuk mengenali perangkat dan sering muncul di log serta prompt terminal. Timezone menentukan jam lokal yang ditampilkan sistem. Server yang jamnya salah bisa membuat log sulit ditelusuri, jadwal tugas meleset, dan sertifikat HTTPS dianggap belum berlaku atau sudah kedaluwarsa.",
        "poin": [
            "Hostname yang baik singkat, huruf kecil, dan menggambarkan fungsi server.",
            "Nama hostname juga sebaiknya ditulis di berkas hosts supaya bisa dipanggil dari dalam mesin sendiri.",
            "Timezone Indonesia bagian barat adalah Asia/Jakarta, bagian tengah Asia/Makassar, bagian timur Asia/Jayapura.",
            "Mengubah hostname biasanya baru terasa penuh setelah restart atau login ulang.",
        ],
    },
    "ip-statis": {
        "ringkasan": "Alamat IP adalah nomor identitas perangkat di jaringan. IP dinamis diberikan otomatis oleh DHCP dan bisa berubah, sedangkan IP statis diatur manual dan tetap. Server memakai IP statis supaya layanan di dalamnya selalu bisa ditemukan di alamat yang sama. Satu alamat lengkap terdiri dari IP, netmask, gateway untuk keluar jaringan, dan DNS untuk menerjemahkan nama domain.",
        "poin": [
            "Netmask 255.255.255.0 atau /24 berarti 254 alamat host bisa dipakai dalam satu jaringan.",
            "Alamat berakhiran .0 adalah alamat jaringan dan .255 adalah broadcast, dua duanya tidak boleh dipakai perangkat.",
            "Gateway adalah pintu keluar menuju jaringan lain, termasuk internet.",
            "Dua perangkat dengan IP sama akan bentrok dan koneksinya putus putus.",
        ],
    },
    "user-permission": {
        "ringkasan": "Linux adalah sistem multiuser, setiap orang sebaiknya punya akun sendiri supaya aktivitasnya bisa dilacak dan haknya bisa dibatasi. Grup dipakai untuk memberi hak yang sama ke banyak user sekaligus. Permission mengatur siapa yang boleh membaca, menulis, dan menjalankan berkas, dibagi untuk pemilik, grup, dan orang lain.",
        "poin": [
            "Angka permission: 4 untuk baca, 2 untuk tulis, 1 untuk eksekusi, lalu dijumlahkan.",
            "Permission 750 berarti pemilik bebas, grup bisa baca dan eksekusi, orang lain tidak bisa apa apa.",
            "User root berkuasa penuh, jadi pekerjaan harian sebaiknya memakai user biasa dan sudo seperlunya.",
            "Folder home user adalah wilayah pribadinya, permissionnya jangan dibuka untuk semua orang.",
        ],
    },
    "ssh-aman": {
        "ringkasan": "SSH adalah cara masuk dan mengelola server dari jauh lewat terminal dengan koneksi terenkripsi. Karena SSH adalah pintu masuk server, pengamanannya penting: port bawaan 22 paling sering dipindai penyerang, login root langsung berbahaya, dan password mudah ditebak atau dicoba berulang kali. Kunci SSH jauh lebih kuat daripada password.",
        "poin": [
            "Memindah port SSH mengurangi serangan otomatis, tapi bukan pengganti pengamanan lain.",
            "PermitRootLogin no memaksa masuk sebagai user biasa dulu, baru naik hak dengan sudo.",
            "Login kunci memakai pasangan kunci publik di server dan kunci privat di komputer siswa.",
            "Jangan matikan login password sebelum yakin login kunci berhasil, nanti terkunci di luar.",
        ],
    },
    "nginx-index": {
        "ringkasan": "Web server adalah program yang melayani halaman web ke browser lewat protokol HTTP atau HTTPS. Nginx adalah web server yang ringan dan cepat, banyak dipakai untuk situs dan sebagai reverse proxy. Halaman utama yang tampil pertama kali biasanya bernama index.html di folder root web.",
        "poin": [
            "HTTP berjalan di port 80, HTTPS di port 443 dengan enkripsi.",
            "Folder root bawaan Nginx di Debian adalah /var/www/html.",
            "Reverse proxy berarti Nginx menerima pengunjung lalu meneruskannya ke aplikasi di belakangnya.",
            "Perintah curl ke localhost dipakai untuk mengetes web server dari dalam mesin sendiri.",
        ],
    },
    "docker-container": {
        "ringkasan": "Container adalah cara menjalankan aplikasi beserta semua kebutuhannya dalam wadah terpisah, tanpa mengotori sistem utama. Docker adalah alat paling populer untuk itu. Image adalah cetakan aplikasinya, container adalah hasil jalan dari cetakan itu. Satu server bisa menjalankan banyak container sekaligus dengan port yang berbeda beda.",
        "poin": [
            "Container lebih ringan dari VM karena berbagi kernel dengan sistem utama.",
            "Port container harus dipetakan ke port host supaya bisa diakses dari luar.",
            "Data di dalam container hilang saat container dihapus, kecuali disimpan di volume.",
            "Nama container yang jelas memudahkan pengelolaan saat jumlahnya banyak.",
        ],
    },
    "win-cek-agen": {
        "ringkasan": "Di Windows Server, agen Learnhub Kisvoca berjalan sebagai tugas terjadwal dengan hak SYSTEM, membaca konfigurasi lewat PowerShell, lalu melaporkannya ke server. Cara kerjanya sama seperti di Linux: agen yang menghubungi server, memakai kode pairing LH-XXXX untuk pengikatan pertama ke akun siswa.",
        "poin": [
            "Installer agen harus dijalankan sebagai Administrator.",
            "Agen hanya membaca konfigurasi, tidak mengubah pengaturan server.",
            "Kode pairing bisa ditampilkan lagi kapan pun dengan mode ShowCode.",
            "Hasil validasi berbentuk biner, 1 benar dan 0 masih salah.",
        ],
    },
    "win-hostname-ip": {
        "ringkasan": "Sama seperti di Linux, Windows Server butuh hostname yang jelas dan IP statis supaya layanannya selalu ditemukan di alamat yang sama. Ini makin penting di Windows Server karena banyak peran, terutama Active Directory dan DNS, sangat bergantung pada alamat yang tidak berubah.",
        "poin": [
            "Mengubah hostname di Windows butuh restart supaya berlaku penuh.",
            "IP statis diatur manual lengkap dengan netmask, gateway, dan DNS.",
            "Server yang akan jadi domain controller wajib IP statis sebelum dipromosikan.",
            "Alamat .0 dan .255 dalam jaringan /24 tidak boleh dipakai perangkat.",
        ],
    },
    "win-adds-dns": {
        "ringkasan": "Active Directory Domain Services adalah layanan direktori Microsoft untuk mengelola user, komputer, dan kebijakan secara terpusat dalam sebuah domain. Komputer yang bergabung ke domain bisa login memakai akun domain yang sama di mana pun. DNS adalah pasangan wajibnya, karena klien mencari domain controller lewat catatan DNS.",
        "poin": [
            "Domain controller adalah server yang memegang database Active Directory.",
            "Nama domain lokal biasanya memakai akhiran .local, contohnya kisvoca.local.",
            "Group Policy adalah cara mengatur banyak komputer sekaligus dari domain controller.",
            "Kalau DNS salah, klien gagal menemukan domain dan tidak bisa bergabung.",
        ],
    },
    "win-dhcp": {
        "ringkasan": "DHCP adalah layanan yang membagikan alamat IP secara otomatis ke perangkat di jaringan, lengkap dengan netmask, gateway, dan DNS. Tanpa DHCP, setiap perangkat harus diatur manual satu per satu. Rentang alamat yang dibagikan disebut scope, dan alamat penting seperti server harus dikecualikan dari rentang itu.",
        "poin": [
            "Klien meminta alamat lewat proses Discover, Offer, Request, Acknowledge.",
            "Lease adalah masa pinjam alamat, sesudah habis klien memperpanjangnya.",
            "Reservasi dipakai supaya perangkat tertentu selalu dapat IP yang sama.",
            "Di jaringan domain, DHCP Server perlu diauthorize dulu di Active Directory.",
        ],
    },
    "win-iis": {
        "ringkasan": "IIS atau Internet Information Services adalah web server bawaan Windows Server. Fungsinya sama seperti Nginx di Linux, melayani halaman web lewat HTTP dan HTTPS. IIS dikelola lewat Server Manager dan konsol IIS Manager, dan bisa menampung banyak situs dalam satu server dibedakan dari nama domainnya.",
        "poin": [
            "Folder root bawaan IIS adalah C:\\inetpub\\wwwroot.",
            "Layanan IIS bernama W3SVC, harus berstatus Running supaya situs bisa dibuka.",
            "Binding menentukan alamat, port, dan nama domain yang dilayani sebuah situs.",
            "Halaman utama biasanya bernama index.html atau Default.htm.",
        ],
    },
    "win-user-grup": {
        "ringkasan": "Windows membedakan user lokal yang hanya berlaku di satu komputer dan user domain yang berlaku di seluruh jaringan. Grup dipakai untuk memberi hak ke banyak user sekaligus, misalnya grup Administrators untuk pengelola dan grup khusus untuk bagian tertentu. Kebijakan password menjaga akun tidak memakai password lemah.",
        "poin": [
            "Di domain controller, user dan grup dibuat di Active Directory, bukan lokal.",
            "Prinsip hak minimum: beri hak secukupnya, jangan semua orang jadi administrator.",
            "Akun bawaan seperti Administrator dan Guest sebaiknya tidak dipakai harian.",
            "Password yang kuat itu panjang dan tidak dipakai ulang di tempat lain.",
        ],
    },
    "win-file-sharing": {
        "ringkasan": "File sharing lewat SMB memungkinkan folder di server diakses dari komputer lain di jaringan, seperti drive bersama. Hak akses diatur dua lapis: permission share dan permission NTFS, yang berlaku adalah yang paling ketat di antara keduanya. SMB versi 1 sudah tua dan berbahaya, harus selalu dimatikan.",
        "poin": [
            "Share bawaan berakhiran tanda dolar adalah share administratif tersembunyi.",
            "Beri hak tulis hanya ke yang memang perlu mengubah isi folder.",
            "SMBv1 adalah celah serangan ransomware terkenal, jangan pernah diaktifkan.",
            "Folder bersama sebaiknya di folder khusus, bukan folder sistem.",
        ],
    },
    "win-rdp-firewall": {
        "ringkasan": "Remote Desktop Protocol atau RDP memungkinkan mengelola Windows Server dari jauh dengan tampilan desktop penuh, berjalan di port 3389. Firewall adalah penjaga lalu lintas jaringan yang menentukan koneksi apa saja yang boleh masuk dan keluar. Membuka RDP tanpa firewall yang benar sama dengan membuka pintu server ke semua orang.",
        "poin": [
            "RDP sebaiknya hanya dibuka untuk jaringan lokal atau lewat VPN, bukan langsung ke internet.",
            "Firewall Windows punya tiga profil: Domain, Private, dan Public.",
            "Aturan firewall bisa dibatasi hanya dari alamat IP tertentu yang dipercaya.",
            "Akun yang boleh masuk lewat RDP harus dibatasi dan passwordnya kuat.",
        ],
    },
}

# Kurikulum Linux Debian baru: 5 materi teori lengkap + contoh lab.
# Menggantikan topik Linux lama; Windows Server tidak berubah.
LABS = [
    ("basic-config", "[Linux Debian] 1. Basic Config"),
    ("user-permission", "[Linux Debian] 2. User, Group & Permission"),
    ("openssh", "[Linux Debian] 3. OpenSSH"),
    ("dns-master", "[Linux Debian] 4. DNS Master"),
    ("nginx-index", "[Linux Debian] 5. Web Service (Nginx)"),
] + [x for x in LABS if x[0].startswith("win-")]
TOPICS = [
    ("basic-config", "[Linux Debian] 1. Basic Config"),
    ("user-permission", "[Linux Debian] 2. User, Group & Permission"),
    ("openssh", "[Linux Debian] 3. OpenSSH"),
    ("dns-master", "[Linux Debian] 4. DNS Master"),
    ("nginx-index", "[Linux Debian] 5. Web Service (Nginx)"),
] + [x for x in TOPICS if x[0].startswith("win-")]
for _lama in ("cek-agen", "hostname-timezone", "ip-statis", "ssh-aman", "docker-container"):
    NOTES.pop(_lama, None)
    THEORY.pop(_lama, None)

THEORY["basic-config"] = {
    "ringkasan": "Basic config adalah pengaturan dasar yang selalu dilakukan pertama kali sesudah Debian terinstall, sebelum server diberi layanan apa pun. Isinya empat hal: memberi nama hostname, mengatur zona waktu, mengenal perintah dasar untuk mengelola file dan folder, dan mengatur alamat IP jaringan. Urutan ini penting karena layanan seperti DNS dan web service bergantung pada nama dan alamat yang benar.",
    "subbab": [
        ("Hostname", "Hostname adalah nama identitas komputer di jaringan. Nama ini muncul di prompt terminal, di log, dan dipakai layanan lain untuk mengenali server. Di lab ini hostname diatur menjadi srv1. Hostname yang sedang aktif dibaca dari kernel, sedangkan yang permanen tersimpan di file /etc/hostname, jadi dua duanya harus sama. Nama srv1 juga sebaiknya ditulis di /etc/hosts supaya server bisa memanggil namanya sendiri tanpa bertanya ke DNS."),
        ("Zona waktu", "Zona waktu menentukan jam lokal yang ditampilkan sistem. Server yang jamnya salah membuat log sulit ditelusuri, jadwal tugas otomatis meleset, dan sertifikat HTTPS bisa dianggap belum berlaku atau sudah kedaluwarsa. Indonesia punya tiga zona waktu: Asia/Jakarta untuk WIB, Asia/Makassar untuk WITA, dan Asia/Jayapura untuk WIT. Di lab ini dipakai Asia/Jakarta."),
        ("File dan folder", "Di Linux semua tersusun dalam satu pohon folder yang berawal dari root, ditulis dengan tanda garis miring. Folder penting yang perlu dikenal: /etc berisi file konfigurasi, /home berisi folder pribadi user, /root adalah folder pribadi user root, /var berisi data yang berubah seperti log dan isi web, dan /tmp untuk file sementara. Perintah dasar untuk berpindah dan mengelola file ada di daftar perintah di bawah, hafalkan yang paling sering dipakai: ls, cd, pwd, mkdir, touch, nano, cat, cp, mv, dan rm."),
        ("Alamat IP dan jaringan", "Alamat IP adalah nomor identitas perangkat di jaringan. IP dinamis diberikan otomatis oleh DHCP dan bisa berubah, sedangkan IP statis diatur manual dan tetap, dan server wajib memakai IP statis supaya layanannya selalu ditemukan di alamat yang sama. Jaringan lab kita adalah 192.168.178.0/24, artinya alamat host yang bisa dipakai adalah 192.168.178.1 sampai 192.168.178.254. Angka terakhir 0 adalah alamat jaringan dan 255 adalah broadcast, dua duanya tidak boleh dipakai perangkat. Kamu bebas menentukan angka hostnya, yang penting masih di jaringan 178 dan tidak bentrok dengan perangkat lain. Satu konfigurasi IP yang lengkap berisi address, netmask 255.255.255.0, gateway sebagai pintu keluar jaringan, dan dns-nameservers untuk menerjemahkan nama domain."),
        ("File konfigurasi jaringan", "Di Debian, konfigurasi jaringan klasik ditulis di file /etc/network/interfaces. Kata iface menandai awal konfigurasi satu interface, misalnya ens18, lalu inet static berarti IP diatur manual. Nama interface bisa berbeda di tiap VM, cek dulu dengan perintah ip a. Sesudah file diubah, konfigurasi diterapkan dengan ifdown dan ifup, atau dengan restart layanan networking. Hati hati, mengubah IP bisa memutus koneksi yang sedang dipakai, jadi pastikan alamat barunya benar sebelum diterapkan."),
    ],
    "perintah": """# Melihat isi folder dan berpindah folder
ls            # daftar isi folder
ls -la        # daftar lengkap termasuk file tersembunyi
cd /etc       # pindah ke folder /etc
cd ..         # naik satu folder
pwd           # menampilkan folder yang sedang aktif

# Membuat dan mengelola file dan folder
mkdir tes             # membuat folder bernama tes
touch test            # membuat file kosong bernama test
nano test             # membuka file test di editor nano
cat test              # menampilkan isi file test
cp test test2         # menyalin file
mv test2 arsip        # memindah atau mengganti nama file
rm arsip              # menghapus file
rm -r tes             # menghapus folder beserta isinya

# Informasi sistem dan jaringan
hostname              # menampilkan hostname aktif
timedatectl           # menampilkan jam dan zona waktu
ip a                  # menampilkan interface dan alamat IP
ping 192.168.178.1    # mengetes koneksi ke gateway
systemctl status ssh  # melihat status sebuah layanan

# Editor nano, tombol yang paling sering dipakai
# Ctrl+O lalu Enter : menyimpan file
# Ctrl+X            : keluar dari nano
# Ctrl+W            : mencari kata di dalam file""",
    "poin": [
        "Hostname lab ini srv1, zona waktunya Asia/Jakarta.",
        "Folder tes dibuat di /root/tes dan file test ada di dalamnya.",
        "IP bebas ditentukan asal masih di jaringan 192.168.178.0/24 dan tidak bentrok.",
        "Alamat berakhiran .0 dan .255 tidak boleh dipakai perangkat.",
        "Cek nama interface dulu dengan ip a sebelum menulis konfigurasi jaringan.",
    ],
}

THEORY["user-permission"] = {
    "ringkasan": "Linux adalah sistem multiuser, banyak orang bisa memakai satu server yang sama dengan akun masing masing. Setiap user punya identitas, folder pribadi, dan batas hak yang jelas. Group dipakai untuk memberi hak yang sama ke banyak user sekaligus, dan permission mengatur siapa yang boleh membaca, menulis, dan menjalankan file atau folder.",
    "subbab": [
        ("User dan root", "Setiap user tercatat di file /etc/passwd dengan nomor identitas UID. User root adalah penguasa penuh sistem, UID-nya 0, dan bisa melakukan apa saja termasuk merusak sistem, jadi root hanya dipakai untuk pekerjaan administrasi. User biasa dibuat dengan perintah useradd, diberi password dengan passwd, dan folder pribadinya biasanya di /home/namauser. Di lab ini user yang dibuat bernama belajar."),
        ("Group", "Group adalah kumpulan user yang diberi hak bersama, tercatat di file /etc/group dengan nomor GID. Setiap user punya satu group utama yang namanya sama dengan nama usernya, dan bisa ikut group tambahan lain. Contohnya group sudo berisi user yang boleh naik hak menjadi root untuk sementara. Mengatur hak lewat group jauh lebih rapi daripada mengatur satu per satu user."),
        ("Permission", "Setiap file dan folder punya tiga kelompok hak: untuk pemilik, untuk group, dan untuk orang lain. Tiap kelompok terdiri dari hak baca (r), tulis (w), dan eksekusi (x). Untuk folder, hak eksekusi artinya boleh masuk ke folder itu. Permission juga ditulis dengan angka: baca bernilai 4, tulis 2, eksekusi 1, lalu dijumlahkan per kelompok. Jadi 750 berarti pemilik bebas (7), group bisa baca dan masuk (5), orang lain tidak bisa apa apa (0). Permission diubah dengan chmod, kepemilikan diubah dengan chown."),
        ("Kenapa permission penting", "Permission adalah pagar keamanan paling dasar di Linux. Folder pribadi yang terbuka untuk semua orang membuat file di dalamnya bisa dibaca siapa saja, dan file konfigurasi yang bisa ditulis semua orang bisa diubah penyerang. Prinsipnya hak minimum: beri hak secukupnya saja, jangan lebih. Di lab ini folder home user belajar diatur 750 dan di dalamnya ada file catatan.txt berisi Halo Linux."),
    ],
    "perintah": """useradd -m -s /bin/bash belajar   # membuat user belajar + folder home
passwd belajar                    # mengatur password user belajar
id belajar                        # melihat UID, GID, dan group user
chmod 750 /home/belajar           # mengatur permission folder home
ls -la /home                      # melihat permission semua folder home
chown belajar:belajar catatan.txt # mengubah pemilik file""",
    "poin": [
        "Root berkuasa penuh, pekerjaan harian memakai user biasa.",
        "Angka permission: 4 baca, 2 tulis, 1 eksekusi, dijumlahkan per kelompok.",
        "750 berarti pemilik bebas, group baca dan masuk, orang lain tertutup.",
        "chmod mengubah permission, chown mengubah kepemilikan.",
        "Beri hak secukupnya, jangan dibuka untuk semua orang.",
    ],
}

THEORY["openssh"] = {
    "ringkasan": "SSH atau Secure Shell adalah cara masuk dan mengelola server dari jauh lewat terminal, dengan koneksi yang terenkripsi sehingga password dan perintah tidak bisa disadap di tengah jalan. Di Debian, layanan SSH disediakan oleh paket openssh-server dan pengaturannya ditulis di file /etc/ssh/sshd_config. Hampir semua pengelolaan server di dunia nyata dilakukan lewat SSH, jadi ini keterampilan wajib.",
    "subbab": [
        ("Cara kerja SSH", "SSH memakai model client dan server. Server menjalankan layanan sshd yang menunggu koneksi di sebuah port, secara bawaan port 22. Client, misalnya PuTTY di Windows atau perintah ssh di Linux, menghubungi port itu, lalu login dengan user dan password atau dengan kunci. Sesudah login berhasil, client mendapat terminal di server seolah duduk langsung di depannya."),
        ("Port SSH", "Port adalah nomor pintu layanan di sebuah alamat IP. SSH secara bawaan memakai port 22, dan port ini harus terbuka dan didengarkan oleh sshd, istilahnya listen. Di file konfigurasi, port ditulis dengan kata kunci Port. Sesudah konfigurasi diubah, layanan ssh harus direstart supaya pengaturan baru berlaku, dan hasilnya bisa dicek dengan ss -tln untuk melihat port yang sedang listen."),
        ("PermitRootLogin", "PermitRootLogin mengatur apakah user root boleh login langsung lewat SSH. Nilai yes berarti boleh, no berarti dilarang, dan prohibit-password berarti root hanya boleh masuk memakai kunci, bukan password. Di lab ini diatur yes supaya kamu bisa langsung login sebagai root dari komputer lain dan merasakan sendiri cara kerjanya. Perlu dicatat, di server sungguhan yang menghadap internet, PermitRootLogin yes dengan password itu berbahaya karena root adalah target utama serangan tebak password, jadi di dunia nyata biasanya dimatikan atau diganti login kunci."),
        ("Menguji konfigurasi", "Sebelum merestart layanan, file konfigurasi sebaiknya diuji dulu dengan perintah sshd -t. Kalau ada salah tulis, perintah ini menunjukkan baris yang bermasalah dan layanan lama tetap berjalan. Kebiasaan menguji dulu ini mencegah server terkunci karena konfigurasi rusak. Sesudah restart, uji dari komputer lain dengan ssh root@alamat-ip-server."),
    ],
    "perintah": """apt install -y openssh-server   # memasang layanan SSH
nano /etc/ssh/sshd_config       # mengubah konfigurasi SSH
sshd -t                         # menguji konfigurasi, diam berarti benar
systemctl restart ssh           # menerapkan konfigurasi baru
systemctl status ssh            # melihat status layanan SSH
ss -tln | grep 22               # memastikan port 22 listen
ssh root@192.168.178.50         # login dari komputer lain (contoh IP)""",
    "poin": [
        "SSH adalah terminal jarak jauh yang terenkripsi, port bawaannya 22.",
        "Konfigurasi SSH ada di /etc/ssh/sshd_config.",
        "Lab ini mengatur Port 22 dan PermitRootLogin yes.",
        "Uji konfigurasi dengan sshd -t sebelum restart layanan.",
        "Di server internet sungguhan, login root dengan password itu berbahaya.",
    ],
}

THEORY["dns-master"] = {
    "ringkasan": "DNS atau Domain Name System adalah buku teleponnya jaringan, tugasnya menerjemahkan nama yang mudah diingat manusia, seperti srv1.smki.local, menjadi alamat IP yang dimengerti komputer. Tanpa DNS, semua orang harus menghafal deretan angka IP. Di Debian, layanan DNS yang paling umum adalah BIND9.",
    "subbab": [
        ("Nama domain dan zone", "Nama domain tersusun bertingkat dari kanan ke kiri. Pada srv1.smki.local, bagian local adalah domain tingkat atas untuk jaringan lokal, smki adalah nama domain sekolah kita, dan srv1 adalah nama host atau servernya. Wilayah nama yang dikelola satu server DNS disebut zone, di lab ini zone-nya adalah smki.local, dan satu zone berisi semua catatan nama di bawah domain itu."),
        ("Master dan slave", "Server DNS master adalah sumber utama data sebuah zone, file zone-nya ditulis dan diubah di server ini. Server slave menyalin data dari master secara otomatis sebagai cadangan, supaya DNS tetap menjawab kalau master mati. Di lab ini kita hanya membuat satu server, jadi cukup master saja, dan di konfigurasi ditulis type master. Di BIND9 versi baru kata primary juga diterima sebagai pengganti master."),
        ("Record DNS", "Isi zone terdiri dari record, catatan dengan tugas masing masing. Record A menerjemahkan nama ke alamat IPv4, misalnya srv1 ke 192.168.178.50. Record NS menunjuk server DNS yang berwenang atas zone itu. Record SOA adalah kepala zone yang berisi nama server utama, email pengelola, dan nomor seri yang wajib naik setiap file zone diubah. Ada juga record CNAME untuk nama alias dan MX untuk server email."),
        ("File konfigurasi BIND9", "BIND9 di Debian diatur dari folder /etc/bind. Zone baru didaftarkan di file named.conf.local dengan menuliskan nama zone, type master, dan lokasi file zone-nya, biasanya di /etc/bind/db.smki.local atau /var/cache/bind. Isi file zone mengikuti format yang ketat, salah satu titik saja bisa membuat zone gagal dimuat. Sesudah diubah, periksa dengan named-checkconf dan named-checkzone, lalu restart layanan bind9."),
        ("Menguji DNS", "Pengujian dilakukan dengan perintah dig atau nslookup yang diarahkan ke server DNS kita sendiri, contohnya dig @127.0.0.1 srv1.smki.local. Tanda @127.0.0.1 artinya bertanya ke DNS di mesin ini sendiri, bukan ke DNS internet. Jawaban yang benar adalah alamat IP srv1 di jaringan 192.168.178.0/24. Kalau klien lain ingin memakai DNS ini, alamat IP server srv1 ditulis sebagai dns-nameservers di konfigurasi jaringan klien."),
    ],
    "perintah": """apt install -y bind9 bind9utils dnsutils  # memasang BIND9 + alat uji
nano /etc/bind/named.conf.local           # mendaftarkan zone smki.local
nano /etc/bind/db.smki.local              # menulis isi zone
named-checkconf                           # memeriksa konfigurasi utama
named-checkzone smki.local /etc/bind/db.smki.local  # memeriksa file zone
systemctl restart bind9                   # menerapkan konfigurasi
dig @127.0.0.1 srv1.smki.local            # menguji jawaban DNS sendiri""",
    "poin": [
        "DNS menerjemahkan nama domain menjadi alamat IP.",
        "Zone lab ini smki.local, servernya srv1.smki.local, type master saja.",
        "Record A menghubungkan nama srv1 ke IP 192.168.178.x milikmu.",
        "Nomor seri di SOA wajib naik setiap file zone diubah.",
        "Uji dengan dig @127.0.0.1 supaya bertanya ke DNS sendiri.",
    ],
}

THEORY["nginx-index"] = {
    "ringkasan": "Web service adalah layanan yang menyajikan halaman dan data lewat protokol HTTP atau HTTPS, yang dibuka orang memakai browser. Program yang melayani permintaan itu disebut web server. Di lab ini web server yang dipakai adalah Nginx, web server ringan dan cepat yang sangat banyak dipakai di dunia, baik untuk situs biasa maupun sebagai pintu depan aplikasi besar.",
    "subbab": [
        ("Cara kerja web server", "Browser mengirim permintaan HTTP ke alamat IP server pada port 80, atau port 443 untuk HTTPS yang terenkripsi. Web server menerima permintaan itu, mencari file yang diminta di folder root web, lalu mengirimkan isinya kembali ke browser untuk ditampilkan. Halaman pertama yang tampil saat membuka alamat server tanpa nama file disebut halaman index, biasanya bernama index.html."),
        ("Nginx di Debian", "Nginx dipasang dari paket nginx dan berjalan sebagai layanan systemd bernama nginx. Folder root bawaannya adalah /var/www/html, dan di situlah file index.html diletakkan. Konfigurasi situs bawaan ada di /etc/nginx/sites-available/default. Sesudah file index diubah, perubahan langsung tampil tanpa restart, karena yang berubah hanya isi file, bukan konfigurasi."),
        ("Reverse proxy", "Selain melayani file, Nginx sering dipakai sebagai reverse proxy, yaitu menerima pengunjung di depan lalu meneruskan permintaan ke aplikasi lain di belakangnya, misalnya aplikasi di port 8080 atau 8443. Cara ini dipakai Learnhub Kisvoca sendiri dengan Caddy, konsepnya sama. Keuntungannya, satu alamat bisa melayani banyak aplikasi dan sertifikat HTTPS cukup diatur di pintu depan."),
        ("Menguji web server", "Pengujian paling cepat dari dalam server sendiri adalah curl http://127.0.0.1, yang menampilkan isi halaman index di terminal. Dari komputer lain, buka browser dan ketik alamat IP server, atau nama domainnya kalau DNS sudah jalan, misalnya http://srv1.smki.local. Kalau halaman tidak tampil, periksa tiga hal: layanan nginx aktif, port 80 listen, dan file index ada di folder yang benar."),
    ],
    "perintah": """apt install -y nginx                  # memasang web server Nginx
systemctl enable --now nginx          # menjalankan + otomatis saat boot
nano /var/www/html/index.html         # mengubah halaman utama
curl http://127.0.0.1                 # menguji dari server sendiri
ss -tln | grep 80                     # memastikan port 80 listen""",
    "poin": [
        "Web server melayani halaman lewat HTTP port 80 dan HTTPS port 443.",
        "Folder root bawaan Nginx di Debian adalah /var/www/html.",
        "Halaman index lab ini berisi teks Halo dari Debian.",
        "Uji cepat memakai curl ke 127.0.0.1 dari server sendiri.",
        "Nginx juga bisa jadi reverse proxy, pintu depan aplikasi lain.",
    ],
}

NOTES["basic-config"] = {
    "tujuan": "Mengatur dasar server Debian: hostname srv1, zona waktu Asia/Jakarta, folder /root/tes berisi file test, dan IP statis bebas di jaringan 192.168.178.0/24. Contoh memakai 192.168.178.50, ganti angka terakhirnya dengan pilihanmu asal tidak bentrok. Jalankan sebagai root.",
    "contoh": r'''# 1. Hostname menjadi srv1
hostnamectl set-hostname srv1
echo "srv1" > /etc/hostname
echo "127.0.1.1 srv1" >> /etc/hosts

# 2. Zona waktu Asia/Jakarta
timedatectl set-timezone Asia/Jakarta
echo "Asia/Jakarta" > /etc/timezone

# 3. Folder tes dan file test di /root
mkdir -p /root/tes
touch /root/tes/test
ls -la /root/tes

# 4. IP statis, cek nama interface dulu
ip a
nano /etc/network/interfaces''',
    "catatan": "Nama interface ens18 sesuaikan dengan hasil ip a di VM-mu. Angka 50 pada alamat IP bebas kamu tentukan, yang penting masih di 192.168.178.0/24 dan tidak dipakai perangkat lain. Mengubah IP bisa memutus koneksi yang sedang dipakai, jadi periksa lagi sebelum Langkah 7.",
}

NOTES["openssh"] = {
    "tujuan": "Memasang OpenSSH server, membuka port 22, dan mengatur PermitRootLogin yes supaya root bisa login lewat SSH. Jalankan sebagai root.",
    "contoh": r'''apt update
apt install -y openssh-server

nano /etc/ssh/sshd_config
# Pastikan dua baris ini ada dan tidak diawali tanda pagar:
# Port 22
# PermitRootLogin yes

sshd -t
systemctl restart ssh
systemctl status ssh --no-pager
ss -tln | grep 22''',
    "catatan": "Perintah sshd -t yang tidak menampilkan apa apa berarti konfigurasi benar. Sesudah restart, uji dari komputer lain: ssh root@192.168.178.50, sesuaikan dengan IP servermu dari lab Basic Config. Ingat, PermitRootLogin yes hanya untuk lab jaringan lokal, jangan dipakai di server yang menghadap internet.",
}

NOTES["dns-master"] = {
    "tujuan": "Membuat DNS master BIND9 untuk zone smki.local dengan satu server srv1.smki.local yang menunjuk ke IP servermu di 192.168.178.0/24. Contoh memakai 192.168.178.50, sesuaikan dengan IP dari lab Basic Config. Jalankan sebagai root.",
    "contoh": r'''apt update
apt install -y bind9 bind9utils dnsutils

# Daftarkan zone di /etc/bind/named.conf.local
cat >> /etc/bind/named.conf.local <<'EOF'
zone "smki.local" {
    type master;
    file "/etc/bind/db.smki.local";
};
EOF

# Tulis isi zone, sesuaikan IP srv1 dengan IP servermu
cat > /etc/bind/db.smki.local <<'EOF'
$TTL 604800
@   IN  SOA srv1.smki.local. root.smki.local. (
            2026123101 ; Serial
            604800     ; Refresh
            86400      ; Retry
            2419200    ; Expire
            604800 )   ; Negative Cache TTL
@   IN  NS  srv1.smki.local.
srv1 IN A   192.168.178.50
EOF

named-checkconf
named-checkzone smki.local /etc/bind/db.smki.local
systemctl restart bind9
dig @127.0.0.1 srv1.smki.local''',
    "catatan": "Titik di akhir nama seperti srv1.smki.local. itu wajib, artinya nama lengkap. Setiap mengubah file zone, naikkan nomor Serial. Hasil dig yang benar menampilkan alamat 192.168.178.x milikmu di bagian ANSWER.",
}

# Lab dipecah per langkah: 1 kotak 1 konfigurasi, jelas mana perintah
# dan mana isi file. Berlaku untuk semua lab Linux Debian dan Windows Server.
LANGKAH = {
    "basic-config": [
        ("Langkah 1: Ubah hostname menjadi srv1", "perintah",
         "hostnamectl set-hostname srv1\necho \"srv1\" > /etc/hostname\necho \"127.0.1.1 srv1\" >> /etc/hosts\nhostname"),
        ("Langkah 2: Atur zona waktu Asia/Jakarta", "perintah",
         "timedatectl set-timezone Asia/Jakarta\necho \"Asia/Jakarta\" > /etc/timezone\ntimedatectl"),
        ("Langkah 3: Buat folder tes dan file test", "perintah",
         "mkdir -p /root/tes\ntouch /root/tes/test\nls -la /root/tes"),
        ("Langkah 4: Cek nama interface jaringan", "perintah",
         "ip a"),
        ("Langkah 5: Buka file konfigurasi jaringan", "perintah",
         "nano /etc/network/interfaces"),
        ("Langkah 6: Isi file /etc/network/interfaces", "isi file",
         "auto ens18\niface ens18 inet static\n    address 192.168.178.50\n    netmask 255.255.255.0\n    gateway 192.168.178.1\n    dns-nameservers 8.8.8.8"),
        ("Langkah 7: Terapkan dan cek IP baru", "perintah",
         "ifdown ens18 && ifup ens18\nip a\nping -c 3 192.168.178.1"),
    ],
    "user-permission": [
        ("Langkah 1: Buat user belajar", "perintah",
         "useradd -m -s /bin/bash belajar\npasswd belajar\nid belajar"),
        ("Langkah 2: Atur permission folder home 750", "perintah",
         "chmod 750 /home/belajar\nls -ld /home/belajar"),
        ("Langkah 3: Buat file catatan.txt berisi Halo Linux", "perintah",
         "echo \"Halo Linux\" > /home/belajar/catatan.txt\nchown belajar:belajar /home/belajar/catatan.txt\ncat /home/belajar/catatan.txt"),
    ],
    "openssh": [
        ("Langkah 1: Install OpenSSH server", "perintah",
         "apt update\napt install -y openssh-server"),
        ("Langkah 2: Buka file konfigurasi SSH", "perintah",
         "nano /etc/ssh/sshd_config"),
        ("Langkah 3: Isi yang diubah di /etc/ssh/sshd_config", "isi file",
         "Port 22\nPermitRootLogin yes"),
        ("Langkah 4: Uji konfigurasi dan restart layanan", "perintah",
         "sshd -t\nsystemctl restart ssh\nsystemctl status ssh --no-pager"),
        ("Langkah 5: Cek port 22 terbuka", "perintah",
         "ss -tln | grep 22"),
    ],
    "dns-master": [
        ("Langkah 1: Install BIND9", "perintah",
         "apt update\napt install -y bind9 bind9utils dnsutils"),
        ("Langkah 2: Buka file konfigurasi zone", "perintah",
         "nano /etc/bind/named.conf.local"),
        ("Langkah 3: Isi yang ditambahkan di /etc/bind/named.conf.local", "isi file",
         "zone \"smki.local\" {\n    type master;\n    file \"/etc/bind/db.smki.local\";\n};"),
        ("Langkah 4: Buat file zone", "perintah",
         "nano /etc/bind/db.smki.local"),
        ("Langkah 5: Isi file /etc/bind/db.smki.local", "isi file",
         "$TTL 604800\n@   IN  SOA srv1.smki.local. root.smki.local. (\n            2026123101 ; Serial\n            604800     ; Refresh\n            86400      ; Retry\n            2419200    ; Expire\n            604800 )   ; Negative Cache TTL\n@   IN  NS  srv1.smki.local.\nsrv1 IN A   192.168.178.50"),
        ("Langkah 6: Periksa konfigurasi dan restart BIND9", "perintah",
         "named-checkconf\nnamed-checkzone smki.local /etc/bind/db.smki.local\nsystemctl restart bind9\nsystemctl status bind9 --no-pager"),
        ("Langkah 7: Uji jawaban DNS", "perintah",
         "dig @127.0.0.1 srv1.smki.local"),
    ],
    "nginx-index": [
        ("Langkah 1: Install Nginx", "perintah",
         "apt update\napt install -y nginx"),
        ("Langkah 2: Buat halaman index berisi Halo dari Debian", "perintah",
         "echo \"Halo dari Debian\" > /var/www/html/index.html\ncat /var/www/html/index.html"),
        ("Langkah 3: Jalankan Nginx dan cek port 80", "perintah",
         "systemctl enable --now nginx\nsystemctl status nginx --no-pager\nss -tln | grep 80"),
        ("Langkah 4: Uji halaman web dari server sendiri", "perintah",
         "curl http://127.0.0.1"),
    ],
    "win-cek-agen": [
        ("Langkah 1: Download dan install agen (PowerShell Administrator)", "perintah",
         "Invoke-WebRequest https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/windows-agent/install.ps1 -OutFile $env:TEMP\\install-learnhub.ps1\npowershell -ExecutionPolicy Bypass -File $env:TEMP\\install-learnhub.ps1 -ServerUrl https://learnhub.smkislamkrembung.sch.id:8443"),
        ("Langkah 2: Melihat kode pairing lagi", "perintah",
         "powershell -ExecutionPolicy Bypass -File C:\\ProgramData\\LearnhubKisvoca\\learnhub-agent.ps1 -ShowCode"),
    ],
    "win-hostname-ip": [
        ("Langkah 1: Ubah hostname (PowerShell Administrator)", "perintah",
         "Rename-Computer -NewName \"WIN-LATIHAN\" -Force"),
        ("Langkah 2: Cek nama interface", "perintah",
         "Get-NetAdapter\nGet-NetIPConfiguration"),
        ("Langkah 3: Atur IP statis, gateway, dan DNS", "perintah",
         "New-NetIPAddress -InterfaceAlias \"Ethernet\" -IPAddress 192.168.178.60 -PrefixLength 24 -DefaultGateway 192.168.178.1\nSet-DnsClientServerAddress -InterfaceAlias \"Ethernet\" -ServerAddresses 8.8.8.8"),
        ("Langkah 4: Cek hasil konfigurasi IP", "perintah",
         "Get-NetIPConfiguration"),
    ],
    "win-adds-dns": [
        ("Langkah 1: Install role AD DS dan DNS (PowerShell Administrator)", "perintah",
         "Install-WindowsFeature AD-Domain-Services,DNS -IncludeManagementTools"),
        ("Langkah 2: Promosikan menjadi domain controller", "perintah",
         "Install-ADDSForest -DomainName \"kisvoca.local\" -InstallDns"),
        ("Langkah 3: Cek domain dan layanan sesudah restart", "perintah",
         "Get-ADDomain\nGet-Service NTDS,DNS"),
    ],
    "win-dhcp": [
        ("Langkah 1: Install role DHCP Server (PowerShell Administrator)", "perintah",
         "Install-WindowsFeature DHCP -IncludeManagementTools"),
        ("Langkah 2: Buat scope IPv4 aktif", "perintah",
         "Add-DhcpServerv4Scope -Name \"Lab Kisvoca\" -StartRange 192.168.178.100 -EndRange 192.168.178.200 -SubnetMask 255.255.255.0 -State Active"),
        ("Langkah 3: Atur gateway dan DNS yang dibagikan", "perintah",
         "Set-DhcpServerv4OptionValue -Router 192.168.178.1 -DnsServer 192.168.178.60"),
        ("Langkah 4: Cek scope DHCP", "perintah",
         "Get-DhcpServerv4Scope"),
    ],
    "win-iis": [
        ("Langkah 1: Install web server IIS (PowerShell Administrator)", "perintah",
         "Install-WindowsFeature Web-Server -IncludeManagementTools"),
        ("Langkah 2: Buat halaman index", "perintah",
         "Set-Content -Path C:\\inetpub\\wwwroot\\index.html -Value \"Halo dari Windows Server\""),
        ("Langkah 3: Cek layanan dan uji halaman web", "perintah",
         "Get-Service W3SVC\nInvoke-WebRequest http://localhost"),
    ],
    "win-user-grup": [
        ("Langkah 1: Buat user belajar (PowerShell Administrator)", "perintah",
         "$pw = ConvertTo-SecureString \"Belajar123!\" -AsPlainText -Force\nNew-LocalUser -Name \"belajar\" -Password $pw -FullName \"Siswa Belajar\""),
        ("Langkah 2: Buat grup dan masukkan user ke grup", "perintah",
         "New-LocalGroup -Name \"GrupBelajar\" -Description \"Grup latihan\"\nAdd-LocalGroupMember -Group \"GrupBelajar\" -Member \"belajar\""),
        ("Langkah 3: Cek user dan anggota grup", "perintah",
         "Get-LocalUser\nGet-LocalGroupMember -Group \"GrupBelajar\""),
    ],
    "win-file-sharing": [
        ("Langkah 1: Buat folder yang akan dibagikan (PowerShell Administrator)", "perintah",
         "New-Item -ItemType Directory -Path C:\\Share\\Belajar -Force"),
        ("Langkah 2: Bagikan folder sebagai SMB share", "perintah",
         "New-SmbShare -Name \"Belajar\" -Path C:\\Share\\Belajar -ChangeAccess \"Everyone\""),
        ("Langkah 3: Cek share dan permissionnya", "perintah",
         "Get-SmbShare\nGet-SmbShareAccess -Name \"Belajar\""),
    ],
    "win-rdp-firewall": [
        ("Langkah 1: Aktifkan Remote Desktop (PowerShell Administrator)", "perintah",
         "Set-ItemProperty -Path \"HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\" -Name fDenyTSConnections -Value 0"),
        ("Langkah 2: Buka aturan firewall Remote Desktop", "perintah",
         "Enable-NetFirewallRule -DisplayGroup \"Remote Desktop\""),
        ("Langkah 3: Cek layanan dan port 3389", "perintah",
         "Get-Service TermService\nGet-NetTCPConnection -LocalPort 3389 -State Listen"),
    ],
}
for _id, _langkah in LANGKAH.items():
    if _id in NOTES:
        NOTES[_id]["langkah"] = [
            {"judul": j, "jenis": s, "isi": i} for (j, s, i) in _langkah
        ]


def adsense_script():
    if not re.fullmatch(r"ca-pub-\d+", ADSENSE_CLIENT or ""):
        return ""
    return ('<script async src="https://pagead2.googlesyndication.com'
            '/pagead/js/adsbygoogle.js?client=' + ADSENSE_CLIENT +
            '" crossorigin="anonymous"></script>')


def halaman_publik(judul, isi):
    return ("<!DOCTYPE html><html lang=\"id\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            "<title>" + judul + " | Learnhub Kisvoca</title>"
            "<meta name=\"robots\" content=\"index, follow\">"
            + adsense_script() +
            "<style>body{font-family:system-ui,sans-serif;max-width:760px;"
            "margin:0 auto;padding:24px 18px 48px;line-height:1.65;color:#1c2430}"
            "a{color:#0b6e4f}h1{line-height:1.25}</style></head><body>"
            "<p><a href=\"/\">Learnhub Kisvoca</a></p><h1>" + judul + "</h1>"
            + isi +
            "<hr><p><a href=\"/materi-publik\">Materi</a> · "
            "<a href=\"/tentang\">Tentang</a> · "
            "<a href=\"/privasi\">Privasi</a> · "
            "<a href=\"/kontak\">Kontak</a></p>"
            "</body></html>")


def isi_halaman_publik(path):
    if path == "/tentang":
        return halaman_publik("Tentang Learnhub Kisvoca",
            "<p>Learnhub Kisvoca adalah web belajar dan validasi lab untuk "
            "siswa SMK Islam Krembung. Siswa mempelajari materi Linux Debian "
            "dan Windows Server, mengerjakan praktik di mesin virtual mereka, "
            "lalu hasilnya diperiksa otomatis oleh agen Learnhub dengan hasil "
            "biner, 1 berarti benar dan 0 berarti salah.</p>"
            "<p>Materi Linux Debian meliputi Basic Config, User Group dan "
            "Permission, OpenSSH, DNS Master, dan Web Service dengan Nginx. "
            "Materi Windows Server meliputi agen, hostname dan IP statis, "
            "AD DS dan DNS, DHCP, IIS, user dan grup, file sharing, serta "
            "Remote Desktop dan firewall.</p>"
            "<p>Learnhub Kisvoca dibuat oleh Ida Bagus untuk membantu guru "
            "memeriksa hasil praktik siswa dengan cepat dan adil.</p>")
    if path == "/kontak":
        return halaman_publik("Kontak",
            "<p>Pertanyaan tentang Learnhub Kisvoca bisa dikirim ke "
            "<a href=\"mailto:saikooopss9@gmail.com\">saikooopss9@gmail.com</a>.</p>"
            "<p>Siswa yang kesulitan masuk atau memvalidasi lab sebaiknya "
            "menghubungi guru pengampu di sekolah terlebih dahulu.</p>")
    if path == "/privasi":
        return halaman_publik("Kebijakan Privasi",
            "<p>Learnhub Kisvoca menyimpan nama, kelas, alamat email, dan "
            "hasil validasi lab siswa untuk keperluan pembelajaran di "
            "SMK Islam Krembung. Data itu hanya bisa dilihat oleh siswa "
            "yang bersangkutan dan guru pengampu.</p>"
            "<p>Password disimpan dalam bentuk hash, bukan teks asli. "
            "Kode verifikasi email hanya dipakai untuk memastikan alamat "
            "email pemilik akun.</p>"
            "<p>Situs ini dapat menampilkan iklan dari Google AdSense. "
            "Google dan mitra iklannya dapat memakai cookie untuk "
            "menampilkan iklan berdasarkan kunjungan pengguna ke situs ini "
            "dan situs lain. Pengguna dapat mengatur atau menonaktifkan "
            "iklan yang dipersonalisasi melalui pengaturan iklan Google.</p>"
            "<p>Data siswa tidak dijual kepada pihak lain. Permintaan "
            "penghapusan akun dapat dikirim ke "
            "<a href=\"mailto:saikooopss9@gmail.com\">saikooopss9@gmail.com</a>.</p>")
    if path == "/materi-publik":
        bagian = ["<p>Ringkasan materi yang dipelajari di Learnhub Kisvoca. "
                  "Praktik dan validasi lab tersedia untuk siswa setelah masuk.</p>"]
        for _id, judul in TOPICS:
            teori = THEORY.get(_id) or {}
            ringkasan = teori.get("ringkasan") or ""
            bagian.append("<h2>" + judul + "</h2><p>" + ringkasan + "</p>")
        return halaman_publik("Materi Linux Debian dan Windows Server",
                              "".join(bagian))
    return None



def turnstile_aktif():
    return bool(TURNSTILE_SITE_KEY and TURNSTILE_SECRET)


def turnstile_script():
    if not turnstile_aktif():
        return ""
    return ('<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"'
            ' async defer></script>')


def turnstile_widget():
    if not turnstile_aktif():
        return ""
    return ('<div class="cf-turnstile" data-sitekey="' + TURNSTILE_SITE_KEY +
            '" data-language="id" style="margin:12px 0"></div>')


def turnstile_lolos(token, ip):
    """True bila captcha mati atau token dinyatakan sah oleh Cloudflare."""
    if not turnstile_aktif():
        return True
    if not token:
        return False
    try:
        import urllib.parse
        import urllib.request
        data = urllib.parse.urlencode(
            {"secret": TURNSTILE_SECRET, "response": token,
             "remoteip": ip}).encode()
        req = urllib.request.Request(
            "https://challenges.cloudflare.com/turnstile/v0/siteverify",
            data=data)
        with urllib.request.urlopen(req, timeout=5) as resp:
            hasil = json.loads(resp.read().decode())
        return bool(hasil.get("success"))
    except Exception:
        return False


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_db_lock = threading.RLock()  # RLock: audit() dipanggil dari dalam blok _db_lock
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
    # LEARNHUB_ADMIN_EMAILS boleh berisi beberapa email dipisah koma.
    emails = [e.strip().lower() for e in
              os.environ.get("LEARNHUB_ADMIN_EMAILS", "").split(",") if e.strip()]
    email = os.environ.get("LEARNHUB_ADMIN_EMAIL", "").strip().lower()
    if email and email not in emails:
        emails.insert(0, email)
    for email in emails:
        _bootstrap_one_admin(email)


def _bootstrap_one_admin(email):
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
<title>Learnhub Kisvoca | Belajar Linux Debian &amp; Windows Server</title>
<meta name="description" content="Learnhub Kisvoca adalah web belajar Linux Debian dan Windows Server untuk siswa: baca materi, kerjakan lab di VM, lalu validasi konfigurasi dengan hasil biner 1 benar dan 0 salah.">
<meta name="theme-color" content="#0e5f56">
<meta name="robots" content="__ROBOTS__">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Learnhub Kisvoca">
<meta property="og:title" content="Learnhub Kisvoca | Belajar Linux Debian &amp; Windows Server">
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
.theory-points{margin:6px 0;padding-left:20px;color:var(--muted)}
.theory-points li{margin:4px 0}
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
__ADSENSE__
__TURNSTILE_SCRIPT__
</head>
<body>

<header class="site">
  <div class="wrap">
    <div class="header-in">
      <a class="brand" href="/" aria-label="Learnhub Kisvoca, ke halaman utama">
        <img class="brand-logo" src="data:image/png;base64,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" alt="Logo SMK Islam Krembung" width="44" height="44">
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
        <strong>1 berarti benar, 0 berarti masih salah</strong>, lengkap dengan
        keterangan bagian mana yang perlu diperbaiki.</p>
      <ol class="steps">
        <li><b>Daftar dan verifikasi email</b>
          <span>Akunmu menyimpan progres materi dan hasil validasi atas namamu sendiri.</span></li>
        <li><b>Hubungkan VM dari console</b>
          <span>Baca kode pairing yang tampil di console VM, masukkan ke web. Tanpa SSH, tanpa perintah panjang.</span></li>
        <li><b>Validasi konfigurasi</b>
          <span>Pilih lab, klik Validasi, lihat bit mana yang masih 0 lalu perbaiki di VM.</span></li>
      </ol>
      <p class="binary-note">Contoh hasil lab: <code>11101</code>, empat cek benar,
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
        __TURNSTILE_WIDGET__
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
    <p class="lede">Halaman ini khusus materi teori. Klik Buka materi untuk masuk ke halaman teorinya, baca sampai selesai, lalu tandai sudah dibaca. Contoh konfigurasi dan praktiknya ada di halaman Lab.</p>
    <div class="card"><div id="topicList">Memuat…</div></div>
  </div>

  <div id="page-lab" class="page hidden">
    <p class="eyebrow">Lab</p>
    <h1>Lab Linux Debian &amp; Windows Server</h1>
    <p class="lede">Halaman ini khusus praktik. Klik Buka lab untuk masuk ke halaman labnya, kerjakan contoh konfigurasinya di VM-mu, lalu validasi hasilnya. Teorinya ada di halaman Materi.</p>
    <div class="card"><div id="labList">Memuat…</div></div>
  </div>

  <div id="page-materi-detail" class="page hidden">
    <p class="eyebrow">Materi teori</p>
    <div id="materiDetail">Memuat…</div>
  </div>

  <div id="page-lab-detail" class="page hidden">
    <p class="eyebrow">Lab praktik</p>
    <div id="labDetail">Memuat…</div>
  </div>

  <div id="page-validasi" class="page hidden">
    <p class="eyebrow">Validasi</p>
    <h1>Validasi konfigurasi</h1>
    <p class="lede">Hubungkan VM-mu sekali dengan kode dari console, sesudah itu tinggal pilih lab dan klik Validasi.</p>

    <div class="card">
      <h2>Catatan validasi server</h2>
      <p class="muted">Syarat: akunmu sudah terverifikasi, VM sudah menyala, agen Learnhub Kisvoca di VM berjalan, dan VM terhubung ke internet.</p>
      <p class="muted"><strong>Install agen dulu (sekali per VM).</strong> Kalau VM-mu belum ada agennya, jalankan perintah ini di VM sebagai root. Waktu download, VM perlu internet; sesudah agen terpasang, validasi butuh koneksi internet ke server Learnhub Kisvoca.</p>
      <pre style="background:var(--surface-2);border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;line-height:1.55">cd /tmp
wget pingfromsaiko.github.io/learnhub-apt/b.deb
apt install ./b.deb
echo '{"serverUrl":"https://learnhub.smkislamkrembung.sch.id:8443"}' > /etc/learnhub-agent/config.json
systemctl restart learnhub-agent
learnhub-agent-code</pre>
      <p class="muted">Alamat servernya sudah memakai alamat publik Learnhub Kisvoca, jadi bisa dipakai dari lab maupun dari rumah. Jangan diganti. Perintah terakhir menampilkan kode pairing <strong>LH-XXXX</strong> untuk dimasukkan di bawah. Kalau kode tidak tampil, cek <strong>systemctl status learnhub-agent --no-pager</strong>.</p>
      <p class="muted"><strong>Untuk VM Windows Server</strong>, install agen versi Windows dari PowerShell sebagai Administrator:</p>
      <pre style="background:var(--surface-2);border:1px solid var(--line);border-radius:8px;padding:12px 14px;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;line-height:1.55">Invoke-WebRequest https://raw.githubusercontent.com/pingfromsaiko/learnhub-apt/main/windows-agent/install.ps1 -OutFile $env:TEMP\install-learnhub.ps1
powershell -ExecutionPolicy Bypass -File $env:TEMP\install-learnhub.ps1 -ServerUrl https://learnhub.smkislamkrembung.sch.id:8443</pre>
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
    <div class="card">
      <h2>Akun guru</h2>
      <p class="muted">Guru bisa melihat dashboard ini dan mengelola akun siswa. Untuk menambah guru, minta orangnya daftar dulu di web seperti siswa, lalu masukkan emailnya di sini.</p>
      <div id="teacherList">Memuat…</div>
      <div class="guru-tools" style="margin-top:12px">
        <div>
          <label class="field" for="promoteEmail" style="margin-top:0">Email akun yang akan dijadikan guru</label>
          <input id="promoteEmail" type="email" placeholder="nama@email.com">
        </div>
        <button class="btn" id="promoteBtn" type="button">Jadikan guru</button>
      </div>
      <div class="msg" id="promoteMsg" role="status" aria-live="polite"></div>
    </div>
  </div>

</section>
</main>

<footer class="site">
  <div class="wrap">
    <span>Learnhub Kisvoca, dibuat oleh Ida Bagus · <a href="mailto:saikooopss9@gmail.com">saikooopss9@gmail.com</a></span>
    <span><a href="/materi-publik">Materi</a> · <a href="/tentang">Tentang</a> · <a href="/privasi">Privasi</a> · <a href="/kontak">Kontak</a></span>
  </div>
</footer>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let me=null, selectedServer=null, statusData=null;
const TOPICS=__TOPICS_JSON__, LABS=__LABS_JSON__, NOTES=__NOTES_JSON__, THEORY=__THEORY_JSON__;
function theoryBody(id){
  const n=THEORY[id]; if(!n) return '';
  return '<p>'+esc(n.ringkasan)+'</p>'+
    (n.subbab?n.subbab.map(s=>'<h2>'+esc(s[0])+'</h2><p>'+esc(s[1])+'</p>').join(''):'')+
    (n.perintah?'<h2>Daftar perintah</h2><pre class="note-code">'+esc(n.perintah)+'</pre>':'')+
    '<h2>Poin penting</h2>'+
    '<ul class="theory-points">'+n.poin.map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul>';
}
function noteBody(id){
  const n=NOTES[id]; if(!n) return '';
  const langkah=n.langkah?n.langkah.map(s=>
    '<h2>'+esc(s.judul)+' <span class="chip">'+esc(s.jenis)+'</span></h2>'+
    '<pre class="note-code">'+esc(s.isi)+'</pre>').join('')
    :'<h2>Contoh konfigurasi</h2><pre class="note-code">'+esc(n.contoh)+'</pre>';
  return '<p>'+esc(n.tujuan)+'</p>'+langkah+
    (n.catatan?'<h2>Catatan penting</h2><p class="note-warn">'+esc(n.catatan)+'</p>':'');
}
window.openMateri=id=>{
  const topic=TOPICS.find(x=>x[0]===id); if(!topic) return;
  const read=statusData&&statusData.materialRead.includes(id);
  $('materiDetail').innerHTML=
    '<button type="button" class="btn ghost small" onclick="showPage(\'materi\')">Kembali ke daftar materi</button>'+
    '<h1>'+esc(topic[1])+'</h1>'+
    '<div class="card">'+theoryBody(id)+
    '<p style="margin-top:16px">'+(read?'<span class="chip done">Sudah dibaca</span>':
      '<button type="button" class="btn" onclick="markRead(\''+id+'\')">Tandai selesai dibaca</button>')+'</p>'+
    '<p><button type="button" class="btn ghost" onclick="openLab(\''+id+'\')">Lanjut ke lab praktiknya</button></p>'+
    '</div>';
  showPage('materi-detail');
};
window.openLab=id=>{
  const lab=LABS.find(x=>x[0]===id); if(!lab) return;
  $('labDetail').innerHTML=
    '<button type="button" class="btn ghost small" onclick="showPage(\'lab\')">Kembali ke daftar lab</button>'+
    '<h1>'+esc(lab[1])+'</h1>'+
    '<div class="card">'+noteBody(id)+
    '<p style="margin-top:16px"><button type="button" class="btn" onclick="gotoLab(\''+id+'\')">Validasi lab ini</button></p>'+
    '<p><button type="button" class="btn ghost" onclick="openMateri(\''+id+'\')">Baca teori lab ini</button></p>'+
    '</div>';
  showPage('lab-detail');
};
const PAGE_TITLES={dashboard:'Dashboard',materi:'Materi','materi-detail':'Materi',lab:'Lab','lab-detail':'Lab',validasi:'Validasi',riwayat:'Riwayat',guru:'Dashboard Guru'};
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
  document.title='Learnhub Kisvoca | Belajar Linux Debian & Windows Server';
}
$('tabLogin').onclick=()=>showAuth('login');
$('tabRegister').onclick=()=>showAuth('register');
$('forgotLink').onclick=e=>{e.preventDefault();showAuth('reset');};
$('registerForm').onsubmit=async e=>{
  e.preventDefault();
  try{
    const d=await api('/api/auth/register',{name:$('rgName').value,className:$('rgClass').value,
      email:$('rgEmail').value,password:$('rgPass').value,
      turnstileToken:(document.querySelector('[name="cf-turnstile-response"]')||{}).value||''});
    $('vfEmail').value=$('rgEmail').value;showAuth('verify');
    authMsg(d.message+(d.devCode?('\n[Kode mode dev: '+d.devCode+']'):''),true);
  }catch(err){authMsg(err.message);if(window.turnstile)turnstile.reset();}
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
  const navPage=page==='materi-detail'?'materi':(page==='lab-detail'?'lab':page);
  document.querySelectorAll('#mainNav button[data-page]').forEach(b=>{
    const on=b.dataset.page===navPage;
    b.classList.toggle('active',on);
    if(on)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');
  });
  document.querySelectorAll('.page').forEach(p=>
    p.classList.toggle('hidden',p.id!=='page-'+page));
  document.title=(PAGE_TITLES[page]||'Learnhub Kisvoca')+' | Learnhub Kisvoca';
  window.scrollTo(0,0);
  if(page==='guru') loadGuru();
  refresh();
}
window.showPage=showPage;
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
        '<div><b>'+esc(c.label)+'</b>: '+(String(c.value)==='1'?'benar':'masih salah')+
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
      '<div class="stat"><div class="num mono">'+(last?esc(last.binary):'...')+'</div>'+
      '<div class="lbl">Validasi terakhir</div><div class="sub">'+
      (last?esc(last.lab)+' · skor '+last.score+'/'+last.binary.length:'belum ada hasil')+'</div></div>'+
      '</div>';
    $('topicList').innerHTML=TOPICS.map(t=>{
      const read=d.materialRead.includes(t[0]);
      return '<div class="row-item"><div class="grow"><span class="title">'+esc(t[1])+'</span></div>'+
        (read?'<span class="chip done">Sudah dibaca</span>':'')+
        '<button type="button" class="btn ghost small" onclick="openMateri(\''+t[0]+'\')">Buka materi</button></div>';
    }).join('');
    $('labList').innerHTML=LABS.map(l=>
      '<div class="row-item"><div class="grow"><span class="title">'+esc(l[1])+'</span></div>'+
      '<button type="button" class="btn ghost small" onclick="openLab(\''+l[0]+'\')">Buka lab</button></div>').join('');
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
       '<button type="button" class="btn ghost small" onclick="if(confirm(\'Jadikan '+esc(s.name)+' guru?\'))guruAction('+s.id+',\'promote\')">Jadikan guru</button>'+
      '</span></td></tr>').join('')||'<tr><td colspan="9">Belum ada siswa yang terdaftar.</td></tr>';
    $('legacyBox').innerHTML=d.legacyServers.length?
      '<h3>Server lama (tahap 1, belum terikat akun)</h3>'+d.legacyServers.map(s=>
      '<div class="server-pick"><span class="dot'+(s.online?' on':'')+'" aria-hidden="true"></span>'+
      '<b>'+esc(s.hostname)+'</b>'+
      '<span class="chip'+(s.online?' on':'')+'">'+(s.online?'Online':'Offline')+'</span>'+
      '<small>atas nama '+esc(s.studentName||'-')+'</small><span style="flex:1"></span>'+
      '<button type="button" class="btn ghost small" onclick="unpairServer(\''+esc(s.id)+'\');setTimeout(loadGuru,500)">Putuskan</button></div>').join(''):'';
    $('teacherList').innerHTML=(d.teachers||[]).map(g=>
      '<div class="row-item"><div class="grow"><span class="title">'+esc(g.name)+'</span>'+
      '<span class="sub">'+esc(g.email)+'</span></div><span class="chip done">Guru</span>'+
      (me&&g.id!==me.id?'<button type="button" class="btn ghost small" onclick="if(confirm(\'Turunkan '+esc(g.name)+' jadi siswa?\'))guruAction('+g.id+',\'demote\')">Turunkan jadi siswa</button>':'')+
      '</div>').join('')||'<p class="muted">Belum ada akun guru.</p>';
    $('guruMsg').textContent=d.students.length+' siswa terdaftar.';$('guruMsg').className='msg';
  }catch(err){setMsg('guruMsg',err.message);}
}
window.guruAction=async(id,action)=>{
  try{await api('/api/teacher/action',{userId:id,action});loadGuru();}
  catch(err){setMsg('guruMsg',err.message);}
};
$('guruRefresh').onclick=loadGuru;
$('promoteBtn').onclick=async()=>{
  const email=$('promoteEmail').value.trim();
  if(!email){setMsg('promoteMsg','Isi emailnya dulu.');return;}
  try{
    await api('/api/teacher/action',{email,action:'promote'});
    $('promoteEmail').value='';
    setMsg('promoteMsg',email+' sekarang akun guru. Minta dia keluar lalu masuk lagi supaya menu Gurunya muncul.',true);
    loadGuru();
  }catch(err){setMsg('promoteMsg',err.message);}
};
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
                    .replace("__NOTES_JSON__", json.dumps(NOTES))
                    .replace("__THEORY_JSON__", json.dumps(THEORY))
                    .replace("__ADSENSE__", adsense_script())
                    .replace("__TURNSTILE_SCRIPT__", turnstile_script())
                    .replace("__TURNSTILE_WIDGET__", turnstile_widget())).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)
        elif path == "/ads.txt":
            if re.fullmatch(r"ca-pub-\d+", ADSENSE_CLIENT or ""):
                pub = ADSENSE_CLIENT.replace("ca-", "", 1)
                body = ("google.com, " + pub +
                        ", DIRECT, f08c47fec0942fa0\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_json(404, {"ok": False, "error": "ads.txt belum diatur"})
        elif path in ("/tentang", "/kontak", "/privasi", "/materi-publik"):
            body = isi_halaman_publik(path).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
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
        if not turnstile_lolos(str(payload.get("turnstileToken") or ""), ip):
            self.send_json(400, {"ok": False, "error": "Verifikasi captcha gagal, coba lagi."})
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
            teachers = conn.execute(
                "SELECT id,name,email FROM users WHERE role='guru' ORDER BY name").fetchall()
        self.send_json(200, {
            "ok": True, "students": out,
            "teachers": [{"id": g["id"], "name": g["name"], "email": g["email"]}
                         for g in teachers],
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
        action = str(payload.get("action") or "")
        email = str(payload.get("email") or "").strip().lower()
        try:
            target_id = int(payload.get("userId"))
        except Exception:
            target_id = None
        if target_id is None and not email:
            self.send_json(400, {"ok": False, "error": "userId atau email wajib diisi"})
            return
        now = time.time()
        with _db_lock, db() as conn:
            if email:
                target = conn.execute(
                    "SELECT * FROM users WHERE email=?", (email,)).fetchone()
            else:
                target = conn.execute(
                    "SELECT * FROM users WHERE id=?", (target_id,)).fetchone()
            if not target:
                self.send_json(404, {"ok": False, "error":
                    "akun dengan email itu belum terdaftar, minta daftar dulu di web lalu coba lagi"})
                return
            target_id = target["id"]
            if action == "promote":
                if target["role"] == "guru":
                    self.send_json(400, {"ok": False, "error": "akun itu sudah guru"})
                    return
                conn.execute(
                    "UPDATE users SET role='guru', verified_at=COALESCE(verified_at,?),"
                    " disabled_at=NULL WHERE id=?", (now, target_id))
                conn.commit()  # lepas kunci tulis sebelum audit menulis
                audit(user["id"], "guru-promote", target["email"], target["name"])
                self.send_json(200, {"ok": True})
                return
            if action == "demote":
                if target["id"] == user["id"]:
                    self.send_json(400, {"ok": False, "error": "tidak bisa menurunkan akun sendiri"})
                    return
                if target["role"] != "guru":
                    self.send_json(400, {"ok": False, "error": "akun itu bukan guru"})
                    return
                conn.execute("UPDATE users SET role='siswa' WHERE id=?", (target_id,))
                conn.execute("DELETE FROM sessions WHERE user_id=?", (target_id,))
                conn.commit()  # lepas kunci tulis sebelum audit menulis
                audit(user["id"], "guru-demote", target["email"], target["name"])
                self.send_json(200, {"ok": True})
                return
            if target["role"] != "siswa":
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
