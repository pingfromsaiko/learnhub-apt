#!/usr/bin/env python3
# Agen LearnHub (Python 3 stdlib, tanpa pip) — paket Debian learnhub-agent.
# READ-ONLY terhadap konfigurasi yang dicek: hanya membaca, tidak mengubah
# apa pun, dan hanya menjalankan cek yang sudah terdefinisi di file ini
# (bukan perintah bebas dari web).
# Kode pairing LH-XXXX dibuat agen sendiri dan ditampilkan di console VM;
# siswa memasukkan kode itu ke web LearnHub. Token diterbitkan saat pairing.
# Mode self-host (serverUrl terisi di /etc/learnhub-agent/config.json):
# agen menyambung KELUAR ke server LearnHub (long-polling), mendaftarkan
# kode pairing-nya, dan TIDAK membuka port dengar sama sekali.
# Mode lama (serverUrl kosong): agen mendengarkan port 8765 di LAN/Tailscale.
# PERINGATAN mode lama: jangan expose port itu ke internet publik.
import grp
import hashlib
import hmac
import json
import os
import pwd
import re
import secrets
import shutil
import socket
import stat
import subprocess
import threading
import time
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# LL_TOKEN: token tetap opsional (mode lama/uji). Normalnya kosong dan token
# diterbitkan lewat /pair. LL_PAIRING_CODE: kode tetap untuk pengujian;
# normalnya kosong dan agen membuat kode acak sendiri.
ENV_TOKEN = os.environ.get("LL_TOKEN", "")
PORT = int(os.environ.get("LL_PORT", "8765"))
FORCED_CODE = os.environ.get("LL_PAIRING_CODE", "").strip().upper()
STATE_FILE = os.environ.get("LL_STATE_FILE", "/var/lib/learnhub-agent/state.json")
CODE_FILE = os.environ.get("LL_CODE_FILE", "/run/learnhub-agent/pairing-code")
ISSUE_FILE = os.environ.get("LL_ISSUE_FILE", "/etc/issue.d/learnhub-agent.issue")
TTY_FILE = os.environ.get("LL_TTY", "/dev/tty1")
STATUS_FILE = os.environ.get("LL_STATUS_FILE", "/run/learnhub-agent/status")
CONFIG_FILE = os.environ.get("LL_CONFIG_FILE", "/etc/learnhub-agent/config.json")
AGENT_VERSION = "1.2.0"

def server_url():
    url = os.environ.get("LL_SERVER_URL", "").strip()
    if not url:
        try:
            with open(CONFIG_FILE) as f:
                url = str(json.load(f).get("serverUrl") or "").strip()
        except Exception:
            url = ""
    return url.rstrip("/")

def sh(args):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=5)
        return r.stdout.strip()
    except Exception:
        return ""

def read(path):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read()
    except Exception:
        return ""

def cfg_val(key):
    for line in read("/etc/ssh/sshd_config").splitlines():
        m = re.match(r"^\s*" + re.escape(key) + r"\s+(\S+)", line, re.I)
        if m:
            return m.group(1)
    return ""

def os_name():
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)', read("/etc/os-release"), re.M)
    if m:
        return m.group(1)
    m = re.search(r'^ID="?([^"\n]+)', read("/etc/os-release"), re.M)
    return m.group(1) if m else "tidak terbaca"

def normalize_code(code):
    c = str(code or "").strip().upper().replace(" ", "")
    if c.startswith("LH-"):
        c = c[3:]
    elif c.startswith("LH"):
        c = c[2:]
    return c

def new_pairing_code():
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    return "LH-" + "".join(secrets.choice(alphabet) for _ in range(4))

def banner(code):
    return (
        "\n========================================\n"
        "  LearnHub Agent\n"
        "  Kode pairing: " + code + "\n"
        "  Masukkan kode ini di web LearnHub\n"
        "  (halaman Validasi > Hubungkan Server)\n"
        "========================================\n"
    )

class AgentState:
    """State pairing persisten: kode aktif, hash token, status paired.

    - Belum pernah pairing: kode dibuat ulang tiap agen start, jadi clone
      template VM selalu menampilkan kode yang berbeda-beda.
    - Sesudah pairing berhasil kode langsung diganti: kode yang sudah
      dipakai tidak bisa dipakai orang lain, kode baru tampil di console
      untuk pairing berikutnya (mis. sesudah Putuskan Server di web).
    - machine-id berubah (clone dengan identitas baru) = state direset.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.machine_id = read("/etc/machine-id").strip()
        self.pairing_code = ""
        self.token_hash = ""
        self.paired = False
        self.server_id = ""
        self.token = ""
        self.student_name = ""
        self.pair_failures = []
        self._load()
        if FORCED_CODE:
            self.pairing_code = FORCED_CODE if FORCED_CODE.startswith("LH-") else "LH-" + normalize_code(FORCED_CODE)
        elif not self.paired:
            self.pairing_code = new_pairing_code()
        elif not self.pairing_code:
            self.pairing_code = new_pairing_code()
        self._save()
        self.publish()

    def _load(self):
        try:
            with open(STATE_FILE, "r") as f:
                data = json.load(f)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        if self.machine_id and data.get("machineId") and data.get("machineId") != self.machine_id:
            return
        self.pairing_code = str(data.get("pairingCode") or "")
        self.token_hash = str(data.get("tokenHash") or "")
        self.paired = bool(data.get("paired"))
        self.server_id = str(data.get("serverId") or "")
        self.token = str(data.get("token") or "")
        self.student_name = str(data.get("studentName") or "")

    def _save(self):
        try:
            folder = os.path.dirname(STATE_FILE)
            if folder:
                os.makedirs(folder, mode=0o700, exist_ok=True)
            tmp = STATE_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump({
                    "pairingCode": self.pairing_code,
                    "tokenHash": self.token_hash,
                    "paired": self.paired,
                    "machineId": self.machine_id,
                    "serverId": self.server_id,
                    "token": self.token,
                    "studentName": self.student_name,
                }, f)
            os.chmod(tmp, 0o600)
            os.replace(tmp, STATE_FILE)
        except Exception:
            pass

    def publish(self):
        if self.paired and self.server_id:
            text = ("\n========================================\n"
                    "  LearnHub Agent: sudah terhubung\n"
                    + ("  atas nama: " + self.student_name + "\n" if self.student_name else "")
                    + "  Putuskan dari web LearnHub bila ingin\n"
                    "  menghubungkan ulang dengan kode baru.\n"
                    "========================================\n")
        else:
            text = banner(self.pairing_code)
        try:
            folder = os.path.dirname(STATUS_FILE)
            if folder:
                os.makedirs(folder, exist_ok=True)
            with open(STATUS_FILE, "w") as f:
                f.write(("terhubung " + self.student_name).strip() + "\n"
                        if self.paired and self.server_id else "menunggu pairing\n")
            os.chmod(STATUS_FILE, 0o644)
        except Exception:
            pass
        try:
            folder = os.path.dirname(CODE_FILE)
            if folder:
                os.makedirs(folder, exist_ok=True)
            with open(CODE_FILE, "w") as f:
                f.write(self.pairing_code + "\n")
            os.chmod(CODE_FILE, 0o644)
        except Exception:
            pass
        try:
            folder = os.path.dirname(ISSUE_FILE)
            if folder:
                os.makedirs(folder, exist_ok=True)
            with open(ISSUE_FILE, "w") as f:
                f.write(text)
        except Exception:
            pass
        try:
            with open(TTY_FILE, "w") as f:
                f.write(text)
        except Exception:
            pass
        print(text, flush=True)

    def pair_blocked(self):
        with self.lock:
            cutoff = time.time() - 60
            self.pair_failures = [t for t in self.pair_failures if t > cutoff]
            return len(self.pair_failures) >= 10

    def pair(self, code):
        with self.lock:
            if not hmac.compare_digest(normalize_code(code), normalize_code(self.pairing_code)):
                self.pair_failures.append(time.time())
                return None
            self.pair_failures = []
            token = secrets.token_hex(24)
            self.token_hash = hashlib.sha256(token.encode()).hexdigest()
            self.paired = True
            if not FORCED_CODE:
                self.pairing_code = new_pairing_code()
            self._save()
            self.publish()
            return token

    def adopt_pairing(self, server_id, token, student_name):
        """Simpan token dari server LearnHub; kode pairing langsung berganti
        supaya kode yang sudah dipakai tidak bisa dipakai ulang."""
        with self.lock:
            self.server_id = server_id
            self.token = token
            self.student_name = student_name or ""
            self.paired = True
            if not FORCED_CODE:
                self.pairing_code = new_pairing_code()
            self._save()
            self.publish()

    def unpair(self):
        with self.lock:
            self.server_id = ""
            self.token = ""
            self.student_name = ""
            self.token_hash = ""
            self.paired = False
            if not FORCED_CODE:
                self.pairing_code = new_pairing_code()
            self._save()
            self.publish()

    def authorized(self, given):
        if not given:
            return False
        if ENV_TOKEN and hmac.compare_digest(given, ENV_TOKEN):
            return True
        if self.token_hash:
            digest = hashlib.sha256(given.encode()).hexdigest()
            return hmac.compare_digest(digest, self.token_hash)
        return False

STATE = AgentState()

LABS = {}

def check_cek_agen_0(T):
    try:
        h = socket.gethostname()
        return (1 if h else 0, "target: hostname terisi | hasil di server: " + (h or "kosong"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_cek_agen_1(T):
    try:
        m = re.search(r'^ID="?([^"\n]+)', read("/etc/os-release"), re.M)
        osid = m.group(1) if m else "tidak terbaca"
        return (1 if osid in ("debian", "ubuntu") else 0, "target: debian/ubuntu | hasil di server: " + osid)
    except Exception as e:
        return (0, "error: " + str(e))

def check_cek_agen_2(T):
    try:
        k = os.uname().release
        return (1 if k else 0, "target: kernel terbaca | hasil di server: " + (k or "tidak terbaca"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_cek_agen_3(T):
    try:
        u = pwd.getpwuid(os.getuid()).pw_name
        return (1 if u else 0, "target: user terbaca | hasil di server: " + (u or "tidak terbaca"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_cek_agen_4(T):
    try:
        tz = sh(["timedatectl", "show", "-p", "Timezone", "--value"]) or read("/etc/timezone").strip()
        if not tz and os.path.islink("/etc/localtime"):
            tz = os.readlink("/etc/localtime")
        return (1 if tz else 0, "target: timezone terisi | hasil di server: " + (tz or "tidak terdeteksi"))
    except Exception as e:
        return (0, "error: " + str(e))

LABS["cek-agen"] = {
    "targets": {},
    "checks": [
        {"id": "hostname", "label": "Hostname terisi", "fn": check_cek_agen_0},
        {"id": "os", "label": "OS Debian/Ubuntu terdeteksi", "fn": check_cek_agen_1},
        {"id": "kernel", "label": "Versi kernel terbaca", "fn": check_cek_agen_2},
        {"id": "user", "label": "User saat ini terbaca", "fn": check_cek_agen_3},
        {"id": "timezone", "label": "Timezone terisi", "fn": check_cek_agen_4},
    ],
}

def check_hostname_timezone_0(T):
    try:
        h = socket.gethostname() or "kosong"
        return (1 if h == T["hostname"] else 0, "target: " + T["hostname"] + " | hasil di server: " + h)
    except Exception as e:
        return (0, "error: " + str(e))

def check_hostname_timezone_1(T):
    try:
        h = read("/etc/hostname").strip() or "kosong/tidak ada"
        return (1 if h == T["hostname"] else 0, "target: " + T["hostname"] + " | hasil di server: " + h)
    except Exception as e:
        return (0, "error: " + str(e))

def check_hostname_timezone_2(T):
    try:
        found = re.search(r"\b" + re.escape(T["hostname"]) + r"\b", read("/etc/hosts")) is not None
        return (1 if found else 0, "target: " + T["hostname"] + " ada di /etc/hosts | hasil di server: " + ("ditemukan" if found else "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_hostname_timezone_3(T):
    try:
        tz = sh(["timedatectl", "show", "-p", "Timezone", "--value"]) or read("/etc/timezone").strip() or "tidak terdeteksi"
        return (1 if tz == T["timezone"] else 0, "target: " + T["timezone"] + " | hasil di server: " + tz)
    except Exception as e:
        return (0, "error: " + str(e))

def check_hostname_timezone_4(T):
    try:
        tz = read("/etc/timezone").strip() or "kosong/tidak ada"
        return (1 if tz == T["timezone"] else 0, "target: " + T["timezone"] + " | hasil di server: " + tz)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["hostname-timezone"] = {
    "targets": {"hostname":"debian-latihan","timezone":"Asia/Jakarta"},
    "checks": [
        {"id": "hostname-aktif", "label": "Hostname aktif sama dengan target", "fn": check_hostname_timezone_0},
        {"id": "etc-hostname", "label": "Isi /etc/hostname sama dengan target", "fn": check_hostname_timezone_1},
        {"id": "hosts-entry", "label": "Hostname target ada di /etc/hosts", "fn": check_hostname_timezone_2},
        {"id": "timezone-aktif", "label": "Timezone aktif sama dengan target", "fn": check_hostname_timezone_3},
        {"id": "etc-timezone", "label": "Isi /etc/timezone sama dengan target", "fn": check_hostname_timezone_4},
    ],
}

def check_ip_statis_0(T):
    try:
        txt = read("/etc/network/interfaces")
        m = re.search(r"^iface\s+" + re.escape(T["iface"]) + r"\s+inet\s+(\S+)", txt, re.M)
        mode = m.group(1) if m else "tidak ditemukan"
        return (1 if mode == "static" else 0, "target: " + T["iface"] + " static | hasil di server: " + T["iface"] + " " + mode)
    except Exception as e:
        return (0, "error: " + str(e))

def check_ip_statis_1(T):
    try:
        m = re.search(r"^\s*address\s+(\S+)", read("/etc/network/interfaces"), re.M)
        a = m.group(1) if m else "tidak ditemukan"
        return (1 if a == T["address"] else 0, "target: " + T["address"] + " | hasil di server: " + a)
    except Exception as e:
        return (0, "error: " + str(e))

def check_ip_statis_2(T):
    try:
        m = re.search(r"^\s*gateway\s+(\S+)", read("/etc/network/interfaces"), re.M)
        g = m.group(1) if m else "tidak ditemukan"
        return (1 if g == T["gateway"] else 0, "target: " + T["gateway"] + " | hasil di server: " + g)
    except Exception as e:
        return (0, "error: " + str(e))

def check_ip_statis_3(T):
    try:
        m = re.search(r"^\s*dns-nameservers\s+(.+)$", read("/etc/network/interfaces"), re.M)
        d = m.group(1).strip() if m else "tidak ditemukan"
        ok = T["dns"] in d.split()
        return (1 if ok else 0, "target: " + T["dns"] + " | hasil di server: " + d)
    except Exception as e:
        return (0, "error: " + str(e))

def check_ip_statis_4(T):
    try:
        out = sh(["ip", "-4", "addr", "show", "dev", T["iface"]])
        m = re.search(r"inet (\S+)", out)
        cur = m.group(1) if m else "tidak ada IPv4"
        ok = cur.split("/")[0] == T["address"]
        return (1 if ok else 0, "target: " + T["address"] + " aktif di " + T["iface"] + " | hasil di server: " + cur)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["ip-statis"] = {
    "targets": {"iface":"ens18","address":"192.168.1.50","netmask":"255.255.255.0","gateway":"192.168.1.1","dns":"8.8.8.8"},
    "checks": [
        {"id": "mode-static", "label": "Interface target mode static di /etc/network/interfaces", "fn": check_ip_statis_0},
        {"id": "address-file", "label": "Address di file sama dengan target", "fn": check_ip_statis_1},
        {"id": "gateway-file", "label": "Gateway di file sama dengan target", "fn": check_ip_statis_2},
        {"id": "dns-file", "label": "DNS di file sama dengan target", "fn": check_ip_statis_3},
        {"id": "ip-aktif", "label": "IP target aktif di interface", "fn": check_ip_statis_4},
    ],
}

def check_user_permission_0(T):
    try:
        try:
            u = pwd.getpwnam(T["username"])
            return (1, "target: user " + T["username"] + " ada | hasil di server: uid " + str(u.pw_uid))
        except KeyError:
            return (0, "target: user " + T["username"] + " ada | hasil di server: belum ada")
    except Exception as e:
        return (0, "error: " + str(e))

def check_user_permission_1(T):
    try:
        try:
            g = grp.getgrnam(T["username"])
            return (1, "target: grup " + T["username"] + " ada | hasil di server: gid " + str(g.gr_gid))
        except KeyError:
            return (0, "target: grup " + T["username"] + " ada | hasil di server: belum ada")
    except Exception as e:
        return (0, "error: " + str(e))

def check_user_permission_2(T):
    try:
        p = "/home/" + T["username"]
        ok = os.path.isdir(p)
        return (1 if ok else 0, "target: " + p + " ada | hasil di server: " + ("ada" if ok else "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_user_permission_3(T):
    try:
        p = "/home/" + T["username"]
        if not os.path.isdir(p):
            return (0, "target: " + T["permission"] + " | hasil di server: home tidak ada")
        perm = oct(stat.S_IMODE(os.stat(p).st_mode))[2:]
        return (1 if perm == T["permission"] else 0, "target: " + T["permission"] + " | hasil di server: " + perm)
    except Exception as e:
        return (0, "error: " + str(e))

def check_user_permission_4(T):
    try:
        isi = read("/home/" + T["username"] + "/catatan.txt").strip() or "file kosong/tidak ada"
        return (1 if isi == T["isiCatatan"] else 0, "target: " + T["isiCatatan"] + " | hasil di server: " + isi)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["user-permission"] = {
    "targets": {"username":"belajar","permission":"750","isiCatatan":"Halo Linux"},
    "checks": [
        {"id": "user-ada", "label": "User target ada", "fn": check_user_permission_0},
        {"id": "grup-ada", "label": "Grup target ada", "fn": check_user_permission_1},
        {"id": "home-ada", "label": "Home directory target ada", "fn": check_user_permission_2},
        {"id": "permission-home", "label": "Permission home sama dengan target", "fn": check_user_permission_3},
        {"id": "isi-catatan", "label": "Isi catatan.txt sama dengan target", "fn": check_user_permission_4},
    ],
}

def check_ssh_aman_0(T):
    try:
        st = sh(["systemctl", "is-active", "ssh"]) or sh(["systemctl", "is-active", "sshd"]) or "tidak terdeteksi"
        return (1 if st == "active" else 0, "target: service ssh active | hasil di server: " + st)
    except Exception as e:
        return (0, "error: " + str(e))

def check_ssh_aman_1(T):
    try:
        ok = os.path.isfile("/etc/ssh/sshd_config")
        return (1 if ok else 0, "target: /etc/ssh/sshd_config ada | hasil di server: " + ("ada" if ok else "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_ssh_aman_2(T):
    try:
        v = cfg_val("PermitRootLogin") or "default (prohibit-password)"
        return (1 if v == T["permitRootLogin"] else 0, "target: " + T["permitRootLogin"] + " | hasil di server: " + v)
    except Exception as e:
        return (0, "error: " + str(e))

def check_ssh_aman_3(T):
    try:
        v = cfg_val("PasswordAuthentication") or "default (yes)"
        return (1 if v == T["passwordAuth"] else 0, "target: " + T["passwordAuth"] + " | hasil di server: " + v)
    except Exception as e:
        return (0, "error: " + str(e))

def check_ssh_aman_4(T):
    try:
        v = cfg_val("Port") or "default (22)"
        return (1 if v == T["port"] else 0, "target: " + T["port"] + " | hasil di server: " + v)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["ssh-aman"] = {
    "targets": {"permitRootLogin":"no","passwordAuth":"no","port":"2222"},
    "checks": [
        {"id": "ssh-aktif", "label": "Service SSH aktif", "fn": check_ssh_aman_0},
        {"id": "sshd-config-ada", "label": "File /etc/ssh/sshd_config ada", "fn": check_ssh_aman_1},
        {"id": "permit-root-login", "label": "PermitRootLogin sama dengan target", "fn": check_ssh_aman_2},
        {"id": "password-auth", "label": "PasswordAuthentication sama dengan target", "fn": check_ssh_aman_3},
        {"id": "port-ssh", "label": "Port SSH sama dengan target", "fn": check_ssh_aman_4},
    ],
}

def check_nginx_index_0(T):
    try:
        p = shutil.which("nginx")
        return (1 if p else 0, "target: nginx terinstall | hasil di server: " + (p or "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_nginx_index_1(T):
    try:
        st = sh(["systemctl", "is-active", "nginx"]) or "tidak terdeteksi"
        return (1 if st == "active" else 0, "target: service nginx active | hasil di server: " + st)
    except Exception as e:
        return (0, "error: " + str(e))

def check_nginx_index_2(T):
    try:
        out = sh(["ss", "-tln"])
        ok = re.search(r"[:.]80\s", out) is not None
        return (1 if ok else 0, "target: port 80 listen | hasil di server: " + ("listen" if ok else "tidak listen"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_nginx_index_3(T):
    try:
        found = ""
        for c in ("/var/www/html/index.html", "/var/www/html/index.nginx-debian.html"):
            if T["teksIndex"] in read(c):
                found = c
                break
        return (1 if found else 0, "target: " + T["teksIndex"] + " | hasil di server: " + (("ditemukan di " + found) if found else "tidak ditemukan di file index"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_nginx_index_4(T):
    try:
        body = sh(["curl", "-s", "--max-time", "5", "http://127.0.0.1/"])
        if T["teksIndex"] in body:
            return (1, "target: " + T["teksIndex"] + " | hasil di server: terakses via curl localhost")
        return (0, "target: " + T["teksIndex"] + " | hasil di server: " + ("curl kosong/gagal" if not body else "halaman lain yang terakses"))
    except Exception as e:
        return (0, "error: " + str(e))

LABS["nginx-index"] = {
    "targets": {"teksIndex":"Halo dari Debian"},
    "checks": [
        {"id": "nginx-terinstall", "label": "Nginx terinstall", "fn": check_nginx_index_0},
        {"id": "nginx-aktif", "label": "Service nginx aktif", "fn": check_nginx_index_1},
        {"id": "port-80", "label": "Port 80 listen", "fn": check_nginx_index_2},
        {"id": "index-teks", "label": "File index berisi teks target", "fn": check_nginx_index_3},
        {"id": "curl-localhost", "label": "curl localhost menampilkan teks target", "fn": check_nginx_index_4},
    ],
}

def check_docker_container_0(T):
    try:
        p = shutil.which("docker")
        return (1 if p else 0, "target: docker terinstall | hasil di server: " + (sh(["docker", "--version"]) or p or "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_docker_container_1(T):
    try:
        st = sh(["systemctl", "is-active", "docker"]) or "tidak terdeteksi"
        return (1 if st == "active" else 0, "target: service docker active | hasil di server: " + st)
    except Exception as e:
        return (0, "error: " + str(e))

def check_docker_container_2(T):
    try:
        v = sh(["docker", "compose", "version"]) or sh(["docker-compose", "--version"])
        return (1 if v else 0, "target: compose tersedia | hasil di server: " + (v.splitlines()[0] if v else "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_docker_container_3(T):
    try:
        if not shutil.which("docker"):
            return (0, "target: container " + T["container"] + " berjalan | hasil di server: docker tidak ada")
        names = sh(["docker", "ps", "--format", "{{.Names}}"])
        ok = T["container"].lower() in names.lower()
        return (1 if ok else 0, "target: container " + T["container"] + " berjalan | hasil di server: " + (",".join(names.splitlines()) if names else "tidak ada di docker ps"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_docker_container_4(T):
    try:
        if not shutil.which("docker"):
            return (0, "target: image " + T["image"] + " | hasil di server: docker tidak ada")
        lines = sh(["docker", "ps", "--format", "{{.Names}} {{.Image}}"]).splitlines()
        line = next((l for l in lines if T["container"].lower() in l.lower()), "container tidak berjalan")
        return (1 if T["image"] in line else 0, "target: image " + T["image"] + " | hasil di server: " + line)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["docker-container"] = {
    "targets": {"container":"n8n","image":"n8nio/n8n"},
    "checks": [
        {"id": "docker-terinstall", "label": "Docker terinstall", "fn": check_docker_container_0},
        {"id": "docker-aktif", "label": "Service docker aktif", "fn": check_docker_container_1},
        {"id": "compose-tersedia", "label": "Docker Compose tersedia", "fn": check_docker_container_2},
        {"id": "container-berjalan", "label": "Container target berjalan", "fn": check_docker_container_3},
        {"id": "image-cocok", "label": "Image container target sesuai", "fn": check_docker_container_4},
    ],
}

# --- Lab kurikulum baru: Basic Config, OpenSSH, DNS Master ---
def _in_lab_subnet(ip):
    m = re.match(r"^192\.168\.178\.(\d{1,3})$", (ip or "").split("/")[0])
    return bool(m) and 1 <= int(m.group(1)) <= 254

def check_basic_0(T):
    try:
        h = socket.gethostname() or "kosong"
        f = read("/etc/hostname").strip() or "kosong/tidak ada"
        ok = h == T["hostname"] and f == T["hostname"]
        return (1 if ok else 0, "target: hostname " + T["hostname"] + " | hasil di server: aktif " + h + ", /etc/hostname " + f)
    except Exception as e:
        return (0, "error: " + str(e))

def check_basic_1(T):
    try:
        tz = sh(["timedatectl", "show", "-p", "Timezone", "--value"]) or read("/etc/timezone").strip() or "tidak terdeteksi"
        return (1 if tz == T["timezone"] else 0, "target: " + T["timezone"] + " | hasil di server: " + tz)
    except Exception as e:
        return (0, "error: " + str(e))

def check_basic_2(T):
    try:
        folder = os.path.isdir(T["folder"])
        berkas = os.path.isfile(T["folder"] + "/" + T["file"])
        hasil = ("folder ada" if folder else "folder tidak ada") + ", " + ("file ada" if berkas else "file tidak ada")
        return (1 if folder and berkas else 0, "target: folder " + T["folder"] + " dan file " + T["file"] + " di dalamnya | hasil di server: " + hasil)
    except Exception as e:
        return (0, "error: " + str(e))

def check_basic_3(T):
    try:
        txt = read("/etc/network/interfaces")
        m = re.search(r"^iface\s+(\S+)\s+inet\s+static", txt, re.M)
        a = re.search(r"^\s*address\s+(\S+)", txt, re.M)
        iface = m.group(1) if m else "tidak ditemukan"
        addr = a.group(1) if a else "tidak ditemukan"
        ok = bool(m) and _in_lab_subnet(addr)
        return (1 if ok else 0, "target: interface static dengan address 192.168.178.x | hasil di server: " + iface + " static, address " + addr)
    except Exception as e:
        return (0, "error: " + str(e))

def check_basic_4(T):
    try:
        out = sh(["ip", "-4", "-o", "addr", "show", "scope", "global"])
        ips = re.findall(r"inet (\d+\.\d+\.\d+\.\d+)", out)
        cocok = [i for i in ips if _in_lab_subnet(i)]
        hasil = ", ".join(ips) if ips else "tidak ada IPv4 global"
        return (1 if cocok else 0, "target: IP aktif 192.168.178.x | hasil di server: " + hasil)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["basic-config"] = {
    "targets": {"hostname": "srv1", "timezone": "Asia/Jakarta", "folder": "/root/tes", "file": "test"},
    "checks": [
        {"id": "hostname-srv1", "label": "Hostname srv1 (aktif dan di /etc/hostname)", "fn": check_basic_0},
        {"id": "timezone-jakarta", "label": "Timezone Asia/Jakarta", "fn": check_basic_1},
        {"id": "folder-file-tes", "label": "Folder /root/tes dan file test di dalamnya ada", "fn": check_basic_2},
        {"id": "address-file", "label": "Konfigurasi interface static, address 192.168.178.x", "fn": check_basic_3},
        {"id": "ip-aktif", "label": "IP 192.168.178.x aktif di interface", "fn": check_basic_4},
    ],
}

def check_openssh_0(T):
    try:
        p = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.isfile("/usr/sbin/sshd") else "")
        return (1 if p else 0, "target: openssh-server terinstall | hasil di server: " + (p or "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_openssh_1(T):
    try:
        st = sh(["systemctl", "is-active", "ssh"]) or sh(["systemctl", "is-active", "sshd"]) or "tidak terdeteksi"
        return (1 if st == "active" else 0, "target: service ssh active | hasil di server: " + st)
    except Exception as e:
        return (0, "error: " + str(e))

def check_openssh_2(T):
    try:
        out = sh(["ss", "-tln"])
        ok = re.search(r"[:.]" + re.escape(T["port"]) + r"\s", out) is not None
        return (1 if ok else 0, "target: port " + T["port"] + " listen | hasil di server: " + ("listen" if ok else "tidak listen"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_openssh_3(T):
    try:
        v = cfg_val("PermitRootLogin") or "default (prohibit-password)"
        return (1 if v.lower() == T["permitRootLogin"] else 0, "target: PermitRootLogin " + T["permitRootLogin"] + " | hasil di server: " + v)
    except Exception as e:
        return (0, "error: " + str(e))

def check_openssh_4(T):
    try:
        v = cfg_val("Port") or "22"
        return (1 if v == T["port"] else 0, "target: Port " + T["port"] + " di sshd_config | hasil di server: " + v)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["openssh"] = {
    "targets": {"permitRootLogin": "yes", "port": "22"},
    "checks": [
        {"id": "openssh-terinstall", "label": "OpenSSH server terinstall", "fn": check_openssh_0},
        {"id": "ssh-aktif", "label": "Service SSH aktif", "fn": check_openssh_1},
        {"id": "port-ssh-listen", "label": "Port 22 listen (terbuka)", "fn": check_openssh_2},
        {"id": "permit-root-login", "label": "PermitRootLogin yes", "fn": check_openssh_3},
        {"id": "port-ssh-config", "label": "Port 22 tertulis di sshd_config", "fn": check_openssh_4},
    ],
}
LABS["ssh-aman"] = LABS["openssh"]

def _dns_zone_file():
    conf = read("/etc/bind/named.conf.local")
    m = re.search(r'zone\s+"smki\.local"\s*\{([^}]*)\}', conf, re.S)
    if not m:
        return "", ""
    f = re.search(r'file\s+"([^"]+)"', m.group(1))
    return m.group(1), (f.group(1) if f else "")

def check_dns_0(T):
    try:
        p = shutil.which("named") or ("/usr/sbin/named" if os.path.isfile("/usr/sbin/named") else "")
        return (1 if p else 0, "target: bind9 terinstall | hasil di server: " + (p or "tidak ditemukan"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_dns_1(T):
    try:
        st = sh(["systemctl", "is-active", "bind9"]) or sh(["systemctl", "is-active", "named"]) or "tidak terdeteksi"
        return (1 if st == "active" else 0, "target: service bind9 active | hasil di server: " + st)
    except Exception as e:
        return (0, "error: " + str(e))

def check_dns_2(T):
    try:
        blok, berkas = _dns_zone_file()
        if not blok:
            return (0, "target: zone smki.local di named.conf.local | hasil di server: tidak ditemukan")
        master = re.search(r"type\s+(master|primary)\s*;", blok) is not None
        return (1 if master else 0, "target: zone smki.local type master | hasil di server: " + ("master" if master else "bukan master"))
    except Exception as e:
        return (0, "error: " + str(e))

def check_dns_3(T):
    try:
        blok, berkas = _dns_zone_file()
        isi = read(berkas) if berkas else ""
        ada_a = re.search(r"^\s*srv1\s+.*\bA\s+192\.168\.178\.\d{1,3}", isi, re.M) is not None
        hasil = ("file " + berkas + ", record A srv1 " + ("ditemukan" if ada_a else "tidak ditemukan")) if berkas else "file zone tidak tertulis di konfigurasi"
        return (1 if ada_a else 0, "target: record A srv1 ke 192.168.178.x di file zone | hasil di server: " + hasil)
    except Exception as e:
        return (0, "error: " + str(e))

def check_dns_4(T):
    try:
        out = sh(["dig", "+short", "@127.0.0.1", "srv1.smki.local", "A"]) or sh(["nslookup", "srv1.smki.local", "127.0.0.1"])
        ips = re.findall(r"192\.168\.178\.\d{1,3}", out)
        cocok = [i for i in ips if _in_lab_subnet(i)]
        hasil = ", ".join(cocok) if cocok else (out.splitlines()[-1] if out else "tidak ada jawaban dari DNS lokal")
        return (1 if cocok else 0, "target: srv1.smki.local terjawab 192.168.178.x dari DNS sendiri | hasil di server: " + hasil)
    except Exception as e:
        return (0, "error: " + str(e))

LABS["dns-master"] = {
    "targets": {"zone": "smki.local", "host": "srv1"},
    "checks": [
        {"id": "bind9-terinstall", "label": "BIND9 terinstall", "fn": check_dns_0},
        {"id": "bind9-aktif", "label": "Service BIND9 aktif", "fn": check_dns_1},
        {"id": "zone-master", "label": "Zone smki.local type master", "fn": check_dns_2},
        {"id": "record-a-srv1", "label": "Record A srv1 ke 192.168.178.x di file zone", "fn": check_dns_3},
        {"id": "resolusi-srv1", "label": "srv1.smki.local terjawab dari DNS sendiri", "fn": check_dns_4},
    ],
}

def run_checks(lab_id, given_targets):
    lab = LABS.get(lab_id)
    if not lab:
        return None
    # Target dari web hanya diterima untuk key yang dikenal lab ini;
    # kosong/tidak valid -> nilai default tertanam.
    targets = dict(lab["targets"])
    if isinstance(given_targets, dict):
        for key in targets:
            v = given_targets.get(key)
            if isinstance(v, str) and v.strip():
                targets[key] = v.replace("\r", " ").replace("\n", " ").strip()[:200]
    checks = []
    for c in lab["checks"]:
        value, detail = c["fn"](targets)
        checks.append({"id": c["id"], "label": c["label"], "value": 1 if value == 1 else 0, "detail": detail})
    return {
        "ok": True,
        "lab": lab_id,
        "binary": "".join(str(c["value"]) for c in checks),
        "checks": checks,
        "hostname": socket.gethostname(),
        "os": os_name(),
        "paired": STATE.paired,
    }

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        origin = self.headers.get("Origin") or ""
        # CORS hanya untuk web HTTPS (LearnHub) atau pengembangan lokal;
        # LL_ALLOWED_ORIGIN bisa mengunci ke satu origin persis.
        allowed = os.environ.get("LL_ALLOWED_ORIGIN", "")
        origin_ok = bool(origin) and (
            origin == allowed
            if allowed
            else origin.startswith("https://")
            or origin.startswith("http://localhost")
            or origin.startswith("http://127.0.0.1")
        )
        if origin_ok:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Private-Network", "true")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_json(200, {"ok": True})

    def authorized(self):
        auth = self.headers.get("Authorization", "")
        given = auth[7:] if auth.startswith("Bearer ") else ""
        return STATE.authorized(given)

    def read_payload(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return None

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            if not self.authorized():
                self.send_json(401, {"ok": False, "error": "token salah"})
                return
            self.send_json(200, {"ok": True, "service": "learnhub-agent", "hostname": socket.gethostname(), "os": os_name(), "paired": STATE.paired, "labs": list(LABS.keys())})
            return
        if parsed.path == "/check":
            if not self.authorized():
                self.send_json(401, {"ok": False, "error": "token salah"})
                return
            lab_id = (parse_qs(parsed.query).get("lab") or [""])[0]
            result = run_checks(lab_id, {})
            if result is None:
                self.send_json(404, {"ok": False, "error": "lab tidak dikenal: " + lab_id})
                return
            self.send_json(200, result)
            return
        self.send_json(404, {"ok": False, "error": "endpoint tidak dikenal"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/pair":
            payload = self.read_payload()
            if payload is None:
                self.send_json(400, {"ok": False, "error": "body JSON tidak valid"})
                return
            if STATE.pair_blocked():
                self.send_json(429, {"ok": False, "error": "terlalu banyak percobaan pairing, tunggu semenit"})
                return
            token = STATE.pair(payload.get("code") or "")
            if not token:
                self.send_json(403, {"ok": False, "error": "kode pairing salah"})
                return
            self.send_json(200, {"ok": True, "token": token, "hostname": socket.gethostname(), "os": os_name(), "paired": True})
            return
        if parsed.path != "/check":
            self.send_json(404, {"ok": False, "error": "endpoint tidak dikenal"})
            return
        if not self.authorized():
            self.send_json(401, {"ok": False, "error": "token salah"})
            return
        payload = self.read_payload()
        if payload is None:
            self.send_json(400, {"ok": False, "error": "body JSON tidak valid"})
            return
        result = run_checks(str(payload.get("lab") or ""), payload.get("targets"))
        if result is None:
            self.send_json(404, {"ok": False, "error": "lab tidak dikenal"})
            return
        self.send_json(200, result)

def post_json(url, payload, timeout=10):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read() or b"{}")

def outbound_loop(base):
    """Mode self-host: agen hanya membuka koneksi keluar ke LearnHub.

    Belum terhubung: daftarkan kode pairing tiap beberapa detik sampai
    siswa memasukkan kode itu di web dan server menerbitkan token.
    Sudah terhubung: long-poll perintah validasi terdefinisi (read-only),
    kirim hasilnya, reconnect otomatis dengan backoff bila putus.
    """
    backoff = 2
    while True:
        try:
            if not (STATE.paired and STATE.server_id and STATE.token):
                resp = post_json(base + "/agent/register", {
                    "code": STATE.pairing_code,
                    "hostname": socket.gethostname(),
                    "os": os_name(),
                    "agentVersion": AGENT_VERSION,
                })
                if resp.get("paired"):
                    STATE.adopt_pairing(resp.get("serverId") or "",
                                        resp.get("token") or "",
                                        resp.get("studentName") or "")
                    print("Terhubung ke LearnHub atas nama "
                          + (STATE.student_name or "-"), flush=True)
                else:
                    time.sleep(3)
                backoff = 2
                continue
            resp = post_json(base + "/agent/poll", {
                "serverId": STATE.server_id,
                "token": STATE.token,
                "hostname": socket.gethostname(),
                "os": os_name(),
                "agentVersion": AGENT_VERSION,
            }, timeout=30)
            backoff = 2
            kind = resp.get("type")
            if kind == "validate":
                result = run_checks(str(resp.get("labId") or ""), resp.get("targets"))
                if result is None:
                    result = {"ok": False, "error": "lab tidak dikenal"}
                post_json(base + "/agent/result", {
                    "serverId": STATE.server_id,
                    "token": STATE.token,
                    "requestId": resp.get("requestId") or "",
                    "result": result,
                })
            elif kind == "unpair":
                print("Diputus dari web LearnHub; kode pairing baru tampil di console.",
                      flush=True)
                STATE.unpair()
        except urllib.error.HTTPError as e:
            if e.code == 401 and STATE.paired:
                print("Token ditolak server; kembali menunggu pairing.", flush=True)
                STATE.unpair()
                continue
            print("LearnHub tidak terjangkau (HTTP %s), coba lagi %ds" % (e.code, backoff),
                  flush=True)
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)
        except Exception as e:
            print("LearnHub tidak terjangkau (%s), coba lagi %ds" % (e, backoff), flush=True)
            time.sleep(backoff)
            backoff = min(backoff * 2, 30)

if __name__ == "__main__":
    base = server_url()
    if base:
        print("Agen LearnHub mode self-host: menyambung keluar ke " + base, flush=True)
        print("Tidak ada port dengar yang dibuka. Kode pairing: "
              + STATE.pairing_code, flush=True)
        outbound_loop(base)
    else:
        print("Agen LearnHub jalan di port " + str(PORT) + " (read-only).", flush=True)
        print("Kode pairing: " + STATE.pairing_code, flush=True)
        print("PERINGATAN: hanya untuk LAN/Tailscale, jangan expose ke internet publik.",
              flush=True)
        ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
